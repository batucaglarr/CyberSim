"""NVD REST API v2 client.

Responsibilities:
  * send the NVD API key in the case-sensitive "apiKey" header
  * paginate with startIndex / resultsPerPage (2000 max)
  * retry every HTTP call with exponential backoff (3 attempts)
  * chunk date ranges so they stay inside NVD's 120-day cap

The keyword list and sector classification live in classification.py and are
reused unchanged.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx

from .classification import (
    classify,
    cvss_score,
    severity_label,
)
from .config import settings
from .logging_config import get_logger

log = get_logger("nvd")

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000          # NVD maximum
MAX_WINDOW_DAYS = 120            # NVD date-range cap
RETRY_ATTEMPTS = 3
NVD_DATE_FMT = "%Y-%m-%dT%H:%M:%S.000"
# Polite pause between requests. NVD throttles hard without a key and to
# ~50 requests / 30s with one.
INTER_REQUEST_DELAY = 0.6 if settings.nvd_api_key else 6.0


def _fmt(dt: datetime) -> str:
    return dt.strftime(NVD_DATE_FMT)


def chunk_ranges(
    start: datetime, end: datetime, max_days: int = MAX_WINDOW_DAYS
) -> list[tuple[datetime, datetime]]:
    """Split [start, end] into consecutive windows no longer than max_days."""
    chunks: list[tuple[datetime, datetime]] = []
    cursor = start
    step = timedelta(days=max_days)
    while cursor < end:
        window_end = min(cursor + step, end)
        chunks.append((cursor, window_end))
        cursor = window_end
    if not chunks:
        chunks.append((start, end))
    return chunks


def _headers() -> dict:
    # Header name is case sensitive per NVD docs.
    return {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}


async def _get(client: httpx.AsyncClient, params: dict) -> dict:
    """GET one page with exponential-backoff retry (3 attempts)."""
    last_exc: Exception | None = None
    for attempt in range(RETRY_ATTEMPTS):
        try:
            r = await client.get(
                NVD_BASE, params=params, headers=_headers(), timeout=30
            )
            r.raise_for_status()
            return r.json()
        except Exception as exc:  # noqa: BLE001 - we retry everything
            last_exc = exc
            if attempt < RETRY_ATTEMPTS - 1:
                backoff = 2 ** attempt  # 1s, 2s
                log.warning(
                    "NVD request failed (attempt %d/%d): %s — retrying in %ds",
                    attempt + 1, RETRY_ATTEMPTS, exc, backoff,
                )
                await asyncio.sleep(backoff)
    assert last_exc is not None
    raise last_exc


async def _paginate(client: httpx.AsyncClient, base_params: dict) -> list[dict]:
    """Fetch every page for a given query, returning raw vulnerability items."""
    items: list[dict] = []
    start_index = 0
    while True:
        params = dict(base_params)
        params["startIndex"] = start_index
        params["resultsPerPage"] = RESULTS_PER_PAGE
        data = await _get(client, params)
        vulns = data.get("vulnerabilities", [])
        items.extend(vulns)
        total = data.get("totalResults", 0)
        start_index += len(vulns)
        if start_index >= total or not vulns:
            break
        await asyncio.sleep(INTER_REQUEST_DELAY)
    return items


def _primary_cpe(cve: dict) -> tuple[str | None, str | None]:
    """Extract the primary (vendor, product) from the CVE's `configurations`.

    Walks configurations → nodes → cpeMatch and parses criteria of the form
    cpe:2.3:<part>:<vendor>:<product>:... Prefers the first *vulnerable*
    application ("a") match, then any vulnerable match, then the first match of
    any kind. Returns (None, None) when the CVE carries no CPE data.
    """
    matches: list[tuple[str, str, str, bool]] = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if len(parts) > 4:
                    matches.append(
                        (parts[2], parts[3], parts[4], bool(m.get("vulnerable", False)))
                    )
    if not matches:
        return None, None
    for part, vendor, product, vuln in matches:
        if vuln and part == "a":
            return vendor, product
    for part, vendor, product, vuln in matches:
        if vuln:
            return vendor, product
    return matches[0][1], matches[0][2]


def build_record(item: dict) -> dict:
    """Map one raw NVD vulnerability item to our normalized CVE record."""
    cve = item.get("cve", {})
    cve_id = cve.get("id", "UNKNOWN")
    descs = cve.get("descriptions", [])
    desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    # Metrics live under the inner "cve" object (item["cve"]["metrics"]), not at
    # the item root — passing the whole item here was the original reason every
    # score came back empty.
    score = cvss_score(cve)
    cpe_vendor, cpe_product = _primary_cpe(cve)
    # CPE vendor/product is a stronger signal than any description keyword.
    sector, matched_keyword, _source = classify(desc, cpe_vendor, cpe_product)
    return {
        "cve_id": cve_id,
        "description": desc[:300],
        "cvss_score": score,
        # NVD is authoritative when it has a score. A CVE published days ago
        # often has none yet; sync.py fills that from the CISA advisory and
        # relabels the source, so the page can say which it is showing.
        "cvss_source": "nvd" if score is not None else None,
        "severity": severity_label(score),
        "sector": sector,
        "matched_keyword": matched_keyword,
        "cpe_vendor": cpe_vendor,
        "cpe_product": cpe_product,
        "published_at": _parse_dt(cve.get("published")),
        "last_modified": _parse_dt(cve.get("lastModified")),
    }


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


async def _collect(client: httpx.AsyncClient, date_param_pair: dict) -> dict[str, dict]:
    """Run every keyword query for a single date window; dedupe by CVE id."""
    from .classification import NVD_KEYWORDS

    records: dict[str, dict] = {}
    for kw in NVD_KEYWORDS:
        params = {"keywordSearch": kw, **date_param_pair}
        try:
            items = await _paginate(client, params)
        except Exception as exc:  # noqa: BLE001
            log.warning("keyword '%s' failed after retries: %s", kw, exc)
            continue
        for item in items:
            rec = build_record(item)
            records[rec["cve_id"]] = rec
        await asyncio.sleep(INTER_REQUEST_DELAY)
    return records


async def fetch_backfill(days: int = 90) -> list[dict]:
    """Full backfill: CVEs published in the last `days` days (chunked)."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    all_records: dict[str, dict] = {}
    async with httpx.AsyncClient() as client:
        for win_start, win_end in chunk_ranges(start, now):
            log.info("backfill window %s → %s", _fmt(win_start), _fmt(win_end))
            window = await _collect(
                client,
                {"pubStartDate": _fmt(win_start), "pubEndDate": _fmt(win_end)},
            )
            all_records.update(window)
    return list(all_records.values())


async def fetch_incremental(since: datetime) -> list[dict]:
    """Incremental: CVEs modified since `since` (chunked at 120 days)."""
    now = datetime.now(timezone.utc)
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    all_records: dict[str, dict] = {}
    async with httpx.AsyncClient() as client:
        for win_start, win_end in chunk_ranges(since, now):
            log.info("incremental window %s → %s", _fmt(win_start), _fmt(win_end))
            window = await _collect(
                client,
                {
                    "lastModStartDate": _fmt(win_start),
                    "lastModEndDate": _fmt(win_end),
                },
            )
            all_records.update(window)
    return list(all_records.values())


async def fetch_by_ids(
    cve_ids: list[str],
) -> tuple[list[dict], list[str], list[str]]:
    """Fetch specific CVEs by exact id.

    NVD's `cveId` parameter takes one id per request, so this is paced by the
    same INTER_REQUEST_DELAY as every other call here — 0.6s with an API key,
    6s without, which is inside NVD's published limits either way.

    A bulk date-range fetch would be fewer requests, but the last 90 days hold
    over 50,000 CVEs and we want a few hundred of them; asking for exactly the
    ids an advisory named is far less traffic, and it never guesses.

    Returns (records, not_found, failed). `not_found` are ids NVD has no entry
    for; `failed` are ids whose request did not succeed after retries, which
    are kept separate so a network problem is never recorded as "no such CVE".
    """
    records: list[dict] = []
    not_found: list[str] = []
    failed: list[str] = []

    async with httpx.AsyncClient() as client:
        for i, cve_id in enumerate(cve_ids):
            if i:
                await asyncio.sleep(INTER_REQUEST_DELAY)
            try:
                data = await _get(client, {"cveId": cve_id})
            except Exception as exc:  # noqa: BLE001 - retries are inside _get
                log.warning("NVD lookup failed for %s: %s", cve_id, exc)
                failed.append(cve_id)
                continue
            items = data.get("vulnerabilities") or []
            if not items:
                not_found.append(cve_id)
                continue
            records.append(build_record(items[0]))

    return records, not_found, failed
