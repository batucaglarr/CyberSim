"""Exploitation enrichment: CISA KEV and FIRST EPSS.

Two independent sources, both keyed on CVE ID:

* **CISA KEV** — the Known Exploited Vulnerabilities catalogue. One download of
  the whole catalogue per run; we match our stored CVE IDs against it. A CVE
  being in KEV is a statement of fact ("attackers are using this"), so it is the
  only thing in the UI allowed to use orange.
* **FIRST EPSS** — the Exploit Prediction Scoring System: the probability a CVE
  will be exploited in the next 30 days. Queried in batches of CVE IDs.

API limits, checked against the published documentation on 2026-12-26:

* ``cve`` — "Multiple values are supported separated by commas. The maximum size
  accepted for this parameter is 2000 characters (including commas)." We build
  batches against that character budget (with headroom) rather than a guessed
  item count, because CVE IDs vary in length.
* ``limit`` — a global FIRST API parameter, "an integer number between 0 and
  10,000", defaulting to 100. A batch can exceed 100 IDs, so we always send an
  explicit ``limit`` and page with ``offset`` if the envelope reports more.
* Rate limit — "Public endpoints without authentication are limited to 1000
  requests per minute." A full run over a few thousand CVEs is a handful of
  requests, so we stay far inside it, with a small pause between calls.

Neither function raises on a data problem it can describe; both raise only when
they could not get usable data at all, so the caller can log the failure and
leave existing values untouched.
"""
from __future__ import annotations

import asyncio
from datetime import date, datetime
from decimal import Decimal, InvalidOperation

import httpx

from .logging_config import get_logger

log = get_logger("enrich")

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"

# Documented ceiling is 2000 characters including commas; stay under it.
EPSS_MAX_PARAM_CHARS = 1800
# Documented ceiling is 10,000 records per request.
EPSS_MAX_LIMIT = 10_000
RETRY_ATTEMPTS = 3
# Well inside the documented 1000 requests/minute for public endpoints.
INTER_REQUEST_DELAY = 0.3
KEV_TIMEOUT = 120.0
EPSS_TIMEOUT = 60.0


async def _get_json(
    client: httpx.AsyncClient, url: str, params: dict | None = None, timeout: float = 60.0
) -> dict:
    """GET one JSON document with exponential-backoff retry."""
    last_exc: Exception | None = None
    for attempt in range(RETRY_ATTEMPTS):
        try:
            r = await client.get(url, params=params, timeout=timeout)
            r.raise_for_status()
            return r.json()
        except Exception as exc:  # noqa: BLE001 — every failure is retried
            last_exc = exc
            if attempt < RETRY_ATTEMPTS - 1:
                backoff = 2 ** attempt  # 1s, 2s
                log.warning(
                    "%s request failed (attempt %d/%d): %s — retrying in %ds",
                    url, attempt + 1, RETRY_ATTEMPTS, exc, backoff,
                )
                await asyncio.sleep(backoff)
    assert last_exc is not None
    raise last_exc


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


# ─── CISA KEV ─────────────────────────────────────────────────────
async def fetch_kev() -> dict[str, date | None]:
    """Download the KEV catalogue and return {cve_id: date_added}.

    One request for the whole catalogue — matching happens locally against our
    stored IDs. Raises if the catalogue could not be downloaded or parsed, so
    the caller can leave the existing kev flags alone.
    """
    async with httpx.AsyncClient() as client:
        payload = await _get_json(client, KEV_URL, timeout=KEV_TIMEOUT)

    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise ValueError("KEV catalogue contained no vulnerabilities array")

    catalogue: dict[str, date | None] = {}
    for v in vulns:
        cve_id = (v.get("cveID") or "").strip().upper()
        if cve_id:
            catalogue[cve_id] = _parse_date(v.get("dateAdded"))

    if not catalogue:
        raise ValueError("KEV catalogue produced no usable CVE IDs")

    log.info(
        "KEV catalogue %s released %s | %d entries",
        payload.get("catalogVersion"), payload.get("dateReleased"), len(catalogue),
    )
    return catalogue


# ─── FIRST EPSS ───────────────────────────────────────────────────
def batch_ids(cve_ids: list[str], budget: int = EPSS_MAX_PARAM_CHARS) -> list[list[str]]:
    """Split CVE IDs into batches that fit the documented character budget.

    The EPSS `cve` parameter is limited by total characters including commas,
    not by item count, so batching is done against that budget. An ID longer
    than the whole budget would never fit and is dropped with a warning rather
    than producing a request that is certain to fail.
    """
    batches: list[list[str]] = []
    current: list[str] = []
    length = 0
    for cve_id in cve_ids:
        if len(cve_id) > budget:
            log.warning("skipping over-long CVE id %r", cve_id)
            continue
        # +1 for the comma that joins this id to the previous one.
        addition = len(cve_id) + (1 if current else 0)
        if length + addition > budget:
            batches.append(current)
            current = [cve_id]
            length = len(cve_id)
        else:
            current.append(cve_id)
            length += addition
    if current:
        batches.append(current)
    return batches


def _to_decimal(value: object) -> Decimal | None:
    """Parse an EPSS probability into a Decimal, or None when unusable.

    Stored as numeric(6,5), so values are quantized to 5 decimal places. A
    missing or malformed value becomes None — never 0, which would read as
    "certainly not exploited".
    """
    if value is None or value == "":
        return None
    try:
        parsed = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    if parsed < 0 or parsed > 1:
        return None
    return parsed.quantize(Decimal("0.00001"))


async def fetch_epss(cve_ids: list[str]) -> dict[str, dict]:
    """Return {cve_id: {"epss": Decimal, "percentile": Decimal}} for the IDs given.

    CVEs with no EPSS estimate are simply absent from the result — the caller
    must leave those rows NULL rather than writing 0.

    A batch that fails after its retries is logged and skipped; the rest still
    return. Raises only if every batch failed, which means the source was
    unusable and the caller should keep the values it already has.
    """
    if not cve_ids:
        return {}

    batches = batch_ids(cve_ids)
    scores: dict[str, dict] = {}
    failed = 0

    async with httpx.AsyncClient() as client:
        for i, batch in enumerate(batches):
            try:
                rows = await _fetch_epss_batch(client, batch)
            except Exception as exc:  # noqa: BLE001 — one bad batch must not sink the run
                failed += 1
                log.warning(
                    "EPSS batch %d/%d (%d ids) failed after retries: %s",
                    i + 1, len(batches), len(batch), exc,
                )
                continue
            for row in rows:
                cve_id = (row.get("cve") or "").strip().upper()
                epss = _to_decimal(row.get("epss"))
                if not cve_id or epss is None:
                    continue
                scores[cve_id] = {
                    "epss": epss,
                    "percentile": _to_decimal(row.get("percentile")),
                }
            if i < len(batches) - 1:
                await asyncio.sleep(INTER_REQUEST_DELAY)

    if failed and failed == len(batches):
        raise RuntimeError(f"every EPSS batch failed ({failed}/{len(batches)})")
    if failed:
        log.warning("EPSS: %d of %d batches failed", failed, len(batches))

    log.info("EPSS returned estimates for %d of %d CVEs", len(scores), len(cve_ids))
    return scores


async def _fetch_epss_batch(client: httpx.AsyncClient, batch: list[str]) -> list[dict]:
    """Fetch one batch, following `offset` paging if the envelope reports more."""
    rows: list[dict] = []
    offset = 0
    while True:
        payload = await _get_json(
            client,
            EPSS_URL,
            params={
                "cve": ",".join(batch),
                # Default page size is 100, which is smaller than a batch.
                "limit": min(len(batch), EPSS_MAX_LIMIT),
                "offset": offset,
            },
            timeout=EPSS_TIMEOUT,
        )
        data = payload.get("data") or []
        rows.extend(data)
        total = payload.get("total")
        offset += len(data)
        if not data or not isinstance(total, int) or offset >= total:
            break
        await asyncio.sleep(INTER_REQUEST_DELAY)
    return rows


def kev_updates(
    stored: list[tuple[str, bool, date | None]], catalogue: dict[str, date | None]
) -> list[dict]:
    """Work out the minimal set of kev flag changes for the stored CVEs.

    `stored` is (cve_id, current_kev, current_kev_date_added). The catalogue is
    authoritative and complete, so a CVE absent from it is genuinely not known
    to be exploited and is set back to false. Rows already correct are left out
    so a run that changes nothing writes nothing.
    """
    updates: list[dict] = []
    for cve_id, current_kev, current_date in stored:
        in_kev = cve_id in catalogue
        new_date = catalogue.get(cve_id) if in_kev else None
        if bool(current_kev) == in_kev and current_date == new_date:
            continue
        updates.append({"b_id": cve_id, "b_kev": in_kev, "b_date": new_date})
    return updates


def utcnow() -> datetime:
    from datetime import timezone

    return datetime.now(timezone.utc)
