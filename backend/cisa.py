"""CISA ICS advisories (CSAF) as a sector-classification source.

CISA publishes every ICS advisory as a CSAF 2.0 document in
github.com/cisagov/CSAF. Each document carries the critical-infrastructure
sectors the affected product is deployed in, which is an *authoritative*
statement from the vendor's regulator — far better evidence than a CPE vendor
or a description keyword, so it is consulted first (see sync.resolve_sectors).

Where the sector lives
----------------------
`document.notes[]` holds an entry with `category: "other"` and
`title: "Critical infrastructure sectors"`. Its `text` is a comma-separated
list of official sector names. Verified against all 1038 advisories published
in 2025 and 2026: every one of them carries this note.

The CVE IDs live in `vulnerabilities[].cve`. We match on that exact string and
never infer a CVE from a vendor or product name.

Fetching
--------
`changes.csv` lists every advisory file with the time it last changed, so after
the first run only genuinely changed advisories are downloaded.
"""
from __future__ import annotations

import asyncio
import csv
import io
import logging
from dataclasses import dataclass
from datetime import date, datetime

import httpx

log = logging.getLogger("cisa")

BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white"
CHANGES_URL = f"{BASE}/changes.csv"
# The public advisory page a person can actually read, as opposed to the raw
# JSON. CISA serves it at a predictable path from the advisory ID.
ADVISORY_PAGE = "https://www.cisa.gov/news-events/ics-advisories/{id_lower}"

RETRY_ATTEMPTS = 3
RETRY_BASE_DELAY = 2.0
REQUEST_TIMEOUT = 30.0
# How many advisory files to pull at once. Deliberately modest: this is a
# courtesy limit on someone else's public repository, not a throughput target.
CONCURRENCY = 8

SECTOR_NOTE_TITLE = "Critical infrastructure sectors"

# Only these four CISA sectors map onto ours. Everything else (Critical
# Manufacturing, Transportation Systems, Healthcare...) is deliberately
# ignored: a CVE in one of those is not evidence for any sector we track, and
# falls through to the CPE and keyword rules instead.
#
# CISA writes the water sector two ways across its own advisories — "Water and
# Wastewater Systems" (40 advisories in 2025-26) and "Water and Wastewater"
# (58) — so both spellings of that one official sector are accepted. No other
# normalisation is done: a name we do not recognise is left alone.
CISA_SECTOR_MAP = {
    "energy": "Energy",
    "financial services": "Finance",
    "water and wastewater systems": "Water",
    "water and wastewater": "Water",
    "communications": "Telecom",
}


@dataclass(frozen=True)
class Advisory:
    """One CISA ICS advisory, reduced to what we store."""

    advisory_id: str
    title: str
    release_date: date | None
    url: str
    cve_ids: tuple[str, ...]
    sectors: tuple[str, ...]      # our names, e.g. ("Energy", "Telecom")
    raw_sectors: str              # exactly what CISA wrote, for auditing
    # {cve_id: base_score}. Only used when NVD has no score for that CVE yet,
    # which is common for a CVE published in the last few days.
    cve_scores: dict[str, float]


def map_sectors(note_text: str | None) -> tuple[tuple[str, ...], str]:
    """Map CISA's sector note onto our four sectors.

    The note is a comma-separated list. Several official names contain the
    word "and" ("Food and Agriculture", "Water and Wastewater"), so the text
    is split on commas only and each piece matched whole against the map —
    never by substring, which would let "Water and Wastewater" match inside
    an unrelated name.
    """
    raw = (note_text or "").strip()
    found: set[str] = set()
    for piece in raw.split(","):
        key = " ".join(piece.split()).strip().rstrip(".").lower()
        ours = CISA_SECTOR_MAP.get(key)
        if ours:
            found.add(ours)
    return tuple(sorted(found)), raw


def _release_date(doc: dict) -> date | None:
    tracking = doc.get("tracking") or {}
    for key in ("initial_release_date", "current_release_date"):
        value = tracking.get(key)
        if not value:
            continue
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")).date()
        except ValueError:
            continue
    return None


def parse_advisory(payload: dict) -> Advisory | None:
    """Turn one CSAF document into an Advisory, or None if it is unusable."""
    doc = (payload or {}).get("document") or {}
    tracking = doc.get("tracking") or {}
    advisory_id = (tracking.get("id") or "").strip()
    if not advisory_id:
        return None

    note_text = next(
        (n.get("text") for n in doc.get("notes") or []
         if (n.get("title") or "").strip() == SECTOR_NOTE_TITLE),
        None,
    )
    sectors, raw = map_sectors(note_text)

    cves: list[str] = []
    scores: dict[str, float] = {}
    for vuln in payload.get("vulnerabilities") or []:
        cve = (vuln.get("cve") or "").strip().upper()
        # Exact CVE IDs only. Never derive one from a product or vendor name.
        if not cve.startswith("CVE-"):
            continue
        if cve not in cves:
            cves.append(cve)
        score = _base_score(vuln)
        # Several score blocks can cover different products; keep the highest,
        # which is the one an advisory's own summary leads with.
        if score is not None and score > scores.get(cve, -1.0):
            scores[cve] = score

    return Advisory(
        advisory_id=advisory_id,
        title=(doc.get("title") or "").strip()[:500],
        release_date=_release_date(doc),
        url=ADVISORY_PAGE.format(id_lower=advisory_id.lower()),
        cve_ids=tuple(cves),
        sectors=sectors,
        raw_sectors=raw[:500],
        cve_scores=scores,
    )


def _base_score(vuln: dict) -> float | None:
    """The CVSS base score a CSAF advisory published for one vulnerability.

    CSAF can carry v2, v3 and v4 blocks. We prefer the newest present, because
    that is the one CISA leads with, and we accept only a number in range —
    a malformed block is treated as no score rather than as a zero.
    """
    best: float | None = None
    for block in vuln.get("scores") or []:
        for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
            metric = block.get(key)
            if not isinstance(metric, dict):
                continue
            raw = metric.get("baseScore")
            try:
                value = float(raw)
            except (TypeError, ValueError):
                continue
            if 0.0 <= value <= 10.0 and (best is None or value > best):
                best = value
            break      # newest version present in this block wins
    return best


def parse_changes(text: str) -> list[tuple[str, datetime]]:
    """Parse changes.csv into (relative path, last changed) pairs."""
    out: list[tuple[str, datetime]] = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2:
            continue
        path, stamp = row[0].strip(), row[1].strip()
        if not path.endswith(".json"):
            continue
        try:
            changed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            continue
        out.append((path, changed))
    return out


async def _get(client: httpx.AsyncClient, url: str) -> httpx.Response:
    """GET with exponential backoff. Raises the last error if all attempts fail."""
    last: Exception | None = None
    for attempt in range(RETRY_ATTEMPTS):
        try:
            response = await client.get(url, timeout=REQUEST_TIMEOUT)
            response.raise_for_status()
            return response
        except Exception as exc:  # noqa: BLE001 - retried, then re-raised
            last = exc
            if attempt < RETRY_ATTEMPTS - 1:
                await asyncio.sleep(RETRY_BASE_DELAY * (2 ** attempt))
    raise last  # type: ignore[misc]


async def fetch_changes(client: httpx.AsyncClient) -> list[tuple[str, datetime]]:
    response = await _get(client, CHANGES_URL)
    rows = parse_changes(response.text)
    if not rows:
        # An empty changes.csv would otherwise read as "nothing to import",
        # which is indistinguishable from a bad download. Refuse it.
        raise ValueError("changes.csv came back with no usable rows")
    return rows


async def fetch_advisories(
    client: httpx.AsyncClient, paths: list[str]
) -> tuple[list[Advisory], int]:
    """Download and parse the given advisory paths.

    Returns the advisories that parsed and the number that failed. A handful of
    failures is tolerated by the caller; they simply keep their stored values.
    """
    semaphore = asyncio.Semaphore(CONCURRENCY)
    failures = 0

    async def one(path: str) -> Advisory | None:
        nonlocal failures
        async with semaphore:
            try:
                response = await _get(client, f"{BASE}/{path}")
                return parse_advisory(response.json())
            except Exception as exc:  # noqa: BLE001
                failures += 1
                log.warning("CISA advisory %s could not be read: %s", path, exc)
                return None

    results = await asyncio.gather(*(one(p) for p in paths))
    return [a for a in results if a is not None], failures
