"""Sector classification and risk-scoring logic.

This is the existing keyword list, sector-detection, severity, and risk-score
algorithm from the original in-memory implementation, kept EXACTLY as-is so the
API response shapes and numbers do not change. The sync worker and the API both
import from here — there is a single source of truth.
"""
from __future__ import annotations

# ─── Sector mapping keywords ──────────────────────────────────────
SECTOR_KEYWORDS = {
    "Energy": ["scada", "ics", "power grid", "industrial control", "siemens", "abb",
                "modbus", "dnp3", "derms", "substation", "plc", "ot ", "operational technology",
                "rockwell", "honeywell", "schneider", "ge digital", "emerson", "ics-cert",
                "plc vulnerability"],
    "Water":  ["water treatment", "water supply", "wwtp", "desalination", "wastewater",
               "water utility", "water infrastructure", "pump station", "chlorination"],
    "Finance": ["swift", "banking", "financial", "payment", "atm", "fintech", "stock exchange",
                "bank", "credit card", "trading platform", "blockchain", "cryptocurrency",
                "insurance"],
    "Telecom": ["telecom", "5g", "bgp", "ss7", "network infrastructure", "carrier", "lte", "voip",
                "cisco", "juniper", "ericsson", "nokia", "huawei", "router vulnerability",
                "firewall"],
}

SECTOR_WEIGHTS = {"Energy": 1.0, "Finance": 0.9, "Water": 0.85, "Telecom": 0.7}

# Broad, cross-sector terms that signal "some kind of OT/ICS system" but are not
# specific to Energy. On their own they must not outrank a specific keyword from
# another sector, so they contribute a reduced weight to the sector score.
BROAD_KEYWORDS = {
    "ics", "industrial control", "ot ", "operational technology",
    "ics-cert", "plc", "plc vulnerability",
}
BROAD_WEIGHT = 0.4
SPECIFIC_WEIGHT = 1.0

# Deterministic tie-break order when two sectors score equally (most critical
# first). Used only as a last resort after the specificity tie-break.
_SECTOR_ORDER = ["Energy", "Finance", "Water", "Telecom"]

NVD_KEYWORDS = [
    "SCADA", "ICS", "industrial control system",
    "power grid", "water treatment", "financial system", "telecom",
    "critical infrastructure", "ICS vulnerability", "SCADA attack",
    "OT security", "firewall vulnerability", "router exploit",
]


# ─── Sector classification ───────────────────────────────────────
def _kw_weight(kw: str) -> float:
    return BROAD_WEIGHT if kw in BROAD_KEYWORDS else SPECIFIC_WEIGHT


def _score_sectors(text: str) -> dict[str, dict]:
    """For each sector, the matched keywords and a specificity-weighted score.

    Returns {sector: {"score": float, "keywords": [...], "best": kw|None}} only
    for sectors with at least one hit.
    """
    lower = text.lower()
    result: dict[str, dict] = {}
    for sector, kws in SECTOR_KEYWORDS.items():
        matched = [kw for kw in kws if kw in lower]
        if not matched:
            continue
        score = sum(_kw_weight(kw) for kw in matched)
        # most specific (highest weight, then longest) matched keyword
        best = max(matched, key=lambda k: (_kw_weight(k), len(k)))
        result[sector] = {"score": score, "keywords": matched, "best": best}
    return result


def classify(text: str) -> tuple[str | None, str | None]:
    """Assign the single best-scoring sector for a description.

    Scored match: each sector accrues points from its matched keywords (specific
    keywords worth more than broad cross-sector terms like "ics"/"industrial
    control"). The highest-scoring sector wins; ties go to the sector with the
    more specific keyword, then to a fixed criticality order. A description that
    matches nothing stays unclassified (None) rather than defaulting to Energy.

    Returns (sector, matched_keyword).
    """
    scored = _score_sectors(text)
    if not scored:
        return None, None

    def sort_key(item: tuple[str, dict]):
        sector, info = item
        # higher score, then more specific best keyword, then fixed order
        return (
            info["score"],
            _kw_weight(info["best"]),
            len(info["best"]),
            -_SECTOR_ORDER.index(sector),
        )

    winner, info = max(scored.items(), key=sort_key)
    return winner, info["best"].strip()


def detect_sector(text: str) -> str | None:
    return classify(text)[0]


def detect_matched_keyword(text: str) -> str | None:
    """Return the keyword that won classification for this description, if any."""
    return classify(text)[1]


# ─── CVSS scoring ────────────────────────────────────────────────
# NVD 2.0 metric blocks in priority order. V4.0 is newest and preferred; V2 is
# the legacy fallback.
CVSS_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def cvss_score(cve_item: dict) -> float | None:
    """Extract the best available base score from an NVD 2.0 vulnerability item.

    Walks the metric blocks in priority order (V4.0 → V3.1 → V3.0 → V2). Within
    the first block that carries entries, a Primary (NIST-assigned) entry is
    preferred, falling back to the first Secondary (CNA-provided) entry — NVD's
    enrichment backlog means many recent CVEs carry only a CNA Secondary score.

    Returns None when no source scored the CVE. Callers store that as NULL and
    label it UNSCORED; it is never silently coerced to 0.
    """
    metrics = cve_item.get("metrics", {})
    for key in CVSS_METRIC_KEYS:
        entries = metrics.get(key, [])
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"]
        secondary = [e for e in entries if e.get("type") != "Primary"]
        for entry in primary + secondary:
            base = entry.get("cvssData", {}).get("baseScore")
            if base is not None:
                return float(base)
    return None


def severity_label(score: float | None) -> str:
    if score is None:
        return "UNSCORED"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def cve_risk_score(cvss: float | None, sector: str | None) -> float | None:
    """Per-CVE risk: CVSS weighted by the sector's criticality weight.

    Stored in cves.risk_score. Uses the same SECTOR_WEIGHTS as the sector-level
    composite so a single CVE's risk is consistent with its sector's importance.
    Unscored CVEs (no CVSS) have no risk score — returns None, never 0.
    """
    if cvss is None:
        return None
    weight = SECTOR_WEIGHTS.get(sector, 1.0)
    return round(cvss * weight, 1)


def _is_unscored(c: dict) -> bool:
    """A CVE with no CVSS from any source — excluded from averages and counts."""
    return c.get("severity") == "UNSCORED" or c.get("cvss") is None


def compute_risk_scores(cves: list[dict]) -> dict:
    """Sector-level composite risk.

    Each CVE dict must expose "sector", "cvss", and "severity" keys. CVEs with a
    None/unclassified sector are ignored (they belong to no sector), and unscored
    CVEs contribute to neither the average CVSS nor the severity counts — they are
    not treated as Low. cve_count still reflects every classified CVE in a sector;
    scored_count is the denominator behind avg_cvss.
    """
    counts: dict = {s: 0 for s in SECTOR_KEYWORDS}
    scored_counts: dict = {s: 0 for s in SECTOR_KEYWORDS}
    score_sums: dict = {s: 0.0 for s in SECTOR_KEYWORDS}
    critical_counts: dict = {s: 0 for s in SECTOR_KEYWORDS}

    for c in cves:
        s = c["sector"]
        if s is None or s not in counts:
            continue  # unclassified CVEs belong to no sector
        counts[s] += 1
        if not _is_unscored(c):
            score_sums[s] += c["cvss"]
            scored_counts[s] += 1
            if c.get("severity") == "CRITICAL":
                critical_counts[s] += 1

    max_count = max(counts.values()) if any(counts.values()) else 1

    results = {}
    for sector in SECTOR_KEYWORDS:
        n = counts[sector]
        scored_n = scored_counts[sector]
        avg_cvss = (score_sums[sector] / scored_n) if scored_n else 0.0
        norm_freq = n / max_count
        w = SECTOR_WEIGHTS[sector]
        composite = round(avg_cvss * 0.5 + w * 10 * 0.3 + norm_freq * 10 * 0.2, 1)
        results[sector] = {
            "sector": sector,
            "risk_score": composite,
            "cve_count": n,
            "avg_cvss": round(avg_cvss, 2),
            "severity": severity_label(composite),
            "critical_count": critical_counts[sector],
        }
    return results
