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

NVD_KEYWORDS = [
    "SCADA", "ICS", "industrial control system",
    "power grid", "water treatment", "financial system", "telecom",
    "critical infrastructure", "ICS vulnerability", "SCADA attack",
    "OT security", "firewall vulnerability", "router exploit",
]


# ─── Helpers ─────────────────────────────────────────────────────
def detect_sector(text: str) -> str:
    lower = text.lower()
    for sector, kws in SECTOR_KEYWORDS.items():
        if any(kw in lower for kw in kws):
            return sector
    return "Energy"  # default for ICS-heavy dataset


def cvss_score(cve_item: dict) -> float:
    metrics = cve_item.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            return entries[0].get("cvssData", {}).get("baseScore", 0.0)
    return 0.0


def severity_label(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def detect_matched_keyword(text: str) -> str | None:
    """Return the first sector keyword that matched the description, if any."""
    lower = text.lower()
    for kws in SECTOR_KEYWORDS.values():
        for kw in kws:
            if kw in lower:
                return kw.strip()
    return None


def cve_risk_score(cvss: float, sector: str) -> float:
    """Per-CVE risk: CVSS weighted by the sector's criticality weight.

    Stored in cves.risk_score. Uses the same SECTOR_WEIGHTS as the sector-level
    composite so a single CVE's risk is consistent with its sector's importance.
    """
    weight = SECTOR_WEIGHTS.get(sector, 1.0)
    return round(cvss * weight, 1)


def compute_risk_scores(cves: list[dict]) -> dict:
    """Sector-level composite risk. Identical to the original implementation.

    Each CVE dict must expose "sector", "cvss", and "severity" keys.
    """
    counts: dict = {s: 0 for s in SECTOR_KEYWORDS}
    score_sums: dict = {s: 0.0 for s in SECTOR_KEYWORDS}
    critical_counts: dict = {s: 0 for s in SECTOR_KEYWORDS}

    for c in cves:
        s = c["sector"]
        counts[s] = counts.get(s, 0) + 1
        score_sums[s] = score_sums.get(s, 0.0) + c["cvss"]
        if c.get("severity") == "CRITICAL":
            critical_counts[s] = critical_counts.get(s, 0) + 1

    max_count = max(counts.values()) if any(counts.values()) else 1

    results = {}
    for sector in SECTOR_KEYWORDS:
        n = counts[sector]
        avg_cvss = (score_sums[sector] / n) if n else 0.0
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
