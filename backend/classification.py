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

# ─── CPE vendor / product classification ─────────────────────────
# A CPE vendor from the NVD `configurations` block is a far stronger signal than
# a description keyword, so it is checked first and outranks keyword matching.
#
# Vendors that sell cleanly into a single critical-infrastructure sector. Keys
# are normalized CPE vendor tokens (lowercase, underscored) as they appear in
# cpe:2.3:a:<vendor>:<product>:...
VENDOR_SECTOR = {
    # Energy — power-grid / protection specific
    "hitachi_energy": "Energy",
    "schweitzer": "Energy",
    "schweitzer_engineering_laboratories": "Energy",
    # Telecom / network infrastructure (carriers, VoIP, network security)
    "cisco": "Telecom", "nokia": "Telecom", "ericsson": "Telecom",
    "juniper": "Telecom", "juniper_networks": "Telecom",
    "huawei": "Telecom", "zte": "Telecom",
    "ribbon": "Telecom", "ribbon_communications": "Telecom",
    "mitel": "Telecom", "avaya": "Telecom",
    "sangoma": "Telecom", "asterisk": "Telecom", "digium": "Telecom",
    "freeswitch": "Telecom", "signalwire": "Telecom",   # VoIP softswitch (from diagnosis)
    "paloaltonetworks": "Telecom", "palo_alto_networks": "Telecom",
    "pfsense": "Telecom", "netgate": "Telecom", "fortinet": "Telecom",  # firewalls (from diagnosis)
    # Finance — core banking / payments
    "temenos": "Finance", "finastra": "Finance", "fis": "Finance",
    "fiserv": "Finance", "jack_henry": "Finance", "swift": "Finance",
    "flexcube": "Finance",
    # Water — water-infrastructure specific
    "ovarro": "Water", "mueller": "Water", "mueller_water_products": "Water",
    "badger_meter": "Water",
}

# Vendors that genuinely sell into more than one sector (e.g. the big ICS/OT
# automation houses serve both Energy and Water). We do NOT split them
# arbitrarily — the candidate set is resolved by product name / description, and
# the CVE is left unclassified if neither resolves it.
AMBIGUOUS_VENDOR_SECTORS = {
    "siemens": {"Energy", "Water"},
    "schneider_electric": {"Energy", "Water"},
    "rockwell_automation": {"Energy", "Water"},
    "abb": {"Energy", "Water"},
    "ge": {"Energy", "Water"}, "general_electric": {"Energy", "Water"},
    "emerson": {"Energy", "Water"}, "honeywell": {"Energy", "Water"},
    "yokogawa": {"Energy", "Water"}, "mitsubishi_electric": {"Energy", "Water"},
    "omron": {"Energy", "Water"}, "eaton": {"Energy", "Water"},
    "phoenix_contact": {"Energy", "Water"}, "wago": {"Energy", "Water"},
    "beckhoff": {"Energy", "Water"}, "codesys": {"Energy", "Water"},
    "moxa": {"Energy", "Water"}, "advantech": {"Energy", "Water"},
    "delta_electronics": {"Energy", "Water"},
    # multi-utility metering (electric / gas / water)
    "sensus": {"Energy", "Water"}, "itron": {"Energy", "Water"},
    "trimble": {"Energy", "Water"},
}

# Product-name substrings → sector. Used to (a) disambiguate ambiguous vendors
# and (b) recover sector-relevant products from otherwise generic vendors such
# as Oracle (e.g. communications_billing_and_revenue_management → Telecom).
PRODUCT_SECTOR_TERMS = {
    "Energy": ["scada", "power", "grid", "substation", "energy", "electric",
               "distribution_management", "derms", "relay"],
    "Water": ["water", "wastewater", "wwtp", "sewage", "desalination", "hydro"],
    "Telecom": ["telecom", "voip", "sip", "pbx", "softswitch", "session_border",
                "billing_and_revenue", "charging", "lte", "5g", "router"],
    "Finance": ["bank", "payment", "financial", "flexcube", "trading",
                "core_banking", "brokerage"],
}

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


def _keyword_classify(
    text: str, restrict: set[str] | None = None
) -> tuple[str | None, str | None]:
    """Best-scoring sector from description keywords (specificity-weighted).

    When `restrict` is given, only those sectors are considered — used to
    disambiguate an ambiguous vendor among its candidate sectors.
    Returns (sector, matched_keyword) or (None, None).
    """
    scored = _score_sectors(text)
    if restrict is not None:
        scored = {s: info for s, info in scored.items() if s in restrict}
    if not scored:
        return None, None

    def sort_key(item: tuple[str, dict]):
        sector, info = item
        return (
            info["score"],
            _kw_weight(info["best"]),
            len(info["best"]),
            -_SECTOR_ORDER.index(sector),
        )

    winner, info = max(scored.items(), key=sort_key)
    return winner, info["best"].strip()


def _product_sector(
    product: str, restrict: set[str] | None = None
) -> tuple[str | None, str | None]:
    """Match a CPE product string against PRODUCT_SECTOR_TERMS.

    When `restrict` is given, only those sectors are candidates. Returns the
    single matching sector, or None if zero or more-than-one sector matches
    (ambiguous product → leave for the next layer / unclassified).
    """
    prod = product.lower()
    hits: dict[str, str] = {}
    for sector, terms in PRODUCT_SECTOR_TERMS.items():
        if restrict is not None and sector not in restrict:
            continue
        for term in terms:
            if term in prod:
                hits[sector] = term
                break
    if len(hits) == 1:
        sector, term = next(iter(hits.items()))
        return sector, term
    return None, None


def classify(
    text: str, vendor: str | None = None, product: str | None = None
) -> tuple[str | None, str | None, str | None]:
    """Assign the single best sector for a CVE.

    Priority:
      1. CPE vendor — the strongest signal, outranks any keyword.
         * unambiguous vendor → its sector (source "vendor")
         * ambiguous vendor (multi-sector) → resolve among candidates by product
           name, then by description terms; unresolved stays unclassified (never
           guessed) (source "vendor")
      2. CPE product term for an otherwise-generic vendor (source "product")
      3. Description keyword scoring (source "keyword")
      4. Otherwise unclassified.

    Returns (sector, matched_token, source) where source ∈
    {"vendor", "product", "keyword"} or (None, None, None).
    """
    text = text or ""
    vendor_l = (vendor or "").lower().strip()
    product_l = (product or "").lower().strip()

    # 1. Vendor signal — strongest.
    if vendor_l:
        if vendor_l in VENDOR_SECTOR:
            return VENDOR_SECTOR[vendor_l], vendor_l, "vendor"
        if vendor_l in AMBIGUOUS_VENDOR_SECTORS:
            candidates = AMBIGUOUS_VENDOR_SECTORS[vendor_l]
            # (a) product disambiguation within candidates
            if product_l:
                sector, term = _product_sector(product_l, restrict=candidates)
                if sector:
                    return sector, f"{vendor_l}:{term}", "vendor"
            # (b) description disambiguation within candidates
            sector, kw = _keyword_classify(text, restrict=candidates)
            if sector:
                return sector, f"{vendor_l}:{kw}", "vendor"
            # ambiguous and unresolved → honest unclassified
            return None, None, None

    # 2. Product-level term (generic vendor like Oracle, or no vendor mapping).
    if product_l:
        sector, term = _product_sector(product_l)
        if sector:
            return sector, (f"{vendor_l}:{term}" if vendor_l else term), "product"

    # 3. Description keyword scoring.
    sector, kw = _keyword_classify(text)
    if sector:
        return sector, kw, "keyword"

    return None, None, None


def detect_sector(text: str) -> str | None:
    return classify(text)[0]


def detect_matched_keyword(text: str) -> str | None:
    """Return the token that won classification for this description, if any."""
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

        # Zero-data sector: no CVEs in the window at all. Do NOT emit a computed
        # (weight-only) risk score — that would fabricate risk from nothing.
        # Return nulls so the API/dashboard can honestly render "NO DATA".
        if n == 0:
            results[sector] = {
                "sector": sector,
                "risk_score": None,
                "cve_count": 0,
                "avg_cvss": None,
                "severity": None,
                "critical_count": 0,
            }
            continue

        avg_cvss = (score_sums[sector] / scored_n) if scored_n else 0.0
        norm_freq = n / max_count
        w = SECTOR_WEIGHTS[sector]
        # The three terms of the documented formula, unrounded. Each is already
        # a number of points out of 10 (CVSS contributes at most 5, sector
        # weight at most 3, frequency at most 2), so they are on the same scale
        # as the total and sum to it exactly.
        part_cvss = avg_cvss * 0.5
        part_weight = w * 10 * 0.3
        part_freq = norm_freq * 10 * 0.2
        composite = round(part_cvss + part_weight + part_freq, 1)
        results[sector] = {
            "sector": sector,
            "risk_score": composite,
            "cve_count": n,
            "avg_cvss": round(avg_cvss, 2),
            "severity": severity_label(composite),
            "critical_count": critical_counts[sector],
            "parts": _reconcile_parts(part_cvss, part_weight, part_freq, composite),
        }
    return results


def _reconcile_parts(
    cvss: float, weight: float, frequency: float, total: float
) -> dict[str, float]:
    """Round the three parts to 1 dp so they still add up to the total exactly.

    The formula's parts sum to the total before rounding, but rounding each of
    them independently can leave the displayed parts 0.1 off the displayed
    total ("why energy scores 8.4" has to be answered by three numbers that add
    to 8.4). The residual is given to whichever part was rounded furthest, so
    no part moves by more than one step and the total itself is never changed.
    """
    raw = {"cvss": cvss, "weight": weight, "frequency": frequency}
    rounded = {k: round(v, 1) for k, v in raw.items()}
    # Work in tenths to avoid binary floating-point noise in the comparison.
    drift = round(total * 10) - sum(round(v * 10) for v in rounded.values())
    if drift:
        step = 1 if drift > 0 else -1
        for _ in range(abs(drift)):
            # The part whose rounding moved it furthest in the opposite
            # direction absorbs the correction first.
            key = max(raw, key=lambda k: (raw[k] - rounded[k]) * step)
            rounded[key] = round(rounded[key] + step * 0.1, 1)
    return rounded
