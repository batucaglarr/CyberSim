"""MITRE ATT&CK for ICS loader.

Downloads the ICS attack bundle from github.com/mitre/cti.

Tactics come from each technique's ``kill_chain_phases`` entries whose
``kill_chain_name`` is ``mitre-ics-attack``. A technique can belong to several
tactics, so every one of them is kept — an earlier version of this app stored
only ``kill_chain_phases[0]`` and so filed techniques under a tactic they do
not belong to (Denial of Control showed up under Collection). Revoked and
deprecated techniques are skipped entirely.
"""
from __future__ import annotations

import httpx

from .classification import SECTOR_KEYWORDS
from .logging_config import get_logger

log = get_logger("mitre")

MITRE_ICS_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json"
)
ICS_KILL_CHAIN = "mitre-ics-attack"

# The tactics of ATT&CK for ICS in the order an intrusion unfolds: getting in on
# the left, physical impact on the right. Keys are the STIX phase_name slugs.
# Two labels are shortened ("Inhibit response", "Impair control") to match the
# column headings in the design.
TACTIC_ORDER: list[tuple[str, str]] = [
    ("initial-access", "Initial access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege escalation"),
    ("evasion", "Evasion"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and control"),
    ("inhibit-response-function", "Inhibit response"),
    ("impair-process-control", "Impair control"),
    ("impact", "Impact"),
]
TACTIC_NAMES = dict(TACTIC_ORDER)
TACTIC_POSITION = {slug: i for i, (slug, _) in enumerate(TACTIC_ORDER)}


def tactic_label(slug: str) -> str:
    """Human label for a tactic slug, falling back to a title-cased slug."""
    return TACTIC_NAMES.get(slug) or slug.replace("-", " ").capitalize()


def technique_url(technique_id: str) -> str:
    """Canonical MITRE page for a technique, handling sub-technique ids."""
    parts = technique_id.split(".")
    return "https://attack.mitre.org/techniques/" + "/".join(parts) + "/"


def _external_id(t: dict) -> str:
    return next(
        (r["external_id"] for r in t.get("external_references", [])
         if r.get("source_name") == "mitre-attack"),
        "",
    )


def _tactics(t: dict) -> list[str]:
    """Every ICS tactic this technique belongs to, in kill-chain order."""
    slugs = [
        p.get("phase_name")
        for p in t.get("kill_chain_phases", [])
        if p.get("kill_chain_name") == ICS_KILL_CHAIN and p.get("phase_name")
    ]
    # De-duplicate while sorting into the canonical order; unknown slugs go last
    # so a new tactic added upstream still appears instead of being dropped.
    unique = sorted(set(slugs), key=lambda s: (TACTIC_POSITION.get(s, 99), s))
    return unique


def _is_retired(t: dict) -> bool:
    return bool(t.get("revoked", False)) or bool(t.get("x_mitre_deprecated", False))


async def fetch_mitre_techniques() -> list[dict]:
    """Return a list of technique records ready to UPSERT into mitre_techniques."""
    async with httpx.AsyncClient() as client:
        r = await client.get(MITRE_ICS_URL, timeout=60)
        r.raise_for_status()
        bundle = r.json()

    techniques = [
        o for o in bundle.get("objects", [])
        if o.get("type") == "attack-pattern" and not _is_retired(o)
    ]

    records: list[dict] = []
    skipped_no_tactic = 0
    for t in techniques:
        tech_id = _external_id(t)
        if not tech_id:
            continue

        name = t.get("name", "")
        desc = t.get("description", "") or " ".join(
            ref.get("description", "") for ref in t.get("external_references", [])
        )
        tactics = _tactics(t)
        if not tactics:
            skipped_no_tactic += 1
            continue

        combined = (name + " " + desc).lower()
        sectors = [
            s for s, kws in SECTOR_KEYWORDS.items()
            if any(kw in combined for kw in kws)
        ]

        records.append({
            "technique_id": tech_id,
            "name": name,
            # First tactic only, for the legacy single-value column.
            "tactic": tactics[0],
            "tactics": tactics,
            "description": (desc or "")[:2000],
            # No keyword match means no sector — not a silent default to Energy.
            "sectors": sectors,
        })

    if skipped_no_tactic:
        log.warning(
            "%d techniques had no %s tactic and were skipped",
            skipped_no_tactic, ICS_KILL_CHAIN,
        )
    log.info("parsed %d MITRE ICS techniques", len(records))
    return records
