"""MITRE ATT&CK for ICS loader.

Downloads the ICS attack bundle from github.com/mitre/cti and classifies each
technique into a sector using the same keyword logic as the CVE pipeline. The
original implementation assigned each technique to exactly one sector (first
match, Energy as fallback); that behavior is preserved so /api/mitre-techniques
returns an identical shape.
"""
from __future__ import annotations

import httpx

from .classification import SECTOR_KEYWORDS
from .logging_config import get_logger

log = get_logger("mitre")

MITRE_ICS_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json"
)


def _external_id(t: dict) -> str:
    return next(
        (r["external_id"] for r in t.get("external_references", [])
         if r.get("source_name") == "mitre-attack"),
        "",
    )


def _tactic(t: dict) -> str | None:
    phases = t.get("kill_chain_phases", [])
    if phases:
        return phases[0].get("phase_name")
    return None


async def fetch_mitre_techniques() -> list[dict]:
    """Return a list of technique records ready to UPSERT into mitre_techniques."""
    async with httpx.AsyncClient() as client:
        r = await client.get(MITRE_ICS_URL, timeout=60)
        r.raise_for_status()
        bundle = r.json()

    techniques = [
        o for o in bundle.get("objects", [])
        if o.get("type") == "attack-pattern" and not o.get("revoked", False)
    ]

    records: list[dict] = []
    for t in techniques:
        name = t.get("name", "")
        desc = t.get("description", "") or " ".join(
            ref.get("description", "") for ref in t.get("external_references", [])
        )
        combined = (name + " " + desc).lower()

        sector = None
        for s, kws in SECTOR_KEYWORDS.items():
            if any(kw in combined for kw in kws):
                sector = s
                break
        if sector is None:
            sector = "Energy"  # original fallback

        tech_id = _external_id(t)
        if not tech_id:
            continue
        records.append({
            "technique_id": tech_id,
            "name": name,
            "tactic": _tactic(t),
            "description": (desc or "")[:2000],
            "sectors": [sector],
        })
    log.info("parsed %d MITRE ICS techniques", len(records))
    return records
