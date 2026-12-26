"""Threat groups and documented attacks — every claim carries its source.

Each group, its country and every sector link below was checked against MITRE
ATT&CK's own group entry or a published CISA advisory. Anything that could not
be sourced is listed in UNVERIFIED and is not served: it is kept in the file so
it is on the record as deliberately withheld rather than quietly deleted.

MITRE group IDs were read from the ATT&CK STIX bundles (enterprise and ICS);
the CISA advisory IDs were checked to resolve. Nothing here is inferred from a
vendor name, a CVE, or a guess about who would plausibly attack what.
"""
from __future__ import annotations

MITRE_GROUP = "https://attack.mitre.org/groups/{gid}/"
CISA_ADVISORY = "https://www.cisa.gov/news-events/cybersecurity-advisories/{aid}"
CISA_ICS_ADVISORY = "https://www.cisa.gov/news-events/ics-advisories/{aid}"
CISA_ICS_ALERT = "https://www.cisa.gov/news-events/ics-alerts/{aid}"


def _mitre(gid: str) -> dict:
    return {"label": f"MITRE ATT&CK {gid}", "url": MITRE_GROUP.format(gid=gid)}


def _cisa(aid: str) -> dict:
    return {"label": f"CISA {aid.upper()}",
            "url": CISA_ADVISORY.format(aid=aid.lower())}


# ─── Groups ───────────────────────────────────────────────────────
# `sectors` holds only links an official source states. The map on the Overview
# lights a country when one of its groups is linked to the selected sector, so
# an unsourced link there would be a false claim about a real government.
THREAT_ACTORS = [
    {
        "name": "APT28",
        "mitre_id": "G0007",
        "country_code": "RU",
        "country": "Russia",
        # MITRE attributes APT28 to GRU 85th GTsSS, military unit 26165.
        "sectors": ["Energy"],
        "sector_sources": {"Energy": _mitre("G0007")},
        "source": _mitre("G0007"),
        "description": "Attributed by MITRE ATT&CK to Russia's GRU military "
                       "unit 26165. Its reported targets include nuclear "
                       "facilities.",
    },
    {
        "name": "Sandworm Team",
        "mitre_id": "G0034",
        "country_code": "RU",
        "country": "Russia",
        # MITRE lists "BlackEnergy (Group)" as an alias of this group, so the
        # separate BlackEnergy entry this app used to show was the same actor
        # counted twice.
        "aliases": ["BlackEnergy (Group)", "ELECTRUM", "Telebots",
                    "Voodoo Bear", "Seashell Blizzard", "APT44"],
        "sectors": ["Energy"],
        "sector_sources": {"Energy": _mitre("G0034")},
        "source": _mitre("G0034"),
        "description": "Attributed by MITRE ATT&CK to Russia's GRU unit "
                       "74455. Responsible for the attacks on Ukraine's "
                       "electric power grid.",
    },
    {
        "name": "APT41",
        "mitre_id": "G0096",
        "country_code": "CN",
        "country": "China",
        "sectors": ["Finance", "Telecom"],
        "sector_sources": {"Finance": _mitre("G0096"),
                           "Telecom": _mitre("G0096")},
        "source": _mitre("G0096"),
        "description": "Chinese state-sponsored group that also runs "
                       "financially motivated operations. MITRE ATT&CK names "
                       "telecom and finance among its targets.",
    },
    {
        "name": "Volt Typhoon",
        "mitre_id": "G1017",
        "country_code": "CN",
        "country": "China",
        # CISA AA24-038A names the sectors explicitly: Communications, Energy,
        # Transportation Systems, and Water and Wastewater Systems.
        "sectors": ["Energy", "Telecom", "Water"],
        "sector_sources": {"Energy": _cisa("aa24-038a"),
                           "Telecom": _cisa("aa24-038a"),
                           "Water": _cisa("aa24-038a")},
        "source": _mitre("G1017"),
        "description": "PRC state-sponsored actor pre-positioning in US "
                       "critical infrastructure. CISA AA24-038A names "
                       "communications, energy and water and wastewater "
                       "systems among the sectors compromised.",
    },
    {
        "name": "APT33",
        "mitre_id": "G0064",
        "country_code": "IR",
        "country": "Iran",
        "sectors": ["Energy"],
        "sector_sources": {"Energy": _mitre("G0064")},
        "source": _mitre("G0064"),
        "description": "Suspected Iranian group. MITRE ATT&CK records a "
                       "particular interest in the aviation and energy "
                       "sectors.",
    },
    {
        "name": "CyberAv3ngers",
        "mitre_id": "G1027",
        "country_code": "IR",
        "country": "Iran",
        # Attributed by MITRE to the IRGC Cyber-Electronic Command; CISA
        # AA23-335A covers the attacks on water and wastewater facilities.
        "sectors": ["Water", "Energy"],
        "sector_sources": {"Water": _cisa("aa23-335a"),
                           "Energy": _mitre("G1027")},
        "source": _mitre("G1027"),
        "description": "Iranian group attributed by MITRE ATT&CK to the "
                       "IRGC Cyber-Electronic Command. CISA AA23-335A "
                       "documents its compromise of Unitronics PLCs at US "
                       "water and wastewater facilities.",
    },
    {
        "name": "Lazarus Group",
        "mitre_id": "G0032",
        "country_code": "KP",
        "country": "North Korea",
        "sectors": ["Finance"],
        "sector_sources": {"Finance": _mitre("G0032")},
        "source": _mitre("G0032"),
        "description": "North Korean group attributed to the Reconnaissance "
                       "General Bureau, known for intrusions against "
                       "financial institutions.",
    },
    {
        "name": "Kimsuky",
        "mitre_id": "G0094",
        "country_code": "KP",
        "country": "North Korea",
        "sectors": ["Energy"],
        "sector_sources": {"Energy": _mitre("G0094")},
        "source": _mitre("G0094"),
        "description": "DPRK cyber-espionage group. MITRE ATT&CK records "
                       "targeting of nuclear research organisations.",
    },
]


# ─── Withheld on this branch ──────────────────────────────────────
# Claims the previous actor list made that no official source supports. They
# are not served anywhere; this list exists so the removal is auditable.
UNVERIFIED = [
    ("APT28", "Finance", "no MITRE or CISA source links APT28 to finance"),
    ("APT28", "Telecom", "no MITRE or CISA source links APT28 to telecom"),
    ("APT41", "Energy", "MITRE names telecom and finance, not energy"),
    ("Sandworm Team", "Water",
     "MITRE records electric power; the 2024 attacks on water utilities are "
     "attributed to pro-Russia hacktivists, not to Sandworm"),
    ("Sandworm Team", "Telecom", "no official advisory attributes a telecom "
     "intrusion to Sandworm"),
    ("APT33", "Finance", "MITRE names aviation and energy, not finance"),
    ("Lazarus Group", "Telecom", "MITRE names financial institutions, not telecom"),
    ("Kimsuky", "Finance", "MITRE names government, education and research, "
     "not finance"),
    ("BlackEnergy Group", "*",
     "merged into Sandworm Team: MITRE lists 'BlackEnergy (Group)' as an "
     "alias of G0034, so it was the same actor shown twice"),
    ("*", "recent_cves",
     "every per-actor CVE list was dropped: MITRE ATT&CK does not map groups "
     "to CVE IDs and no advisory supported the pairings that were shown"),
]


# ─── Documented attacks ───────────────────────────────────────────
# History only. These never touch a risk score: the score is computed from
# recent CVEs and nothing here feeds into it.
KNOWN_ATTACKS = {
    "Water": [
        {
            "date": "2023-11-25",
            "group": "CyberAv3ngers",
            "what": "Compromised Unitronics Vision series PLCs at US water "
                    "and wastewater facilities, including the Municipal Water "
                    "Authority of Aliquippa, by using the devices' default "
                    "password on an internet-exposed port.",
            "cve": "CVE-2023-6448",
            "source": _cisa("aa23-335a"),
        },
        {
            "date": "2023-12-14",
            "group": "CyberAv3ngers",
            "what": "CISA advisory for the Unitronics Vision PLC weakness "
                    "used in those attacks: the device ships with a default "
                    "administrative password (CVE-2023-6448).",
            "cve": "CVE-2023-6448",
            "source": {"label": "CISA ICSA-23-348-01",
                       "url": CISA_ICS_ADVISORY.format(aid="icsa-23-348-01")},
        },
        {
            "date": "2024-02-07",
            "group": "Volt Typhoon",
            "what": "CISA reported PRC state-sponsored actors maintaining "
                    "persistent access to US critical infrastructure, naming "
                    "the Water and Wastewater Systems sector among those "
                    "compromised.",
            "cve": None,
            "source": _cisa("aa24-038a"),
        },
    ],
    "Energy": [
        {
            "date": "2016-02-25",
            "group": "Sandworm Team",
            "what": "Cyber attack on Ukrainian electricity distribution "
                    "companies that disconnected substations and left "
                    "customers without power.",
            "cve": None,
            "source": {"label": "CISA IR-ALERT-H-16-056-01",
                       "url": CISA_ICS_ALERT.format(aid="ir-alert-h-16-056-01")},
        },
        {
            "date": "2022-03-24",
            "group": "Sandworm Team",
            "what": "CISA and partners documented the tactics of indicted "
                    "Russian state-sponsored actors targeting the global "
                    "energy sector.",
            "cve": None,
            "source": _cisa("aa22-083a"),
        },
        {
            "date": "2024-02-07",
            "group": "Volt Typhoon",
            "what": "PRC state-sponsored actors pre-positioned in US energy "
                    "sector networks for potential disruptive effects.",
            "cve": None,
            "source": _cisa("aa24-038a"),
        },
    ],
    "Telecom": [
        {
            "date": "2024-02-07",
            "group": "Volt Typhoon",
            "what": "CISA named the Communications sector among the US "
                    "critical infrastructure where PRC state-sponsored actors "
                    "had established persistent access.",
            "cve": None,
            "source": _cisa("aa24-038a"),
        },
    ],
    "Finance": [
        {
            "date": "2020-08-26",
            "group": "Lazarus Group",
            "what": "CISA, Treasury, FBI and USCYBERCOM described North "
                    "Korean 'BeagleBoyz' intrusions into banks to make "
                    "fraudulent ATM cash-outs and SWIFT transfers.",
            "cve": None,
            "source": _cisa("aa20-239a"),
        },
    ],
}


def actors_for_sector(sector: str | None) -> list[dict]:
    """Groups officially linked to a sector; all of them when none is given."""
    if not sector:
        return THREAT_ACTORS
    return [a for a in THREAT_ACTORS if sector in a["sectors"]]
