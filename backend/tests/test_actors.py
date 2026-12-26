"""Threat groups and documented attacks: every claim must carry a source."""
import pytest

from backend.actors import (
    KNOWN_ATTACKS,
    THREAT_ACTORS,
    UNVERIFIED,
    actors_for_sector,
)

OUR_SECTORS = {"Energy", "Water", "Finance", "Telecom"}


def test_every_actor_has_a_mitre_id_and_a_source():
    for a in THREAT_ACTORS:
        assert a["mitre_id"].startswith("G"), a["name"]
        assert a["source"]["url"].startswith("https://attack.mitre.org/groups/"), a["name"]


def test_every_sector_link_names_its_source():
    """The map lights a country from these links, so an unsourced one would be
    a false claim about a real government."""
    for a in THREAT_ACTORS:
        for sector in a["sectors"]:
            assert sector in OUR_SECTORS, (a["name"], sector)
            src = a["sector_sources"].get(sector)
            assert src, f"{a['name']} -> {sector} has no source"
            assert src["url"].startswith("https://"), (a["name"], sector)
            assert src["label"], (a["name"], sector)


def test_no_actor_carries_a_cve_list():
    """MITRE ATT&CK does not map groups to CVE IDs, so we do not either."""
    for a in THREAT_ACTORS:
        assert "recent_cves" not in a, a["name"]


def test_blackenergy_is_merged_into_sandworm_not_listed_twice():
    names = [a["name"] for a in THREAT_ACTORS]
    assert "BlackEnergy Group" not in names
    sandworm = next(a for a in THREAT_ACTORS if a["name"] == "Sandworm Team")
    assert "BlackEnergy (Group)" in sandworm["aliases"]
    assert sandworm["mitre_id"] == "G0034"


def test_actor_names_are_unique():
    names = [a["name"] for a in THREAT_ACTORS]
    assert len(names) == len(set(names))


def test_cyberavengers_is_present_for_water_citing_the_cisa_advisory():
    a = next(x for x in THREAT_ACTORS if x["name"] == "CyberAv3ngers")
    assert a["country_code"] == "IR" and a["country"] == "Iran"
    assert "Water" in a["sectors"]
    assert a["sector_sources"]["Water"]["url"].endswith("aa23-335a")
    assert a["mitre_id"] == "G1027"


def test_withheld_claims_are_recorded_but_never_served():
    assert UNVERIFIED, "the withheld list documents what was removed"
    served = {(a["name"], s) for a in THREAT_ACTORS for s in a["sectors"]}
    for name, sector, _why in UNVERIFIED:
        if name == "*" or sector in ("*", "recent_cves"):
            continue
        assert (name, sector) not in served, f"{name} -> {sector} is withheld"


def test_every_withheld_entry_explains_itself():
    for name, sector, why in UNVERIFIED:
        assert why and len(why) > 15, (name, sector)


@pytest.mark.parametrize("sector,expected", [
    ("Water", {"Volt Typhoon", "CyberAv3ngers"}),
    ("Finance", {"APT41", "Lazarus Group"}),
])
def test_actors_for_sector_returns_only_sourced_links(sector, expected):
    assert {a["name"] for a in actors_for_sector(sector)} == expected


def test_actors_for_sector_without_a_sector_returns_everything():
    assert len(actors_for_sector(None)) == len(THREAT_ACTORS)


def test_countries_are_limited_to_the_four_the_map_can_light():
    assert {a["country_code"] for a in THREAT_ACTORS} <= {"RU", "CN", "IR", "KP"}


# ─── documented attacks ───────────────────────────────────────────
def test_every_known_attack_is_dated_sourced_and_attributed():
    for sector, attacks in KNOWN_ATTACKS.items():
        assert sector in OUR_SECTORS
        for item in attacks:
            assert item["date"] and len(item["date"]) == 10, item
            assert item["group"], item
            assert len(item["what"]) > 30, item
            assert item["source"]["url"].startswith("https://www.cisa.gov/"), item


def test_water_history_includes_unitronics_and_its_cve():
    water = KNOWN_ATTACKS["Water"]
    assert any("Unitronics" in a["what"] for a in water)
    assert any(a["cve"] == "CVE-2023-6448" for a in water)
    assert any(a["group"] == "CyberAv3ngers" for a in water)


def test_known_attacks_only_name_groups_we_actually_list():
    known = {a["name"] for a in THREAT_ACTORS}
    for attacks in KNOWN_ATTACKS.values():
        for item in attacks:
            assert item["group"] in known, item["group"]


def test_history_is_older_than_the_score_window():
    """Known attacks are history: all of them predate the 90-day CVE window,
    which is why they cannot leak into a current score."""
    for attacks in KNOWN_ATTACKS.values():
        for item in attacks:
            assert item["date"] < "2025-01-01", item
