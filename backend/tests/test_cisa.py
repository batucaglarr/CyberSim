"""CISA CSAF import: sector mapping, parsing, multi-sector counting, failures.

The fixtures mirror the shape of real advisories in github.com/cisagov/CSAF,
including the two spellings CISA uses for the water sector.
"""
from datetime import datetime, timezone

import httpx
import pytest

from backend.cisa import (
    Advisory,
    fetch_advisories,
    fetch_changes,
    map_sectors,
    parse_advisory,
    parse_changes,
)


def advisory_doc(advisory_id, sectors_text, cves, title="Example Product"):
    return {
        "document": {
            "title": title,
            "tracking": {"id": advisory_id,
                         "initial_release_date": "2026-12-17T00:00:00.000000Z"},
            "notes": [
                {"category": "legal_disclaimer", "title": "Legal Notice",
                 "text": "All information products ..."},
                {"category": "other", "title": "Critical infrastructure sectors",
                 "text": sectors_text},
                {"category": "other", "title": "Countries/areas deployed",
                 "text": "Worldwide"},
            ],
        },
        "vulnerabilities": [{"cve": c} for c in cves],
    }


# ─── sector mapping ───────────────────────────────────────────────
@pytest.mark.parametrize("text,expected", [
    ("Energy", ("Energy",)),
    ("Financial Services", ("Finance",)),
    ("Communications", ("Telecom",)),
    # Both spellings CISA actually uses for the one water sector.
    ("Water and Wastewater Systems", ("Water",)),
    ("Critical Manufacturing, Energy, Water and Wastewater", ("Energy", "Water")),
    # Several official names contain "and"; splitting on it would corrupt them.
    ("Food and Agriculture, Energy", ("Energy",)),
    ("Healthcare and Public Health", ()),
    # Sectors we do not track map to nothing at all.
    ("Critical Manufacturing", ()),
    ("Transportation Systems, Chemical", ()),
    ("", ()),
    (None, ()),
])
def test_map_sectors(text, expected):
    assert map_sectors(text)[0] == expected


def test_map_sectors_is_case_and_space_insensitive():
    assert map_sectors("  energy ,  COMMUNICATIONS  ")[0] == ("Energy", "Telecom")


def test_map_sectors_keeps_cisa_wording_for_audit():
    _, raw = map_sectors("Energy, Critical Manufacturing")
    assert raw == "Energy, Critical Manufacturing"


def test_water_is_not_matched_inside_another_name():
    # A bare "Water" is not one of the names we accept; only CISA's own two
    # spellings of the full sector are.
    assert map_sectors("Water")[0] == ()


# ─── advisory parsing ─────────────────────────────────────────────
def test_parse_advisory_extracts_everything_we_store():
    a = parse_advisory(advisory_doc(
        "ICSA-26-351-02", "Energy, Communications",
        ["CVE-2026-134590", "CVE-2026-140328"], title="Example Gateway"))
    assert a.advisory_id == "ICSA-26-351-02"
    assert a.title == "Example Gateway"
    assert a.release_date.isoformat() == "2026-12-17"
    assert a.sectors == ("Energy", "Telecom")
    assert a.cve_ids == ("CVE-2026-134590", "CVE-2026-140328")
    assert a.url == "https://www.cisa.gov/news-events/ics-advisories/icsa-26-351-02"


def test_parse_advisory_normalises_and_dedupes_cve_ids():
    a = parse_advisory(advisory_doc(
        "ICSA-26-001-01", "Energy",
        ["cve-2026-1", "CVE-2026-1", " CVE-2026-2 "]))
    assert a.cve_ids == ("CVE-2026-1", "CVE-2026-2")


def test_parse_advisory_ignores_entries_that_are_not_cve_ids():
    doc = advisory_doc("ICSA-26-001-02", "Energy", [])
    doc["vulnerabilities"] = [
        {"cve": "CVE-2026-9"}, {"cve": "not-a-cve"}, {"title": "no cve at all"},
    ]
    assert parse_advisory(doc).cve_ids == ("CVE-2026-9",)


def test_parse_advisory_without_a_sector_note_yields_no_sectors():
    doc = advisory_doc("ICSA-26-002-01", "Energy", ["CVE-2026-3"])
    doc["document"]["notes"] = [n for n in doc["document"]["notes"]
                                if n["title"] != "Critical infrastructure sectors"]
    a = parse_advisory(doc)
    assert a.sectors == () and a.cve_ids == ("CVE-2026-3",)


def test_parse_advisory_without_an_id_is_unusable():
    doc = advisory_doc("", "Energy", ["CVE-2026-4"])
    assert parse_advisory(doc) is None
    assert parse_advisory({}) is None


def test_parse_advisory_falls_back_to_current_release_date():
    doc = advisory_doc("ICSA-26-003-01", "Energy", [])
    doc["document"]["tracking"] = {"id": "ICSA-26-003-01",
                                   "current_release_date": "2026-11-02T10:00:00Z"}
    assert parse_advisory(doc).release_date.isoformat() == "2026-11-02"


def test_parse_advisory_survives_an_unparseable_date():
    doc = advisory_doc("ICSA-26-003-02", "Energy", [])
    doc["document"]["tracking"]["initial_release_date"] = "not a date"
    assert parse_advisory(doc).release_date is None


# ─── changes.csv ──────────────────────────────────────────────────
def test_parse_changes_reads_path_and_timestamp():
    rows = parse_changes(
        '"2026/icsa-26-349-02.json","2026-12-23T18:18:00.000000Z"\n'
        '"2025/icsa-25-007-01.json","2025-01-07T00:00:00.000000Z"\n')
    assert rows[0][0] == "2026/icsa-26-349-02.json"
    assert rows[0][1] == datetime(2026, 12, 23, 18, 18, tzinfo=timezone.utc)
    assert len(rows) == 2


def test_parse_changes_skips_junk_rows():
    rows = parse_changes(
        '"2026/a.json","2026-12-23T18:18:00.000000Z"\n'
        '"2026/a.json.sha512","2026-12-23T18:18:00.000000Z"\n'
        '"2026/b.json","not a timestamp"\n'
        'incomplete-row\n')
    assert [r[0] for r in rows] == ["2026/a.json"]


# ─── multi-sector counting ────────────────────────────────────────
def test_one_cve_in_several_sectors_counts_once_overall():
    """A CVE in an Energy+Communications advisory belongs to both sectors but
    is still one CVE in the overall total."""
    advisories = [
        parse_advisory(advisory_doc("ICSA-26-351-02", "Energy, Communications",
                                    ["CVE-2026-1", "CVE-2026-2"])),
        parse_advisory(advisory_doc("ICSA-26-351-09", "Water and Wastewater",
                                    ["CVE-2026-2"])),
    ]
    memberships = {(c, s) for a in advisories for c in a.cve_ids for s in a.sectors}
    per_sector = {}
    for _cve, sector in memberships:
        per_sector[sector] = per_sector.get(sector, 0) + 1

    assert per_sector == {"Energy": 2, "Telecom": 2, "Water": 1}
    # Five memberships, but only two distinct CVEs.
    assert len(memberships) == 5
    assert len({c for c, _ in memberships}) == 2


def test_sectors_are_deduplicated_when_cisa_repeats_one():
    a = parse_advisory(advisory_doc(
        "ICSA-26-004-01",
        "Energy, Water and Wastewater, Water and Wastewater Systems, Energy",
        ["CVE-2026-5"]))
    assert a.sectors == ("Energy", "Water")


# ─── failure handling ─────────────────────────────────────────────
def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_fetch_changes_refuses_an_empty_file():
    """An empty changes.csv must read as a failure, not as "nothing to do" —
    otherwise a bad download would look like a successful no-op."""
    async with _client(lambda r: httpx.Response(200, text="")) as client:
        with pytest.raises(ValueError):
            await fetch_changes(client)


@pytest.mark.asyncio
async def test_fetch_changes_raises_when_cisa_is_down(monkeypatch):
    monkeypatch.setattr("backend.cisa.RETRY_BASE_DELAY", 0)
    async with _client(lambda r: httpx.Response(503)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await fetch_changes(client)


@pytest.mark.asyncio
async def test_fetch_changes_retries_then_succeeds(monkeypatch):
    monkeypatch.setattr("backend.cisa.RETRY_BASE_DELAY", 0)
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(500)
        return httpx.Response(200, text='"2026/a.json","2026-12-23T18:18:00Z"\n')

    async with _client(handler) as client:
        rows = await fetch_changes(client)
    assert calls["n"] == 3 and len(rows) == 1


@pytest.mark.asyncio
async def test_one_unreadable_advisory_does_not_lose_the_others(monkeypatch):
    monkeypatch.setattr("backend.cisa.RETRY_BASE_DELAY", 0)

    def handler(request):
        if request.url.path.endswith("bad.json"):
            return httpx.Response(404)
        return httpx.Response(200, json=advisory_doc(
            "ICSA-26-005-01", "Energy", ["CVE-2026-6"]))

    async with _client(handler) as client:
        advisories, failures = await fetch_advisories(
            client, ["2026/good.json", "2026/bad.json", "2026/good2.json"])
    assert failures == 1
    assert len(advisories) == 2
    assert all(isinstance(a, Advisory) for a in advisories)


@pytest.mark.asyncio
async def test_malformed_json_counts_as_a_failure_not_a_crash(monkeypatch):
    monkeypatch.setattr("backend.cisa.RETRY_BASE_DELAY", 0)
    async with _client(lambda r: httpx.Response(200, text="{not json")) as client:
        advisories, failures = await fetch_advisories(client, ["2026/a.json"])
    assert advisories == [] and failures == 1
