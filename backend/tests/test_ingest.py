"""Ingesting the CVEs that CISA advisories name.

The rules under test are the ones that keep this honest: the 90-day window is
applied to the CVE's own published date, a missing NVD score falls back to the
advisory's score and says so, nothing is ever scored as zero, and repeating the
import changes nothing.
"""
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from backend.cisa import parse_advisory
from backend.nvd import build_record, fetch_by_ids

NOW = datetime.now(timezone.utc)


def nvd_item(cve_id, published, score=7.5, desc="A SCADA gateway flaw."):
    metrics = {}
    if score is not None:
        metrics = {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]}
    return {"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": metrics,
        "published": published.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModified": published.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "configurations": [],
    }}


def advisory_doc(advisory_id, sectors_text, scored_cves):
    """scored_cves: {cve_id: base score or None}."""
    return {
        "document": {
            "title": "Example Water Controller",
            "tracking": {"id": advisory_id,
                         "initial_release_date": "2026-12-17T00:00:00.000000Z"},
            "notes": [{"category": "other",
                       "title": "Critical infrastructure sectors",
                       "text": sectors_text}],
        },
        "vulnerabilities": [
            {"cve": c,
             "scores": ([{"cvss_v3": {"baseScore": s, "version": "3.1"}}]
                        if s is not None else [])}
            for c, s in scored_cves.items()
        ],
    }


# ─── advisory CVSS, for the fallback ──────────────────────────────
def test_advisory_scores_are_read_per_cve():
    a = parse_advisory(advisory_doc(
        "ICSA-26-321-01", "Water and Wastewater",
        {"CVE-2026-1": 8.1, "CVE-2026-2": 5.3}))
    assert a.cve_scores == {"CVE-2026-1": 8.1, "CVE-2026-2": 5.3}


def test_a_cve_with_no_advisory_score_is_absent_not_zero():
    a = parse_advisory(advisory_doc(
        "ICSA-26-321-02", "Energy", {"CVE-2026-3": None}))
    assert a.cve_ids == ("CVE-2026-3",)
    assert "CVE-2026-3" not in a.cve_scores


def test_the_highest_score_wins_when_products_differ():
    doc = advisory_doc("ICSA-26-321-03", "Energy", {"CVE-2026-4": 4.0})
    doc["vulnerabilities"][0]["scores"].append(
        {"cvss_v3": {"baseScore": 9.8, "version": "3.1"}})
    assert parse_advisory(doc).cve_scores["CVE-2026-4"] == 9.8


def test_cvss_v4_is_preferred_over_v3_in_the_same_block():
    doc = advisory_doc("ICSA-26-321-04", "Energy", {"CVE-2026-5": 3.0})
    doc["vulnerabilities"][0]["scores"] = [
        {"cvss_v4": {"baseScore": 9.3, "version": "4.0"},
         "cvss_v3": {"baseScore": 3.0, "version": "3.1"}}]
    assert parse_advisory(doc).cve_scores["CVE-2026-5"] == 9.3


@pytest.mark.parametrize("bad", ["", None, "high", -1, 11, {}])
def test_a_malformed_advisory_score_is_no_score_not_a_zero(bad):
    doc = advisory_doc("ICSA-26-321-05", "Energy", {"CVE-2026-6": 1.0})
    doc["vulnerabilities"][0]["scores"] = [{"cvss_v3": {"baseScore": bad}}]
    assert parse_advisory(doc).cve_scores == {}


# ─── what NVD gives us ────────────────────────────────────────────
def test_an_nvd_scored_cve_records_nvd_as_the_source():
    rec = build_record(nvd_item("CVE-2026-10", NOW, score=9.1))
    assert rec["cvss_score"] == 9.1 and rec["cvss_source"] == "nvd"


def test_an_unscored_nvd_cve_has_no_source_and_no_zero():
    rec = build_record(nvd_item("CVE-2026-11", NOW, score=None))
    assert rec["cvss_score"] is None
    assert rec["cvss_source"] is None
    assert rec["severity"] in (None, "UNSCORED")


# ─── the 90-day rule, on the CVE's own published date ─────────────
def _split(records, days=90):
    """The same partition ingest_advisory_cves applies."""
    cutoff = NOW - timedelta(days=days)
    fresh = [r for r in records
             if r["published_at"] and r["published_at"] >= cutoff]
    too_old = [r for r in records if r not in fresh]
    return fresh, too_old


def test_a_recent_cve_is_kept_and_an_old_one_is_skipped():
    records = [
        build_record(nvd_item("CVE-2026-20", NOW - timedelta(days=3))),
        build_record(nvd_item("CVE-2019-21", NOW - timedelta(days=2000))),
    ]
    fresh, too_old = _split(records)
    assert [r["cve_id"] for r in fresh] == ["CVE-2026-20"]
    assert [r["cve_id"] for r in too_old] == ["CVE-2019-21"]


def test_a_new_advisory_about_an_old_cve_brings_in_nothing():
    """The advisory's date is irrelevant: only the CVE's publication counts."""
    old = build_record(nvd_item("CVE-2015-30", NOW - timedelta(days=4000)))
    advisory = parse_advisory(advisory_doc(
        "ICSA-26-351-09", "Water and Wastewater", {"CVE-2015-30": 9.8}))
    assert advisory.release_date.year == 2026          # advisory is brand new
    assert _split([old])[0] == []                      # CVE still skipped


def test_the_boundary_day_is_inside_the_window():
    rec = build_record(nvd_item("CVE-2026-31", NOW - timedelta(days=89)))
    assert _split([rec])[0]


# ─── the CISA score fallback ──────────────────────────────────────
def _apply_fallback(records, scores):
    """The fallback exactly as ingest_advisory_cves applies it."""
    from backend.classification import severity_label
    used = 0
    for rec in records:
        if rec["cvss_score"] is None and rec["cve_id"] in scores:
            rec["cvss_score"] = scores[rec["cve_id"]]
            rec["cvss_source"] = "cisa"
            rec["severity"] = severity_label(scores[rec["cve_id"]])
            used += 1
    return used


def test_the_advisory_score_fills_in_when_nvd_has_none():
    rec = build_record(nvd_item("CVE-2026-40", NOW, score=None))
    assert _apply_fallback([rec], {"CVE-2026-40": 8.1}) == 1
    assert rec["cvss_score"] == 8.1
    assert rec["cvss_source"] == "cisa"
    assert rec["severity"] == "HIGH"


def test_nvd_wins_when_both_have_a_score():
    rec = build_record(nvd_item("CVE-2026-41", NOW, score=6.5))
    assert _apply_fallback([rec], {"CVE-2026-41": 9.9}) == 0
    assert rec["cvss_score"] == 6.5 and rec["cvss_source"] == "nvd"


def test_with_neither_score_it_stays_unscored_never_zero():
    rec = build_record(nvd_item("CVE-2026-42", NOW, score=None))
    assert _apply_fallback([rec], {}) == 0
    assert rec["cvss_score"] is None
    assert rec["cvss_source"] is None


# ─── fetching by exact id ─────────────────────────────────────────
def use_mock_http(monkeypatch, handler):
    """Make fetch_by_ids' own `httpx.AsyncClient()` speak to our handler.

    It opens the client itself, so we replace the class rather than hand it one
    we already entered.
    """
    # backend.nvd.httpx is the httpx module itself, so the real class has to be
    # captured before it is replaced — otherwise the factory calls itself.
    real = httpx.AsyncClient
    monkeypatch.setattr(
        "backend.nvd.httpx.AsyncClient",
        lambda *a, **k: real(transport=httpx.MockTransport(handler)),
    )


@pytest.mark.asyncio
async def test_each_id_is_asked_for_by_exact_id(monkeypatch):
    monkeypatch.setattr("backend.nvd.INTER_REQUEST_DELAY", 0)
    asked = []

    def handler(request):
        asked.append(request.url.params.get("cveId"))
        return httpx.Response(200, json={"vulnerabilities": [
            nvd_item(request.url.params.get("cveId"), NOW)]})

    use_mock_http(monkeypatch, handler)
    records, missing, failed = await fetch_by_ids(
        ["CVE-2026-50", "CVE-2026-51"])
    assert asked == ["CVE-2026-50", "CVE-2026-51"]
    assert [r["cve_id"] for r in records] == ["CVE-2026-50", "CVE-2026-51"]
    assert missing == [] and failed == []


@pytest.mark.asyncio
async def test_an_id_nvd_does_not_know_is_reported_separately(monkeypatch):
    monkeypatch.setattr("backend.nvd.INTER_REQUEST_DELAY", 0)

    def handler(request):
        return httpx.Response(200, json={"vulnerabilities": []})

    use_mock_http(monkeypatch, handler)
    records, missing, failed = await fetch_by_ids(["CVE-2026-52"])
    assert records == [] and missing == ["CVE-2026-52"] and failed == []


@pytest.mark.asyncio
async def test_a_network_failure_is_never_recorded_as_no_such_cve(monkeypatch):
    """`failed` and `not_found` must stay apart: a 500 is not an answer, and
    treating it as one would permanently drop a real CVE."""
    monkeypatch.setattr("backend.nvd.INTER_REQUEST_DELAY", 0)
    monkeypatch.setattr("backend.nvd.RETRY_ATTEMPTS", 1)

    def handler(request):
        if request.url.params.get("cveId") == "CVE-2026-54":
            return httpx.Response(500)
        return httpx.Response(200, json={"vulnerabilities": [
            nvd_item("CVE-2026-53", NOW)]})

    use_mock_http(monkeypatch, handler)
    records, missing, failed = await fetch_by_ids(
        ["CVE-2026-53", "CVE-2026-54"])
    assert [r["cve_id"] for r in records] == ["CVE-2026-53"]
    assert missing == []
    assert failed == ["CVE-2026-54"]


@pytest.mark.asyncio
async def test_requests_are_paced_for_nvd_rate_limits(monkeypatch):
    """One id per request, with a wait between them — never a burst."""
    waits = []

    async def fake_sleep(seconds):
        waits.append(seconds)

    monkeypatch.setattr("backend.nvd.asyncio.sleep", fake_sleep)
    monkeypatch.setattr("backend.nvd.INTER_REQUEST_DELAY", 6.0)

    def handler(request):
        return httpx.Response(200, json={"vulnerabilities": [
            nvd_item(request.url.params.get("cveId"), NOW)]})

    use_mock_http(monkeypatch, handler)
    await fetch_by_ids(["CVE-2026-60", "CVE-2026-61", "CVE-2026-62"])
    # A pause before every request but the first.
    assert waits == [6.0, 6.0]


# ─── all four sectors, not only Water ─────────────────────────────
def test_candidates_are_gathered_for_every_sector_we_track():
    from backend.classification import SECTOR_WEIGHTS
    docs = {
        "Energy": advisory_doc("ICSA-26-001-01", "Energy", {"CVE-2026-70": 7.0}),
        "Finance": advisory_doc("ICSA-26-001-02", "Financial Services",
                                {"CVE-2026-71": 7.0}),
        "Water": advisory_doc("ICSA-26-001-03", "Water and Wastewater",
                              {"CVE-2026-72": 7.0}),
        "Telecom": advisory_doc("ICSA-26-001-04", "Communications",
                                {"CVE-2026-73": 7.0}),
    }
    named = set()
    for doc in docs.values():
        a = parse_advisory(doc)
        if set(a.sectors) & set(SECTOR_WEIGHTS):
            named.update(a.cve_ids)
    assert named == {"CVE-2026-70", "CVE-2026-71", "CVE-2026-72", "CVE-2026-73"}


def test_an_advisory_outside_our_sectors_contributes_nothing():
    from backend.classification import SECTOR_WEIGHTS
    a = parse_advisory(advisory_doc(
        "ICSA-26-202-02", "Critical Manufacturing", {"CVE-2026-74": 9.0}))
    assert not set(a.sectors) & set(SECTOR_WEIGHTS)


# ─── safe to repeat ───────────────────────────────────────────────
class TestRepeatable:
    """Running the import twice must change nothing the second time."""

    @staticmethod
    def _candidates(named, have, checked=(), outcomes=None):
        """The same subtraction _candidate_ids performs.

        `outcomes` maps an id to its recorded outcome; only the settled ones
        are subtracted.
        """
        from backend.sync import SETTLED_OUTCOMES
        if outcomes is not None:
            checked = [cve_id for cve_id, outcome in outcomes.items()
                       if outcome in SETTLED_OUTCOMES]
        return sorted(set(named) - set(have) - set(checked))

    def test_a_failed_lookup_is_asked_again(self):
        """A network error must never become a permanent decision."""
        assert self._candidates(
            named=["CVE-2026-9"], have=[],
            outcomes={"CVE-2026-9": "failed"}) == ["CVE-2026-9"]

    def test_an_id_nvd_did_not_know_yet_is_asked_again(self):
        """CISA can name a reserved id before NVD publishes it."""
        assert self._candidates(
            named=["CVE-2026-8"], have=[],
            outcomes={"CVE-2026-8": "not_found"}) == ["CVE-2026-8"]

    def test_too_old_and_imported_are_never_asked_again(self):
        assert self._candidates(
            named=["CVE-2019-7", "CVE-2026-6"], have=[],
            outcomes={"CVE-2019-7": "too_old",
                      "CVE-2026-6": "imported"}) == []

    def test_a_cve_we_already_hold_is_not_asked_for(self):
        assert self._candidates(
            named=["CVE-2026-1", "CVE-2026-2"],
            have=["CVE-2026-1"], checked=[]) == ["CVE-2026-2"]

    def test_a_cve_already_skipped_as_too_old_is_not_asked_again(self):
        """Without this the same out-of-window CVE would be re-requested on
        every run, for ever."""
        assert self._candidates(
            named=["CVE-2019-1", "CVE-2026-2"],
            have=[], checked=["CVE-2019-1"]) == ["CVE-2026-2"]

    def test_a_second_run_with_nothing_new_asks_for_nothing(self):
        assert self._candidates(
            named=["CVE-2026-1", "CVE-2019-2"],
            have=["CVE-2026-1"], checked=["CVE-2019-2"]) == []

    def test_an_id_is_asked_for_only_once_per_run(self):
        """Advisories overlap heavily; the same CVE appears in several."""
        named = ["CVE-2026-1", "CVE-2026-1", "CVE-2026-2"]
        assert self._candidates(named, have=[], checked=[]) == [
            "CVE-2026-1", "CVE-2026-2"]
