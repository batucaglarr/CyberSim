"""CISA KEV and FIRST EPSS enrichment.

Nothing here touches the network: the HTTP layer is replaced so the parsing,
batching and diffing rules can be checked against awkward inputs.
"""
from __future__ import annotations

from datetime import date
from decimal import Decimal

import pytest

from backend import enrich
from backend.enrich import (
    EPSS_MAX_PARAM_CHARS,
    _to_decimal,
    batch_ids,
    fetch_epss,
    fetch_kev,
    kev_updates,
)


class TestBatching:
    """The EPSS `cve` parameter is capped at 2000 characters including commas."""

    def test_batches_fit_the_documented_character_budget(self):
        ids = [f"CVE-2026-{i:06d}" for i in range(500)]
        for batch in batch_ids(ids):
            assert len(",".join(batch)) <= EPSS_MAX_PARAM_CHARS

    def test_every_id_is_used_exactly_once(self):
        ids = [f"CVE-2026-{i}" for i in range(237)]
        batches = batch_ids(ids)
        assert [i for b in batches for i in b] == ids

    def test_batches_by_characters_not_by_count(self):
        # Long ids must produce smaller batches than short ones.
        short = batch_ids([f"CVE-2026-{i:04d}" for i in range(400)])
        long_ = batch_ids([f"CVE-2026-{i:012d}" for i in range(400)])
        assert len(long_) > len(short)

    def test_empty_input_makes_no_batches(self):
        assert batch_ids([]) == []

    def test_an_id_longer_than_the_budget_is_dropped(self):
        ids = ["CVE-" + "9" * (EPSS_MAX_PARAM_CHARS + 10), "CVE-2026-1"]
        assert batch_ids(ids) == [["CVE-2026-1"]]


class TestEpssParsing:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("0.997810000", Decimal("0.99781")),
            ("1.000000000", Decimal("1.00000")),
            ("0.000010000", Decimal("0.00001")),
            (0.5, Decimal("0.50000")),
        ],
    )
    def test_valid_probabilities(self, raw, expected):
        assert _to_decimal(raw) == expected

    @pytest.mark.parametrize("raw", [None, "", "n/a", "abc", "-0.1", "1.5", "12"])
    def test_unusable_values_become_none_never_zero(self, raw):
        # A missing estimate must read as "No estimate". Zero would say the
        # opposite: that exploitation is predicted not to happen.
        assert _to_decimal(raw) is None


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class FakeClient:
    """Stands in for httpx.AsyncClient; records the requests it was given."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []

    async def get(self, url, params=None, timeout=None):
        self.calls.append({"url": url, "params": params or {}})
        return FakeResponse(self.handler(url, params or {}))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
def fake_http(monkeypatch):
    def install(handler):
        client = FakeClient(handler)
        monkeypatch.setattr(enrich.httpx, "AsyncClient", lambda *a, **k: client)
        return client
    return install


class TestFetchKev:
    @pytest.mark.asyncio
    async def test_maps_cve_ids_to_the_date_added(self, fake_http):
        fake_http(lambda url, p: {
            "catalogVersion": "2026.12.23",
            "dateReleased": "2026-12-23T17:48:01Z",
            "count": 2,
            "vulnerabilities": [
                {"cveID": "CVE-2026-1", "dateAdded": "2026-10-13"},
                {"cveID": "cve-2026-2", "dateAdded": "2026-11-09"},
            ],
        })
        catalogue = await fetch_kev()
        assert catalogue == {
            "CVE-2026-1": date(2026, 10, 13),
            # Ids are upper-cased so matching is not case-sensitive.
            "CVE-2026-2": date(2026, 11, 9),
        }

    @pytest.mark.asyncio
    async def test_a_missing_date_still_records_membership(self, fake_http):
        fake_http(lambda url, p: {
            "vulnerabilities": [{"cveID": "CVE-2026-1", "dateAdded": "not-a-date"}]
        })
        assert await fetch_kev() == {"CVE-2026-1": None}

    @pytest.mark.asyncio
    async def test_an_empty_catalogue_raises_rather_than_clearing_flags(self, fake_http):
        # Returning {} would let the caller mark every CVE as not exploited.
        fake_http(lambda url, p: {"vulnerabilities": []})
        with pytest.raises(ValueError):
            await fetch_kev()


class TestFetchEpss:
    @pytest.mark.asyncio
    async def test_returns_scores_keyed_by_cve(self, fake_http):
        fake_http(lambda url, p: {
            "total": 2, "offset": 0, "limit": 2,
            "data": [
                {"cve": "CVE-2026-1", "epss": "0.12345", "percentile": "0.90000"},
                {"cve": "CVE-2026-2", "epss": "0.00091", "percentile": "0.10000"},
            ],
        })
        scores = await fetch_epss(["CVE-2026-1", "CVE-2026-2"])
        assert scores["CVE-2026-1"]["epss"] == Decimal("0.12345")
        assert scores["CVE-2026-2"]["percentile"] == Decimal("0.10000")

    @pytest.mark.asyncio
    async def test_cves_without_an_estimate_are_absent(self, fake_http):
        fake_http(lambda url, p: {
            "total": 1, "data": [{"cve": "CVE-2026-1", "epss": "0.5", "percentile": "0.5"}]
        })
        scores = await fetch_epss(["CVE-2026-1", "CVE-2026-2"])
        # Absent, so the caller leaves the column NULL instead of writing 0.
        assert "CVE-2026-2" not in scores

    @pytest.mark.asyncio
    async def test_sends_an_explicit_limit_because_the_default_is_100(self, fake_http):
        client = fake_http(lambda url, p: {"total": 0, "data": []})
        await fetch_epss([f"CVE-2026-{i:06d}" for i in range(120)])
        assert client.calls
        for call in client.calls:
            params = call["params"]
            assert params["limit"] == len(params["cve"].split(","))
            assert params["limit"] <= enrich.EPSS_MAX_LIMIT

    @pytest.mark.asyncio
    async def test_follows_offset_paging(self, fake_http):
        pages = {
            0: {"total": 3, "data": [{"cve": "CVE-2026-1", "epss": "0.1", "percentile": "0.1"}]},
            1: {"total": 3, "data": [{"cve": "CVE-2026-2", "epss": "0.2", "percentile": "0.2"}]},
            2: {"total": 3, "data": [{"cve": "CVE-2026-3", "epss": "0.3", "percentile": "0.3"}]},
        }
        fake_http(lambda url, p: pages[p["offset"]])
        scores = await fetch_epss(["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"])
        assert set(scores) == {"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"}

    @pytest.mark.asyncio
    async def test_no_ids_makes_no_request(self, fake_http):
        client = fake_http(lambda url, p: {"total": 0, "data": []})
        assert await fetch_epss([]) == {}
        assert client.calls == []

    @pytest.mark.asyncio
    async def test_raises_only_when_every_batch_fails(self, fake_http, monkeypatch):
        monkeypatch.setattr(enrich, "RETRY_ATTEMPTS", 1)

        def boom(url, params):
            raise RuntimeError("EPSS is down")

        fake_http(boom)
        with pytest.raises(RuntimeError):
            await fetch_epss(["CVE-2026-1"])

    @pytest.mark.asyncio
    async def test_one_failed_batch_does_not_lose_the_others(
        self, fake_http, monkeypatch
    ):
        monkeypatch.setattr(enrich, "RETRY_ATTEMPTS", 1)
        seen: list[int] = []

        def handler(url, params):
            seen.append(len(seen))
            if len(seen) == 1:
                raise RuntimeError("transient")
            return {
                "total": 1,
                "data": [{"cve": "CVE-2026-000001", "epss": "0.4", "percentile": "0.4"}],
            }

        fake_http(handler)
        # 300 ids exceed the character budget, so this is several batches.
        ids = [f"CVE-2026-{i:06d}" for i in range(300)]
        scores = await fetch_epss(ids)
        assert len(seen) > 1, "expected more than one batch"
        # The first batch failed; the later ones still came back.
        assert "CVE-2026-000001" in scores


class TestKevUpdates:
    def test_only_changed_rows_are_written(self):
        stored = [
            ("CVE-A", True, date(2026, 1, 1)),    # unchanged
            ("CVE-B", False, None),               # newly in KEV
            ("CVE-C", True, date(2026, 2, 2)),    # removed from KEV
            ("CVE-D", True, date(2026, 3, 3)),    # date corrected
        ]
        catalogue = {
            "CVE-A": date(2026, 1, 1),
            "CVE-B": date(2026, 12, 1),
            "CVE-D": date(2026, 3, 4),
        }
        updates = {u["b_id"]: u for u in kev_updates(stored, catalogue)}
        assert "CVE-A" not in updates
        assert updates["CVE-B"] == {
            "b_id": "CVE-B", "b_kev": True, "b_date": date(2026, 12, 1)
        }
        # Dropping out of the catalogue clears both columns.
        assert updates["CVE-C"] == {"b_id": "CVE-C", "b_kev": False, "b_date": None}
        assert updates["CVE-D"]["b_date"] == date(2026, 3, 4)

    def test_nothing_to_do_writes_nothing(self):
        stored = [("CVE-A", False, None), ("CVE-B", True, date(2026, 1, 1))]
        assert kev_updates(stored, {"CVE-B": date(2026, 1, 1)}) == []
