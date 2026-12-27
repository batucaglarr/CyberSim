"""API behaviour: filtering, option counts, paging, changes and the timeline."""
from __future__ import annotations

from datetime import date, timedelta

import pytest

pytestmark = pytest.mark.asyncio


class TestLegacyResponse:
    async def test_no_parameters_returns_the_original_array(self, client):
        r = await client.get("/api/cves")
        assert r.status_code == 200
        body = r.json()
        assert isinstance(body, list) and len(body) == 7
        # Original keys are all still present.
        assert {"id", "description", "published", "cvss", "severity", "sector"} <= set(
            body[0]
        )

    async def test_exploitation_fields_are_added_to_the_legacy_shape(self, client):
        rows = {c["id"]: c for c in (await client.get("/api/cves")).json()}
        assert rows["CVE-2026-0001"]["kev"] is True
        assert rows["CVE-2026-0001"]["kev_date_added"] is not None
        assert rows["CVE-2026-0003"]["kev"] is False
        # No estimate stays null, never 0.
        assert rows["CVE-2026-0005"]["epss"] is None

    async def test_any_parameter_switches_to_the_envelope(self, client):
        body = (await client.get("/api/cves?page=1")).json()
        assert isinstance(body, dict)
        assert set(body) >= {"items", "total", "page", "page_size", "pages", "counts"}


class TestFiltering:
    @pytest.mark.parametrize(
        "query,expected",
        [
            ("sector=Energy", {"CVE-2026-0001", "CVE-2026-0004"}),
            ("sector=energy", {"CVE-2026-0001", "CVE-2026-0004"}),  # case-insensitive
            ("sector=Water", set()),
            ("sector=Unclassified", {"CVE-2026-0006", "CVE-2026-0007"}),
            ("severity=Critical", {"CVE-2026-0001", "CVE-2026-0002"}),
            ("severity=Unscored", {"CVE-2026-0007"}),
            ("kev=true", {"CVE-2026-0001", "CVE-2026-0002"}),
            ("kev=false", {f"CVE-2026-000{i}" for i in range(3, 8)}),
            ("new=true", {"CVE-2026-0004"}),
            ("sector=Telecom&severity=Critical", {"CVE-2026-0002"}),
            ("sector=Energy&kev=true", {"CVE-2026-0001"}),
        ],
    )
    async def test_filters(self, client, query, expected):
        body = (await client.get(f"/api/cves?{query}&page_size=100")).json()
        assert {i["id"] for i in body["items"]} == expected
        assert body["total"] == len(expected)

    async def test_search_matches_id_and_description(self, client):
        by_id = (await client.get("/api/cves?q=2026-0003&page_size=100")).json()
        assert {i["id"] for i in by_id["items"]} == {"CVE-2026-0003"}

        by_text = (await client.get("/api/cves?q=BANK%20payment&page_size=100")).json()
        assert {i["id"] for i in by_text["items"]} == {"CVE-2026-0006"}

    async def test_search_that_matches_nothing(self, client):
        body = (await client.get("/api/cves?q=zzzznothing&page_size=100")).json()
        assert body["items"] == [] and body["total"] == 0

    async def test_new_is_measured_from_the_publication_date(self, client):
        # Every row was stored at the same moment, as a backfill would do; only
        # the one published inside the window counts as new.
        body = (await client.get("/api/cves?new=true&page_size=100")).json()
        assert body["total"] == 1

    async def test_a_wider_new_window_catches_more(self, client):
        body = (await client.get("/api/cves?new=true&hours=480&page_size=100")).json()
        assert body["total"] >= 2
        assert body["new_within_hours"] == 480


class TestCounts:
    async def test_unfiltered_counts(self, client):
        counts = (await client.get("/api/cves?page=1")).json()["counts"]
        assert counts["sector"] == {
            "All": 7, "Energy": 2, "Water": 0, "Finance": 1, "Telecom": 2,
            "Unclassified": 2,
        }
        assert counts["severity"] == {
            "All": 7, "Critical": 2, "High": 2, "Medium": 1, "Low": 1, "Unscored": 1,
        }
        assert counts["show"] == {
            "Everything": 7, "Used in attacks": 2, "New in 24 hours": 1,
        }

    async def test_a_dimension_does_not_narrow_its_own_options(self, client):
        """Picking Energy must still show what the other sectors would give."""
        counts = (await client.get("/api/cves?sector=Energy")).json()["counts"]
        assert counts["sector"]["Telecom"] == 2
        assert counts["sector"]["All"] == 7

    async def test_other_dimensions_narrow_to_the_active_filter(self, client):
        counts = (await client.get("/api/cves?sector=Telecom")).json()["counts"]
        assert counts["severity"]["All"] == 2
        assert counts["severity"]["Critical"] == 1
        assert counts["severity"]["Low"] == 0
        assert counts["show"]["Used in attacks"] == 1

    async def test_counts_respect_the_search_term(self, client):
        counts = (await client.get("/api/cves?q=2026-0001")).json()["counts"]
        assert counts["sector"]["All"] == 1
        assert counts["sector"]["Energy"] == 1
        assert counts["show"]["Used in attacks"] == 1

    async def test_every_option_is_always_present_even_at_zero(self, client):
        counts = (await client.get("/api/cves?sector=Water")).json()["counts"]
        # Water has no CVEs; the row must still be reported, not omitted.
        assert counts["severity"]["Critical"] == 0
        assert set(counts["sector"]) == {
            "All", "Energy", "Water", "Finance", "Telecom", "Unclassified"
        }


class TestSorting:
    async def test_default_puts_known_exploited_first(self, client):
        items = (await client.get("/api/cves?page_size=100")).json()["items"]
        assert [i["id"] for i in items[:2]] == ["CVE-2026-0001", "CVE-2026-0002"]
        assert all(i["kev"] for i in items[:2])

    async def test_by_cvss(self, client):
        items = (await client.get("/api/cves?sort=cvss&page_size=100")).json()["items"]
        scored = [i["cvss"] for i in items if i["cvss"] is not None]
        assert scored == sorted(scored, reverse=True)
        # An unscored CVE sorts last rather than counting as 0.
        assert items[-1]["cvss"] is None

    async def test_by_epss(self, client):
        items = (await client.get("/api/cves?sort=epss&page_size=100")).json()["items"]
        scored = [i["epss"] for i in items if i["epss"] is not None]
        assert scored == sorted(scored, reverse=True)
        assert items[-1]["epss"] is None

    async def test_by_published(self, client):
        items = (await client.get("/api/cves?sort=published&page_size=100")).json()[
            "items"
        ]
        dates = [i["published"] for i in items]
        assert dates == sorted(dates, reverse=True)

    async def test_an_unknown_sort_is_rejected(self, client):
        assert (await client.get("/api/cves?sort=banana")).status_code == 422


class TestPaging:
    async def test_pages_cover_everything_exactly_once(self, client):
        seen: list[str] = []
        for page in (1, 2, 3, 4):
            body = (await client.get(f"/api/cves?page={page}&page_size=2")).json()
            seen += [i["id"] for i in body["items"]]
            assert body["total"] == 7 and body["pages"] == 4
        assert len(seen) == len(set(seen)) == 7

    async def test_a_page_past_the_end_is_empty_not_an_error(self, client):
        body = (await client.get("/api/cves?page=99&page_size=2")).json()
        assert body["items"] == [] and body["total"] == 7

    @pytest.mark.parametrize("query", ["page=0", "page_size=0", "page_size=100000"])
    async def test_invalid_paging_is_rejected(self, client, query):
        assert (await client.get(f"/api/cves?{query}")).status_code == 422


class TestCveFields:
    async def test_a_row_carries_what_the_detail_panel_needs(self, client):
        body = (await client.get("/api/cves?q=2026-0001")).json()
        row = body["items"][0]
        assert row["nvd_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
        assert row["kev"] is True
        assert row["epss"] == 0.9
        assert row["cvss"] == 10.0

    async def test_an_unscored_cve_reports_null_not_zero(self, client):
        body = (await client.get("/api/cves?severity=Unscored")).json()
        row = body["items"][0]
        assert row["cvss"] is None
        assert row["epss"] is None
        assert row["severity"] == "UNSCORED"


class TestChanges:
    async def test_counts_new_by_publication_date(self, client):
        body = (await client.get("/api/changes?hours=24")).json()
        # Only CVE-2026-0004 was published inside the window, even though every
        # row was stored at once.
        assert body["new_cves"] == 1
        assert body["new_critical"] == 0
        assert body["newly_in_kev"] == 1   # CVE-2026-0001 was added today

    async def test_says_so_when_there_is_no_snapshot_at_all(self, client):
        body = (await client.get("/api/changes")).json()
        assert body["snapshot"] == {"current": None, "previous": None}
        assert "No sector snapshot" in body["detail"]
        assert body["sector_changes"] == []

    async def test_says_so_when_only_one_snapshot_exists(self, client, add_snapshots):
        today = date.today()
        await add_snapshots([
            {"snapshot_date": today, "sector": "Energy", "risk_score": 8.4,
             "cve_count": 2, "critical_count": 1, "avg_cvss": 8.6},
        ])
        body = (await client.get("/api/changes")).json()
        assert body["snapshot"]["current"] == today.isoformat()
        assert body["snapshot"]["previous"] is None
        assert "nothing to compare" in body["detail"]
        assert body["sector_changes"] == []

    async def test_reports_only_sectors_that_moved(self, client, add_snapshots):
        today = date.today()
        yesterday = today - timedelta(days=1)
        await add_snapshots([
            {"snapshot_date": yesterday, "sector": "Energy", "risk_score": 8.4,
             "cve_count": 2, "critical_count": 1, "avg_cvss": 8.6},
            {"snapshot_date": yesterday, "sector": "Telecom", "risk_score": 7.2,
             "cve_count": 2, "critical_count": 1, "avg_cvss": 8.7},
            {"snapshot_date": today, "sector": "Energy", "risk_score": 8.4,
             "cve_count": 2, "critical_count": 1, "avg_cvss": 8.6},
            {"snapshot_date": today, "sector": "Telecom", "risk_score": 7.4,
             "cve_count": 3, "critical_count": 1, "avg_cvss": 8.5},
        ])
        body = (await client.get("/api/changes")).json()
        assert body["detail"] is None
        assert body["snapshot"] == {
            "current": today.isoformat(), "previous": yesterday.isoformat()
        }
        # Energy did not move, so it is not reported.
        assert body["sector_changes"] == [
            {"sector": "Telecom", "from": 7.2, "to": 7.4, "change": 0.2}
        ]

    async def test_a_sector_gaining_its_first_score_is_reported(
        self, client, add_snapshots
    ):
        today = date.today()
        yesterday = today - timedelta(days=1)
        await add_snapshots([
            {"snapshot_date": yesterday, "sector": "Water", "risk_score": None,
             "cve_count": 0, "critical_count": 0, "avg_cvss": None},
            {"snapshot_date": today, "sector": "Water", "risk_score": 6.1,
             "cve_count": 1, "critical_count": 0, "avg_cvss": 5.0},
        ])
        changes = (await client.get("/api/changes")).json()["sector_changes"]
        assert changes == [
            {"sector": "Water", "from": None, "to": 6.1, "change": None}
        ]

    async def test_empty_database(self, empty_client):
        body = (await empty_client.get("/api/changes")).json()
        assert body["new_cves"] == 0 and body["newly_in_kev"] == 0
        assert body["detail"] is not None


class TestTimeline:
    async def test_returns_what_the_strips_need(self, client):
        body = (await client.get("/api/timeline?days=90")).json()
        assert body["days"] == 90
        assert len(body["items"]) == 7
        item = body["items"][0]
        assert set(item) == {
            "id", "sector", "sectors", "cvss", "severity", "kev", "published_at"
        }

    async def test_is_ordered_oldest_first(self, client):
        items = (await client.get("/api/timeline?days=90")).json()["items"]
        dates = [i["published_at"] for i in items]
        assert dates == sorted(dates)

    async def test_window_excludes_older_cves(self, client):
        body = (await client.get("/api/timeline?days=1")).json()
        assert {i["id"] for i in body["items"]} == {"CVE-2026-0004"}

    async def test_marks_known_exploited(self, client):
        items = (await client.get("/api/timeline?days=90")).json()["items"]
        assert {i["id"] for i in items if i["kev"]} == {
            "CVE-2026-0001", "CVE-2026-0002"
        }

    async def test_empty_database(self, empty_client):
        assert (await empty_client.get("/api/timeline")).json()["items"] == []


class TestRiskScores:
    async def test_parts_add_up_to_each_total(self, client):
        body = (await client.get("/api/risk-scores")).json()
        for data in body.values():
            if data["risk_score"] is None:
                continue
            parts = data["parts"]
            assert round(sum(parts.values()), 1) == data["risk_score"]

    async def test_a_sector_with_no_cves_has_no_score(self, client):
        body = (await client.get("/api/risk-scores")).json()
        assert body["Water"]["risk_score"] is None
        assert body["Water"]["cve_count"] == 0


class TestStats:
    async def test_counts_and_coverage(self, client):
        body = (await client.get("/api/stats")).json()
        assert body["total"] == 7
        assert body["critical"] == 2
        assert body["unscored"] == 1
        assert body["unclassified"] == 2
        assert body["kev"] == 2
        assert body["with_epss"] == 5

    async def test_a_quiet_week_reports_zeros(self, empty_client):
        # The trend must not invent counts to look busy.
        trend = (await empty_client.get("/api/stats")).json()["trend"]
        assert len(trend) == 7
        assert all(day["count"] == 0 for day in trend)


class TestMultiSectorMembership:
    """A CVE named by a CISA advisory for two sectors belongs to both.

    It must appear under each sector's list and score, and still count once in
    the overall total.
    """

    @staticmethod
    async def _membership(factory, cve_id, sector, source="cisa",
                          advisory="ICSA-26-351-02"):
        from backend.models import CveSector
        async with factory() as s:
            s.add(CveSector(
                cve_id=cve_id, sector=sector, source=source, evidence=advisory,
                advisory_id=advisory if source == "cisa" else None,
                advisory_url=(
                    "https://www.cisa.gov/news-events/ics-advisories/"
                    + advisory.lower() if source == "cisa" else None),
            ))
            await s.commit()

    @staticmethod
    async def _any_cve(client):
        r = await client.get("/api/cves?page_size=1")
        return r.json()["items"][0]["id"]

    @pytest.mark.asyncio
    async def test_it_appears_under_both_sectors(self, client, seeded):
        cve_id = await self._any_cve(client)
        await self._membership(seeded, cve_id, "Energy")
        await self._membership(seeded, cve_id, "Telecom")

        for sector in ("Energy", "Telecom"):
            r = await client.get(f"/api/cves?sector={sector}&page_size=500")
            assert cve_id in [i["id"] for i in r.json()["items"]], sector

    @pytest.mark.asyncio
    async def test_it_counts_once_in_the_overall_total(self, client, seeded):
        before = (await client.get("/api/stats")).json()["total"]
        cve_id = await self._any_cve(client)
        await self._membership(seeded, cve_id, "Energy")
        await self._membership(seeded, cve_id, "Telecom")
        after = (await client.get("/api/stats")).json()
        assert after["total"] == before
        # ...but it is counted under each sector it belongs to.
        assert after["sector_counts"]["Energy"] >= 1
        assert after["sector_counts"]["Telecom"] >= 1

    @pytest.mark.asyncio
    async def test_the_detail_panel_says_why_each_sector_applies(
            self, client, seeded):
        cve_id = await self._any_cve(client)
        await self._membership(seeded, cve_id, "Energy")
        r = await client.get(f"/api/cves?q={cve_id}&page_size=1")
        found = r.json()["items"][0]["sectors"]
        assert found[0]["sector"] == "Energy"
        assert found[0]["source"] == "cisa"
        assert found[0]["advisory_id"] == "ICSA-26-351-02"
        assert found[0]["advisory_url"].endswith("icsa-26-351-02")

    @pytest.mark.asyncio
    async def test_a_keyword_membership_names_the_term_and_has_no_advisory(
            self, client, seeded):
        cve_id = await self._any_cve(client)
        await self._membership(seeded, cve_id, "Energy",
                               source="keyword", advisory="scada")
        r = await client.get(f"/api/cves?q={cve_id}&page_size=1")
        found = r.json()["items"][0]["sectors"][0]
        assert found["source"] == "keyword" and found["evidence"] == "scada"
        assert found["advisory_url"] is None

    @pytest.mark.asyncio
    async def test_without_memberships_the_stored_sector_still_filters(self, client):
        """Before the first resolve run cve_sectors is empty; the filter must
        fall back to the stored column rather than return nothing."""
        r = await client.get("/api/cves?sector=Energy&page_size=500")
        items = r.json()["items"]
        assert items and all(i["sector"] == "Energy" for i in items)


class TestCvssSource:
    """The page must be able to say where a score came from."""

    @pytest.mark.asyncio
    async def test_the_source_is_served_with_each_cve(self, client):
        r = await client.get("/api/cves?page_size=5")
        for item in r.json()["items"]:
            assert "cvss_source" in item

    @pytest.mark.asyncio
    async def test_a_cisa_scored_cve_reports_cisa(self, client, seeded):
        from backend.models import CVE
        async with seeded() as s:
            s.add(CVE(cve_id="CVE-2026-99999", description="Advisory-scored.",
                      cvss_score=8.1, cvss_source="cisa", severity="HIGH",
                      sector="Water"))
            await s.commit()
        r = await client.get("/api/cves?q=CVE-2026-99999&page_size=1")
        item = r.json()["items"][0]
        assert item["cvss"] == 8.1 and item["cvss_source"] == "cisa"

    @pytest.mark.asyncio
    async def test_an_unscored_cve_has_no_source_and_no_zero(self, client, seeded):
        from backend.models import CVE
        async with seeded() as s:
            s.add(CVE(cve_id="CVE-2026-99998", description="No score anywhere.",
                      cvss_score=None, cvss_source=None, severity="UNSCORED"))
            await s.commit()
        r = await client.get("/api/cves?q=CVE-2026-99998&page_size=1")
        item = r.json()["items"][0]
        assert item["cvss"] is None and item["cvss_source"] is None


class TestSectorColumnAgreesWithTheFilter:
    """A CVE a CISA advisory classified has no keyword or CPE match, so the
    stored column is NULL. The list must still show the sectors it is in,
    or it would read 'Unclassified' while the sector filter returns it."""

    @pytest.mark.asyncio
    async def test_a_cisa_only_cve_is_not_shown_as_unclassified(
            self, client, seeded):
        from backend.models import CVE, CveSector
        async with seeded() as s:
            s.add(CVE(cve_id="CVE-2026-77777", description="Advisory only.",
                      cvss_score=9.9, cvss_source="nvd", severity="CRITICAL",
                      sector=None))
            await s.commit()
            for sector in ("Energy", "Water"):
                s.add(CveSector(cve_id="CVE-2026-77777", sector=sector,
                                source="cisa", evidence="ICSA-26-351-09",
                                advisory_id="ICSA-26-351-09",
                                advisory_url="https://www.cisa.gov/x"))
            await s.commit()

        r = await client.get("/api/cves?q=CVE-2026-77777&page_size=1")
        item = r.json()["items"][0]
        assert item["sector"] is None                      # stored column
        assert [x["sector"] for x in item["sectors"]] == ["Energy", "Water"]

        # ...and the sector filter agrees that it belongs there.
        listed = await client.get("/api/cves?sector=Water&page_size=500")
        assert "CVE-2026-77777" in [i["id"] for i in listed.json()["items"]]

        # ...and it is not counted as unclassified.
        unclassified = await client.get("/api/cves?sector=Unclassified&page_size=500")
        assert "CVE-2026-77777" not in [i["id"] for i in unclassified.json()["items"]]

    @pytest.mark.asyncio
    async def test_the_sector_facet_count_matches_what_picking_it_returns(
            self, client, seeded):
        """A count of 0 next to an option that returns rows when picked is
        worse than no count at all."""
        from backend.models import CVE, CveSector
        async with seeded() as s:
            s.add(CVE(cve_id="CVE-2026-77778", description="Advisory only.",
                      cvss_score=7.0, cvss_source="nvd", severity="HIGH",
                      sector=None))
            await s.commit()
            s.add(CveSector(cve_id="CVE-2026-77778", sector="Water",
                            source="cisa", evidence="ICSA-26-351-09",
                            advisory_id="ICSA-26-351-09",
                            advisory_url="https://www.cisa.gov/x"))
            await s.commit()

        for option in ("All", "Energy", "Telecom", "Finance", "Water",
                       "Unclassified"):
            listed = await client.get(
                f"/api/cves?sector={option}&page_size=500")
            body = listed.json()
            assert body["counts"]["sector"][option] == body["total"], option


class TestStripsMatchTheSectorLists:
    """A sector's 90-day strip must hold exactly that sector's CVEs.

    The strip reads /api/timeline and the list reads /api/cves?sector=. They
    used to disagree: the timeline grouped on the single stored cves.sector
    column, which is NULL for every CVE only a CISA advisory classifies, so
    those CVEs were drawn on no strip at all while the list underneath happily
    returned them. Water showed an empty strip above a list of rows.

    The two agree on membership now. They still differ on time, and that is the
    only difference allowed: the list is every CVE in the sector whenever it
    was published, while the strip is a window, by default the last 90 days,
    and a CVE with no publication date cannot be placed on it. Each test below
    takes the window into account rather than hiding it.
    """

    WINDOW_DAYS = 90

    @staticmethod
    async def _strip(client, sector, days=90):
        """The CVE ids drawn on one sector's strip."""
        body = (await client.get(f"/api/timeline?days={days}")).json()
        return {i["id"] for i in body["items"] if sector in i["sectors"]}

    @staticmethod
    async def _listed(client, sector, within=None):
        """The CVE ids the sector's own list returns, optionally inside the
        window the strip covers."""
        body = (await client.get(
            f"/api/cves?sector={sector}&page_size=500")).json()
        rows = body["items"]
        if within is not None:
            rows = [r for r in rows
                    if r["published"] and r["published"] >= within]
        return {r["id"] for r in rows}

    @staticmethod
    async def _window_start(client, days=90):
        return (await client.get(f"/api/timeline?days={days}")).json()["from"]

    @staticmethod
    async def _add_membership(factory, cve_id, sector, source="cisa"):
        from backend.models import CveSector
        async with factory() as s:
            s.add(CveSector(cve_id=cve_id, sector=sector, source=source,
                            evidence="ICSA-26-351-02"))
            await s.commit()

    @pytest.mark.parametrize("sector", ["Energy", "Telecom", "Finance", "Water"])
    async def test_each_strip_holds_exactly_its_sectors_list(self, client, sector):
        start = await self._window_start(client)
        assert await self._strip(client, sector) == await self._listed(
            client, sector, within=start)

    async def test_an_advisory_only_sector_reaches_its_strip(self, client, seeded):
        """The bug this class exists for.

        CVE-2026-0005 is stored as Finance. A CISA advisory also names it for
        Water, which is a membership and nothing else: cves.sector still reads
        Finance. The Water strip must still draw it.
        """
        assert await self._strip(client, "Water") == set()      # before
        await self._add_membership(seeded, "CVE-2026-0005", "Water")

        start = await self._window_start(client)
        strip = await self._strip(client, "Water")
        assert strip == {"CVE-2026-0005"}
        assert strip == await self._listed(client, "Water", within=start)

    async def test_a_cve_in_two_sectors_is_drawn_on_both_strips(
            self, client, seeded):
        await self._add_membership(seeded, "CVE-2026-0003", "Water")
        await self._add_membership(seeded, "CVE-2026-0003", "Telecom")

        for sector in ("Water", "Telecom"):
            assert "CVE-2026-0003" in await self._strip(client, sector), sector

    async def test_a_membership_moves_the_strip_off_the_stored_column(
            self, client, seeded):
        """Once a CVE has memberships they replace the column, exactly as the
        list filter treats them. A CVE stored as Energy but resolved to Water
        alone is drawn on Water and not on Energy."""
        await self._add_membership(seeded, "CVE-2026-0004", "Water")

        assert "CVE-2026-0004" in await self._strip(client, "Water")
        assert "CVE-2026-0004" not in await self._strip(client, "Energy")
        start = await self._window_start(client)
        for sector in ("Water", "Energy"):
            assert await self._strip(client, sector) == await self._listed(
                client, sector, within=start), sector

    async def test_without_memberships_the_strip_falls_back_to_the_column(
            self, client):
        """Before the first resolve run cve_sectors is empty. The strip has to
        fall back to the stored column, or every strip would be blank on a
        fresh deployment."""
        start = await self._window_start(client)
        for sector in ("Energy", "Telecom", "Finance"):
            listed = await self._listed(client, sector, within=start)
            assert listed, sector
            assert await self._strip(client, sector) == listed, sector

    async def test_the_window_is_the_only_difference(self, client, seeded):
        """A CVE published before the window is in the list and off the strip.

        This is the one disagreement by design: the strip plots 90 days, the
        list is not time-bounded. Narrowing the window to 5 days drops the
        older Energy CVE from the strip while the list still returns it.
        """
        full = await self._strip(client, "Energy", days=90)
        narrow = await self._strip(client, "Energy", days=5)
        listed = await self._listed(client, "Energy")

        assert narrow < full <= listed
        # CVE-2026-0001 was published 10 days ago: inside 90, outside 5.
        assert "CVE-2026-0001" in full and "CVE-2026-0001" not in narrow
        assert "CVE-2026-0001" in listed
        # Everything the narrow strip drops is still in the list.
        assert (full - narrow) <= listed

    async def test_a_cve_with_no_publication_date_is_on_no_strip(
            self, client, seeded):
        """An undated CVE cannot be placed across a window, so it is left off
        rather than pinned to an invented date. It stays in the list."""
        from backend.models import CVE as CveModel
        from sqlalchemy import update
        async with seeded() as s:
            await s.execute(update(CveModel)
                            .where(CveModel.cve_id == "CVE-2026-0003")
                            .values(published_at=None))
            await s.commit()

        assert "CVE-2026-0003" not in await self._strip(client, "Telecom")
        assert "CVE-2026-0003" in await self._listed(client, "Telecom")

    async def test_the_timeline_still_carries_the_stored_column(self, client):
        """`sector` stays in the payload for older readers; `sectors` is what
        anything should group or filter on."""
        items = (await client.get("/api/timeline?days=90")).json()["items"]
        rows = {i["id"]: i for i in items}
        assert rows["CVE-2026-0001"]["sector"] == "Energy"
        assert rows["CVE-2026-0001"]["sectors"] == ["Energy"]
        # Unclassified: no membership and no column.
        assert rows["CVE-2026-0007"]["sector"] is None
        assert rows["CVE-2026-0007"]["sectors"] == []
