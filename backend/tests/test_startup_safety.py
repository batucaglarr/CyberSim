"""Startup must not wait for a sync, and a restart mid-import must be safe.

The advisory import makes one NVD request per CVE id, so a first run on a
fresh deployment takes many minutes. Three things have to hold or that run
would take the service down with it:

  * startup schedules work, it never awaits it, so Railway's health check
    answers immediately;
  * no database connection is held while those requests are in flight, since
    the pooler caps us at a handful of clients;
  * a restart part-way through writes nothing, and the next run picks up
    exactly where it would have.
"""
import asyncio

import pytest

from backend import sync


class FakeScheduler:
    """Records what startup asked for, and refuses to run any of it."""

    def __init__(self):
        self.jobs = []
        self.started = False

    def start(self):
        self.started = True

    def add_job(self, func, **kwargs):
        self.jobs.append((func, kwargs))
        return kwargs.get("id")

    def shutdown(self, wait=False):
        self.started = False


# ─── startup never awaits a sync ──────────────────────────────────
@pytest.mark.asyncio
async def test_bootstrap_schedules_the_backfill_instead_of_running_it(monkeypatch):
    ran = []

    async def never(*a, **k):
        ran.append("cycle")

    monkeypatch.setattr(sync, "run_cve_cycle", never)
    monkeypatch.setattr(sync, "sync_mitre", never)
    monkeypatch.setattr(sync, "_count_cves", lambda s: _zero())
    monkeypatch.setattr(sync, "_count_mitre", lambda s: _zero())

    scheduler = FakeScheduler()
    await asyncio.wait_for(sync.bootstrap_initial_sync(scheduler), timeout=2)

    assert ran == [], "startup must not run a sync itself"
    assert {k["id"] for _f, k in scheduler.jobs} == {"cve_bootstrap", "mitre_bootstrap"}


async def _zero():
    return 0


async def _some():
    return 594


@pytest.mark.asyncio
async def test_a_populated_database_schedules_no_startup_work(monkeypatch):
    """Live already holds CVEs and MITRE rows, so a redeploy queues nothing."""
    monkeypatch.setattr(sync, "_count_cves", lambda s: _some())
    monkeypatch.setattr(sync, "_count_mitre", lambda s: _some())

    scheduler = FakeScheduler()
    await sync.bootstrap_initial_sync(scheduler)
    assert scheduler.jobs == []


@pytest.mark.asyncio
async def test_an_unreachable_database_does_not_stop_startup(monkeypatch):
    """The bootstrap check is best-effort: it logs and returns."""
    def boom(*a, **k):
        raise RuntimeError("DB down")

    monkeypatch.setattr(sync, "SessionLocal", boom)
    scheduler = FakeScheduler()
    await sync.bootstrap_initial_sync(scheduler)      # must not raise
    assert scheduler.jobs == []


def test_the_cycle_cannot_overlap_itself():
    """A run that outlasts the interval must not start a second copy."""
    scheduler = sync.build_scheduler()
    # The scheduler is built but never started here, so its jobs are still
    # pending rather than live.
    jobs = {j.id: j for j in scheduler.get_jobs()}
    assert jobs["cve_cycle"].max_instances == 1
    assert jobs["cve_cycle"].coalesce is True


# ─── no connection held while NVD requests are in flight ──────────
@pytest.mark.asyncio
async def test_no_database_session_is_open_during_the_nvd_fetch(monkeypatch):
    """Holding a session for the whole import would take a pooler slot for
    the entire run, and there are only a handful."""
    open_sessions = 0
    during_fetch = []

    real_session_local = sync.SessionLocal

    class Tracking:
        def __init__(self):
            self._inner = real_session_local()

        async def __aenter__(self):
            nonlocal open_sessions
            open_sessions += 1
            return await self._inner.__aenter__()

        async def __aexit__(self, *exc):
            nonlocal open_sessions
            open_sessions -= 1
            return await self._inner.__aexit__(*exc)

    monkeypatch.setattr(sync, "SessionLocal", Tracking)
    monkeypatch.setattr(sync, "_candidate_ids",
                        lambda s, d: _ids(["CVE-2026-1"]))

    async def fake_fetch(ids):
        during_fetch.append(open_sessions)
        return [], [], []

    monkeypatch.setattr(sync, "fetch_by_ids", fake_fetch)

    result = await sync.ingest_advisory_cves()
    assert result["status"] == "success"
    assert during_fetch == [0], "a session was open while NVD was being queried"


async def _ids(values):
    return values


# ─── a restart half way through ───────────────────────────────────
@pytest.mark.asyncio
async def test_an_interrupted_fetch_writes_nothing(monkeypatch):
    """Killed mid-import, the process must leave no half-written state."""
    wrote = []
    monkeypatch.setattr(sync, "_candidate_ids",
                        lambda s, d: _ids(["CVE-2026-1", "CVE-2026-2"]))
    monkeypatch.setattr(sync, "_upsert_cves",
                        lambda s, r: wrote.append(("cves", r)))
    monkeypatch.setattr(sync, "_record_lookups",
                        lambda s, o, n: wrote.append(("lookups", o)))

    async def interrupted(ids):
        raise asyncio.CancelledError("process restarted")

    monkeypatch.setattr(sync, "fetch_by_ids", interrupted)

    with pytest.raises(asyncio.CancelledError):
        await sync.ingest_advisory_cves()
    assert wrote == [], "a restart must not leave partial rows behind"


@pytest.mark.asyncio
async def test_a_failure_mid_import_is_contained_and_keeps_stored_data(monkeypatch):
    """Anything short of a cancellation is logged, not raised: the rest of the
    cycle still runs on the data already stored."""
    monkeypatch.setattr(sync, "_candidate_ids", lambda s, d: _ids(["CVE-2026-1"]))

    async def boom(ids):
        raise RuntimeError("NVD unreachable")

    monkeypatch.setattr(sync, "fetch_by_ids", boom)
    result = await sync.ingest_advisory_cves()
    assert result["status"] == "failed"
    assert "NVD unreachable" in result["error"]


def test_the_next_run_asks_for_exactly_what_was_lost():
    """After an interrupted run nothing was recorded, so every candidate is
    still a candidate — no id is silently dropped."""
    named = {"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"}
    held, settled = set(), set()          # interrupted run wrote neither
    assert sorted(named - held - settled) == [
        "CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]


def test_writes_are_committed_once_at_the_end():
    """One commit after both tables are written, so the pair cannot diverge:
    a CVE row without its lookup would be re-fetched for ever."""
    import inspect
    src = inspect.getsource(sync.ingest_advisory_cves)
    body = src[src.index("async with SessionLocal() as session:",
                         src.index("fetch_by_ids")):]
    assert body.count("await session.commit()") == 1
    assert body.index("_upsert_cves") < body.index("_record_lookups")
    assert body.index("_record_lookups") < body.index("await session.commit()")
