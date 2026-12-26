"""Background sync worker.

Jobs
----
1. sync_cves           — every SYNC_INTERVAL_HOURS hours
2. enrich_cves         — right after sync_cves (CISA KEV + FIRST EPSS)
3. compute_sector_scores — right after enrich_cves, same cadence
4. sync_mitre          — weekly

The scheduler (APScheduler AsyncIOScheduler) is created here and started from
the FastAPI lifespan handler. A failing sync is logged, records a sync_log row,
and returns cleanly — it must never crash the app.

Also runnable as a CLI:  python -m backend.sync [--mitre] [--enrich] [--all]
"""
from __future__ import annotations

import argparse
import asyncio
import time
from datetime import date, datetime, timezone

import httpx
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import bindparam, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from .cisa import Advisory, fetch_advisories, fetch_changes
from .classification import (
    VENDOR_SECTOR,
    compute_risk_scores,
    cve_risk_score,
)
from .config import settings
from .db import SessionLocal
from .enrich import fetch_epss, fetch_kev, kev_updates
from .logging_config import get_logger
from .mitre import fetch_mitre_techniques
from .models import CVE, CisaAdvisory, CveSector, MitreTechnique, SectorScore, SyncLog
from .nvd import fetch_backfill, fetch_incremental

log = get_logger("sync")

BACKFILL_DAYS = 90


# ─── small DB helpers ─────────────────────────────────────────────
async def _count_cves(session: AsyncSession) -> int:
    return (await session.execute(select(func.count()).select_from(CVE))).scalar_one()


async def _count_mitre(session: AsyncSession) -> int:
    return (
        await session.execute(select(func.count()).select_from(MitreTechnique))
    ).scalar_one()


async def _last_successful_sync(session: AsyncSession) -> datetime | None:
    stmt = (
        select(SyncLog.finished_at)
        .where(SyncLog.status == "success")
        .order_by(SyncLog.finished_at.desc())
        .limit(1)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


# ─── Job 1: sync_cves ─────────────────────────────────────────────
async def sync_cves(force_full: bool = False) -> dict:
    """Fetch CVEs from NVD (incremental, or full backfill on first run) and
    UPSERT them into the cves table. Always writes one sync_log row.

    When force_full is True, re-fetch the entire BACKFILL_DAYS window regardless
    of existing data and update every row that comes back — used to repopulate
    after a parsing/classification fix (e.g. re-scoring CVSS)."""
    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    fetched = inserted = updated = 0
    status = "success"
    error_message: str | None = None

    try:
        async with SessionLocal() as session:
            existing_count = await _count_cves(session)
            last_sync = await _last_successful_sync(session)

            if force_full:
                log.info("force-full requested — re-fetching %d-day window", BACKFILL_DAYS)
                records = await fetch_backfill(BACKFILL_DAYS)
            elif existing_count == 0 or last_sync is None:
                log.info("cves table empty — running %d-day backfill", BACKFILL_DAYS)
                records = await fetch_backfill(BACKFILL_DAYS)
            else:
                log.info("incremental sync of CVEs modified since %s", last_sync.isoformat())
                records = await fetch_incremental(last_sync)

            fetched = len(records)

            if records:
                # Determine insert vs update by checking which ids already exist.
                incoming_ids = [r["cve_id"] for r in records]
                existing_ids = set(
                    (
                        await session.execute(
                            select(CVE.cve_id).where(CVE.cve_id.in_(incoming_ids))
                        )
                    ).scalars()
                )
                inserted = sum(1 for i in incoming_ids if i not in existing_ids)
                updated = len(incoming_ids) - inserted

                await _upsert_cves(session, records)
                await session.commit()

            log.info(
                "sync_cves done | fetched=%d inserted=%d updated=%d | %.1fs",
                fetched, inserted, updated, time.perf_counter() - t0,
            )
    except Exception as exc:  # noqa: BLE001 — never crash the app
        status = "failed"
        error_message = f"{type(exc).__name__}: {exc}"
        log.exception("sync_cves failed: %s", exc)

    await _write_sync_log(
        started, status, fetched, inserted, updated, error_message
    )
    return {
        "status": status,
        "fetched": fetched,
        "inserted": inserted,
        "updated": updated,
    }


async def _upsert_cves(session: AsyncSession, records: list[dict]) -> None:
    rows = [
        {
            "cve_id": r["cve_id"],
            "description": r["description"] or "",
            "cvss_score": r["cvss_score"],
            "severity": r["severity"],
            "sector": r["sector"],
            "risk_score": cve_risk_score(r["cvss_score"], r["sector"]),
            "published_at": r["published_at"],
            "last_modified": r["last_modified"],
            "matched_keyword": r["matched_keyword"],
            "cpe_vendor": r.get("cpe_vendor"),
            "cpe_product": r.get("cpe_product"),
        }
        for r in records
    ]
    stmt = pg_insert(CVE).values(rows)
    stmt = stmt.on_conflict_do_update(
        index_elements=[CVE.cve_id],
        set_={
            "description": stmt.excluded.description,
            "cvss_score": stmt.excluded.cvss_score,
            "severity": stmt.excluded.severity,
            "sector": stmt.excluded.sector,
            "risk_score": stmt.excluded.risk_score,
            "published_at": stmt.excluded.published_at,
            "last_modified": stmt.excluded.last_modified,
            "matched_keyword": stmt.excluded.matched_keyword,
            "cpe_vendor": stmt.excluded.cpe_vendor,
            "cpe_product": stmt.excluded.cpe_product,
            "updated_at": func.now(),
        },
    )
    await session.execute(stmt)


async def _write_sync_log(
    started: datetime,
    status: str,
    fetched: int,
    inserted: int,
    updated: int,
    error_message: str | None,
) -> None:
    try:
        async with SessionLocal() as session:
            session.add(
                SyncLog(
                    started_at=started,
                    finished_at=datetime.now(timezone.utc),
                    status=status,
                    cves_fetched=fetched,
                    cves_inserted=inserted,
                    cves_updated=updated,
                    error_message=error_message,
                )
            )
            await session.commit()
    except Exception as exc:  # noqa: BLE001
        log.error("could not write sync_log row: %s", exc)


# ─── Job 2: enrich_cves (CISA KEV + FIRST EPSS) ──────────────────
async def enrich_cves() -> dict:
    """Refresh KEV flags and EPSS scores for every stored CVE.

    Runs over all stored CVEs rather than just the ones the last sync returned,
    because an old CVE can enter KEV long after it was published and EPSS is
    recalculated daily.

    The two sources are independent and each is contained: a failure in one is
    logged, leaves the values already in the database untouched, and still lets
    the other run. Nothing in here can fail the NVD sync — the caller treats a
    failed enrichment as a non-event.
    """
    t0 = time.perf_counter()
    result = {
        "kev": "skipped", "epss": "skipped",
        "kev_changed": 0, "epss_updated": 0, "epss_missing": 0,
    }

    try:
        async with SessionLocal() as session:
            stored = (
                await session.execute(
                    select(CVE.cve_id, CVE.kev, CVE.kev_date_added).order_by(CVE.cve_id)
                )
            ).all()
    except Exception as exc:  # noqa: BLE001
        log.exception("enrich_cves could not read stored CVEs: %s", exc)
        return {**result, "status": "failed", "error": str(exc)}

    if not stored:
        log.info("enrich_cves: no CVEs stored yet — nothing to enrich")
        return {**result, "status": "success"}

    cve_ids = [r.cve_id for r in stored]

    # ─── CISA KEV ───────────────────────────────────────────────
    try:
        catalogue = await fetch_kev()
        updates = kev_updates(
            [(r.cve_id, r.kev, r.kev_date_added) for r in stored], catalogue
        )
        if updates:
            async with SessionLocal() as session:
                upd = (
                    CVE.__table__.update()
                    .where(CVE.__table__.c.cve_id == bindparam("b_id"))
                    .values(kev=bindparam("b_kev"), kev_date_added=bindparam("b_date"))
                )
                await session.execute(upd, updates)
                await session.commit()
        result["kev"] = "success"
        result["kev_changed"] = len(updates)
        log.info(
            "KEV enrichment done | %d of %d stored CVEs in the catalogue, %d rows changed",
            sum(1 for i in cve_ids if i in catalogue), len(cve_ids), len(updates),
        )
    except Exception as exc:  # noqa: BLE001 — must not fail the sync
        result["kev"] = "failed"
        result["kev_error"] = str(exc)
        log.exception("KEV enrichment failed, keeping existing flags: %s", exc)

    # ─── FIRST EPSS ─────────────────────────────────────────────
    try:
        scores = await fetch_epss(cve_ids)
        if scores:
            now = datetime.now(timezone.utc)
            rows = [
                {
                    "b_id": cve_id,
                    "b_epss": v["epss"],
                    "b_pct": v["percentile"],
                    "b_at": now,
                }
                for cve_id, v in scores.items()
            ]
            async with SessionLocal() as session:
                upd = (
                    CVE.__table__.update()
                    .where(CVE.__table__.c.cve_id == bindparam("b_id"))
                    .values(
                        epss=bindparam("b_epss"),
                        epss_percentile=bindparam("b_pct"),
                        enriched_at=bindparam("b_at"),
                    )
                )
                await session.execute(upd, rows)
                await session.commit()
        result["epss"] = "success"
        result["epss_updated"] = len(scores)
        result["epss_missing"] = len(cve_ids) - len(scores)
        # CVEs with no estimate keep NULL: absent from the response means
        # "no estimate", which is not the same as a probability of zero.
        log.info(
            "EPSS enrichment done | %d of %d stored CVEs have an estimate",
            len(scores), len(cve_ids),
        )
    except Exception as exc:  # noqa: BLE001 — must not fail the sync
        result["epss"] = "failed"
        result["epss_error"] = str(exc)
        log.exception("EPSS enrichment failed, keeping existing scores: %s", exc)

    status = "success" if "failed" not in (result["kev"], result["epss"]) else "partial"
    log.info("enrich_cves %s | %.1fs", status, time.perf_counter() - t0)
    return {**result, "status": status}


# ─── Job 3: CISA ICS advisories ───────────────────────────────────
# Advisories older than this are not downloaded. CISA keeps everything back to
# 2010; our CVEs live in a 90-day window, so two calendar years is already far
# more history than any of them can match, and it keeps the first run bounded.
CISA_YEARS = 2


def _advisory_id_of(path: str) -> str:
    return path.rsplit("/", 1)[-1].removesuffix(".json").upper()


def _recent_paths(rows: list[tuple[str, datetime]], years: int = CISA_YEARS
                  ) -> list[tuple[str, datetime]]:
    """Keep advisories from the most recent `years` calendar years present."""
    def year_of(path: str) -> str:
        return path.split("/", 1)[0]
    present = sorted({year_of(p) for p, _ in rows if year_of(p).isdigit()},
                     reverse=True)[:years]
    return [(p, t) for p, t in rows if year_of(p) in present]


async def _upsert_advisories(session: AsyncSession, advisories: list[Advisory],
                             changed_at: dict, now: datetime) -> None:
    if not advisories:
        return
    records = [{
        "advisory_id": a.advisory_id,
        "title": a.title,
        "release_date": a.release_date,
        "url": a.url,
        "sectors": list(a.sectors),
        "raw_sectors": a.raw_sectors,
        "cve_ids": list(a.cve_ids),
        "source_changed_at": changed_at.get(a.advisory_id),
        "fetched_at": now,
    } for a in advisories]

    for chunk in (records[i:i + 500] for i in range(0, len(records), 500)):
        stmt = pg_insert(CisaAdvisory).values(chunk)
        await session.execute(stmt.on_conflict_do_update(
            index_elements=[CisaAdvisory.advisory_id],
            set_={
                "title": stmt.excluded.title,
                "release_date": stmt.excluded.release_date,
                "url": stmt.excluded.url,
                "sectors": stmt.excluded.sectors,
                "raw_sectors": stmt.excluded.raw_sectors,
                "cve_ids": stmt.excluded.cve_ids,
                "source_changed_at": stmt.excluded.source_changed_at,
                "fetched_at": stmt.excluded.fetched_at,
            },
        ))


async def sync_cisa_advisories() -> dict:
    """Import CISA ICS advisories and the sectors they name.

    Only advisories whose source file changed since we last fetched it are
    downloaded. If CISA is unreachable the stored advisories are left exactly
    as they are — the previous import stays in force rather than being wiped —
    and the failure is logged without stopping the rest of the cycle.
    """
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(follow_redirects=True) as client:
            rows = _recent_paths(await fetch_changes(client))

            async with SessionLocal() as session:
                known = {
                    r[0]: r[1] for r in (await session.execute(
                        select(CisaAdvisory.advisory_id,
                               CisaAdvisory.source_changed_at))).all()
                }

            stale = [(p, t) for p, t in rows
                     if known.get(_advisory_id_of(p)) is None
                     or known[_advisory_id_of(p)] < t]
            if not stale:
                log.info("CISA advisories already current | %d stored", len(known))
                return {"status": "success", "fetched": 0, "stored": len(known)}

            advisories, failures = await fetch_advisories(
                client, [p for p, _ in stale])
    except Exception as exc:  # noqa: BLE001
        log.error("CISA advisory import failed, keeping stored advisories: %s", exc)
        return {"status": "failed", "error": str(exc)}

    changed_at = {_advisory_id_of(p): t for p, t in stale}
    now = datetime.now(timezone.utc)
    try:
        async with SessionLocal() as session:
            await _upsert_advisories(session, advisories, changed_at, now)
            total = await session.scalar(
                select(func.count()).select_from(CisaAdvisory))
            await session.commit()
    except Exception as exc:  # noqa: BLE001
        log.error("CISA advisories could not be stored: %s", exc)
        return {"status": "failed", "error": str(exc)}

    took = time.perf_counter() - started
    log.info("CISA advisories done | %d fetched, %d unreadable, %d stored | %.1fs",
             len(advisories), failures, total, took)
    return {"status": "success", "fetched": len(advisories),
            "failed": failures, "stored": total}


# ─── Job 4: resolve every CVE's sectors ───────────────────────────
async def resolve_sectors() -> dict:
    """Rebuild cve_sectors from the three sources, in priority order.

    CISA first, then the CPE vendor/product, then description keywords. A later
    source is used only when the earlier one yields none of our four sectors —
    so a CVE named in an advisory for Critical Manufacturing (a sector we do
    not track) still falls through to CPE and keywords.

    `cves.sector` is left untouched: the risk score and the existing responses
    keep running on exactly the column they always used.
    """
    started = time.perf_counter()
    async with SessionLocal() as session:
        advisories = (await session.execute(
            select(CisaAdvisory.advisory_id, CisaAdvisory.url,
                   CisaAdvisory.sectors, CisaAdvisory.cve_ids))).all()
        cves = (await session.execute(
            select(CVE.cve_id, CVE.sector, CVE.matched_keyword))).all()

        # CVE id -> {sector: (advisory_id, url)}. Exact ID match only; a CVE is
        # never inferred from a vendor or product name.
        from_cisa: dict[str, dict[str, tuple[str, str]]] = {}
        for advisory_id, url, sectors, cve_ids in advisories:
            if not sectors or not cve_ids:
                continue
            for cve_id in cve_ids:
                bucket = from_cisa.setdefault(cve_id.upper(), {})
                for sector in sectors:
                    bucket.setdefault(sector, (advisory_id, url))

        rows: list[dict] = []
        counts = {"cisa": 0, "cpe": 0, "keyword": 0}
        for cve_id, sector, token in cves:
            hit = from_cisa.get(cve_id.upper())
            if hit:
                for s, (advisory_id, url) in sorted(hit.items()):
                    rows.append({"cve_id": cve_id, "sector": s, "source": "cisa",
                                 "evidence": advisory_id,
                                 "advisory_id": advisory_id, "advisory_url": url})
                    counts["cisa"] += 1
                continue
            if not sector:
                continue
            # classify() writes "vendor:term" for a CPE match and a bare vendor
            # token for an unambiguous one; anything else is a keyword.
            source = "cpe" if token and (":" in token or token in VENDOR_SECTOR) \
                else "keyword"
            rows.append({"cve_id": cve_id, "sector": sector, "source": source,
                         "evidence": token, "advisory_id": None,
                         "advisory_url": None})
            counts[source] += 1

        await session.execute(CveSector.__table__.delete())
        for chunk in (rows[i:i + 1000] for i in range(0, len(rows), 1000)):
            await session.execute(pg_insert(CveSector).values(chunk))
        await session.commit()

    took = time.perf_counter() - started
    distinct = len({r["cve_id"] for r in rows})
    log.info("sector resolution done | %d memberships over %d CVEs "
             "(cisa %d, cpe %d, keyword %d) | %.1fs",
             len(rows), distinct, counts["cisa"], counts["cpe"],
             counts["keyword"], took)
    return {"status": "success", "memberships": len(rows), "cves": distinct,
            **counts}


# ─── Job 5: compute_sector_scores ────────────────────────────────
async def compute_sector_scores() -> dict:
    """Recompute per-CVE risk_score, then UPSERT today's sector_scores row for
    each of the 4 sectors."""
    t0 = time.perf_counter()
    try:
        async with SessionLocal() as session:
            rows = (
                await session.execute(
                    select(CVE.cve_id, CVE.cvss_score, CVE.sector, CVE.severity)
                )
            ).all()

            cves = [
                {
                    "cve_id": r.cve_id,
                    # None stays None — unscored CVEs must not be treated as 0,
                    # and unclassified CVEs must not be defaulted into Energy.
                    "cvss": float(r.cvss_score) if r.cvss_score is not None else None,
                    "sector": r.sector,
                    "severity": r.severity,
                }
                for r in rows
            ]

            # 1. Recompute each CVE's risk_score.
            if cves:
                # Core-level UPDATE against the table (not the ORM entity) so the
                # keyed-WHERE executemany isn't reinterpreted as an ORM bulk-by-PK
                # update, which would require the PK inside .values().
                upd = (
                    CVE.__table__.update()
                    .where(CVE.__table__.c.cve_id == bindparam("b_id"))
                    .values(risk_score=bindparam("b_risk"), updated_at=func.now())
                )
                await session.execute(
                    upd,
                    [
                        {
                            "b_id": c["cve_id"],
                            "b_risk": cve_risk_score(c["cvss"], c["sector"]),
                        }
                        for c in cves
                    ],
                )

            # 2. Sector-level composites → today's snapshot.
            # A CVE can belong to more than one sector once CISA advisories are
            # in play, so the composite is computed over sector *memberships*:
            # the same CVE appears once under each sector it belongs to. The
            # formula, the weights and the 90-day window are unchanged — only
            # which CVEs are counted in a sector has improved. Overall totals
            # elsewhere still count each CVE once.
            memberships = (await session.execute(
                select(CveSector.cve_id, CveSector.sector))).all()
            if memberships:
                by_id = {c["cve_id"]: c for c in cves}
                scoring_rows = [
                    {**by_id[cve_id], "sector": sector}
                    for cve_id, sector in memberships if cve_id in by_id
                ]
                # Unclassified CVEs have no membership row; carry them through
                # so the "no sector" bucket stays honest.
                claimed = {cve_id for cve_id, _ in memberships}
                scoring_rows += [c for c in cves if c["cve_id"] not in claimed]
            else:
                # Before resolve_sectors has ever run, fall back to the single
                # column, so a fresh database still produces scores.
                scoring_rows = cves
            scores = compute_risk_scores(scoring_rows)
            today = date.today()
            snapshot_rows = [
                {
                    "snapshot_date": today,
                    "sector": sector,
                    "risk_score": d["risk_score"],
                    "cve_count": d["cve_count"],
                    "critical_count": d["critical_count"],
                    # None for zero-data sectors — stored as NULL, never 0.
                    "avg_cvss": round(d["avg_cvss"], 1) if d["avg_cvss"] is not None else None,
                }
                for sector, d in scores.items()
            ]
            stmt = pg_insert(SectorScore).values(snapshot_rows)
            stmt = stmt.on_conflict_do_update(
                index_elements=[SectorScore.snapshot_date, SectorScore.sector],
                set_={
                    "risk_score": stmt.excluded.risk_score,
                    "cve_count": stmt.excluded.cve_count,
                    "critical_count": stmt.excluded.critical_count,
                    "avg_cvss": stmt.excluded.avg_cvss,
                },
            )
            await session.execute(stmt)
            await session.commit()

            log.info(
                "compute_sector_scores done | %d CVEs, %d sectors | %.1fs",
                len(cves), len(snapshot_rows), time.perf_counter() - t0,
            )
            return {"status": "success", "cves": len(cves)}
    except Exception as exc:  # noqa: BLE001
        log.exception("compute_sector_scores failed: %s", exc)
        return {"status": "failed", "error": str(exc)}


# ─── Job 4: sync_mitre ────────────────────────────────────────────
async def sync_mitre() -> dict:
    """Reload MITRE ATT&CK ICS techniques into mitre_techniques."""
    t0 = time.perf_counter()
    try:
        records = await fetch_mitre_techniques()
        if not records:
            log.warning("sync_mitre fetched 0 techniques — skipping write")
            return {"status": "partial", "count": 0}

        now = datetime.now(timezone.utc)
        rows = [{**r, "updated_at": now} for r in records]

        async with SessionLocal() as session:
            stmt = pg_insert(MitreTechnique).values(rows)
            stmt = stmt.on_conflict_do_update(
                index_elements=[MitreTechnique.technique_id],
                set_={
                    "name": stmt.excluded.name,
                    "tactic": stmt.excluded.tactic,
                    "tactics": stmt.excluded.tactics,
                    "description": stmt.excluded.description,
                    "sectors": stmt.excluded.sectors,
                    "updated_at": stmt.excluded.updated_at,
                },
            )
            await session.execute(stmt)

            # Drop techniques the bundle no longer carries. Without this, a
            # technique that upstream has revoked or deprecated would stay in
            # the table from an earlier sync and keep being served, which is
            # exactly what skipping them at parse time is meant to prevent.
            current_ids = [r["technique_id"] for r in rows]
            removed = (
                await session.execute(
                    MitreTechnique.__table__.delete()
                    .where(MitreTechnique.technique_id.not_in(current_ids))
                    .returning(MitreTechnique.technique_id)
                )
            ).scalars().all()
            await session.commit()

        if removed:
            log.info(
                "sync_mitre removed %d technique(s) no longer in the bundle: %s",
                len(removed), ", ".join(sorted(removed)),
            )
        log.info(
            "sync_mitre done | %d techniques | %.1fs",
            len(rows), time.perf_counter() - t0,
        )
        return {"status": "success", "count": len(rows), "removed": len(removed)}
    except Exception as exc:  # noqa: BLE001
        log.exception("sync_mitre failed: %s", exc)
        return {"status": "failed", "error": str(exc)}


# ─── Combined cycle (CVEs, enrichment, then scores, in that order) ──
async def run_cve_cycle(force_full: bool = False) -> None:
    await sync_cves(force_full=force_full)
    # Enrichment runs over everything stored, not just what this sync returned,
    # and its failures are contained inside enrich_cves.
    await enrich_cves()
    # CISA advisories are a classification source, so they are imported before
    # sectors are resolved. Their failure is contained and never stops the run.
    await sync_cisa_advisories()
    await resolve_sectors()
    await compute_sector_scores()


# ─── Scheduler ────────────────────────────────────────────────────
def build_scheduler() -> AsyncIOScheduler:
    scheduler = AsyncIOScheduler(timezone="UTC")
    interval_hours = settings.sync_interval_hours

    scheduler.add_job(
        run_cve_cycle,
        trigger=IntervalTrigger(hours=interval_hours),
        id="cve_cycle",
        name="sync_cves + compute_sector_scores",
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    scheduler.add_job(
        sync_mitre,
        trigger=IntervalTrigger(weeks=1),
        id="mitre_sync",
        name="sync_mitre",
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    return scheduler


async def bootstrap_initial_sync(scheduler: AsyncIOScheduler) -> None:
    """On startup, kick off an immediate run if the tables are empty so a fresh
    deployment populates itself without waiting for the first interval."""
    try:
        async with SessionLocal() as session:
            cve_count = await _count_cves(session)
            mitre_count = await _count_mitre(session)
    except Exception as exc:  # noqa: BLE001
        log.error("bootstrap check failed (DB not reachable?): %s", exc)
        return

    if cve_count == 0:
        log.info("no CVEs present — scheduling immediate backfill")
        scheduler.add_job(run_cve_cycle, id="cve_bootstrap", name="initial backfill")
    if mitre_count == 0:
        log.info("no MITRE techniques present — scheduling immediate load")
        scheduler.add_job(sync_mitre, id="mitre_bootstrap", name="initial MITRE load")


# ─── CLI entry point ──────────────────────────────────────────────
async def _cli_main(args: argparse.Namespace) -> None:
    if args.cisa and not args.all:
        await sync_cisa_advisories()
        await resolve_sectors()
        await compute_sector_scores()
        return
    if args.enrich and not args.all:
        # Enrichment on its own, without touching NVD.
        await enrich_cves()
        await compute_sector_scores()
        return
    if args.all or not args.mitre:
        await run_cve_cycle(force_full=args.force_full)
    if args.all or args.mitre:
        await sync_mitre()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python -m backend.sync",
        description="Trigger a CyberSim data sync manually.",
    )
    parser.add_argument(
        "--mitre", action="store_true",
        help="Sync only MITRE techniques (skip the CVE cycle).",
    )
    parser.add_argument(
        "--enrich", action="store_true",
        help="Refresh CISA KEV flags and FIRST EPSS scores only (no NVD call).",
    )
    parser.add_argument(
        "--cisa", action="store_true",
        help="Import CISA ICS advisories and re-resolve sectors only.",
    )
    parser.add_argument(
        "--all", action="store_true",
        help="Run everything: CVE sync, enrichment, sector scores, and MITRE.",
    )
    parser.add_argument(
        "--force-full", action="store_true",
        help="Re-fetch the whole 90-day window and update existing rows "
             "(repopulate after a parser/classification fix).",
    )
    args = parser.parse_args()
    asyncio.run(_cli_main(args))


if __name__ == "__main__":
    main()
