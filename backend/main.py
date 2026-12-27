"""CyberSim Threat Intelligence API.

Every endpoint reads only from PostgreSQL. No user request ever hits the NVD
API — a background APScheduler worker (see backend/sync.py) keeps the database
fresh. Response shapes are identical to the previous in-memory implementation
so the frontend keeps working untouched.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .actors import KNOWN_ATTACKS, actors_for_sector
from .classification import SECTOR_KEYWORDS, compute_risk_scores, severity_label
from .config import settings
from .db import engine, get_session
from .logging_config import get_logger
from .mitre import TACTIC_ORDER, tactic_label, technique_url
from .models import CVE, CisaAdvisory, CveSector, MitreTechnique, SectorScore, SyncLog
from .sync import bootstrap_initial_sync, build_scheduler

log = get_logger("api")


# ─── Lifespan: start/stop the background sync scheduler ───────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Fatal startup gate: refuse to serve traffic without a reachable database.
    # Raising here makes uvicorn abort startup with a non-zero exit code rather
    # than running a half-working app that would fail every request.
    if not settings.database_url:
        log.critical("DATABASE_URL is not set — refusing to start.")
        raise RuntimeError("DATABASE_URL is not set")
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        log.critical("Database unreachable at startup: %s", exc)
        raise RuntimeError(f"Database unreachable at startup: {exc}") from exc

    scheduler = build_scheduler()
    scheduler.start()
    await bootstrap_initial_sync(scheduler)
    log.info(
        "scheduler started | CVE cycle every %dh, MITRE weekly",
        settings.sync_interval_hours,
    )
    app.state.scheduler = scheduler
    try:
        yield
    finally:
        try:
            scheduler.shutdown(wait=False)
        except Exception:  # noqa: BLE001
            pass


app = FastAPI(title="CyberSim Threat Intelligence API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Row → response mappers (preserve original field names) ───────
def _cve_to_dict(row: CVE) -> dict:
    """Legacy response shape, plus the exploitation fields.

    `cvss` stays 0.0 rather than null for an unscored CVE because the original
    response did that and older readers depend on it; `severity` is "UNSCORED"
    in that case, which is how a reader tells the two apart. New readers should
    use /api/cves with parameters, where `cvss` is null when there is no score.
    """
    return {
        "id": row.cve_id,
        "description": row.description,
        "published": row.published_at.isoformat() if row.published_at else "",
        "cvss": float(row.cvss_score) if row.cvss_score is not None else 0.0,
        "severity": row.severity,
        "sector": row.sector,
        "kev": bool(row.kev),
        "kev_date_added": row.kev_date_added.isoformat() if row.kev_date_added else None,
        # NULL stays null: "no estimate", never 0.
        "epss": float(row.epss) if row.epss is not None else None,
    }


def _cve_row(row: CVE) -> dict:
    """Full per-CVE record for the filtered list and the detail panel."""
    return {
        "id": row.cve_id,
        "description": row.description,
        "published": row.published_at.isoformat() if row.published_at else None,
        "cvss": float(row.cvss_score) if row.cvss_score is not None else None,
        # "nvd" or "cisa": a CVE published days ago often has no NVD score yet,
        # and the page says which source it is showing rather than passing an
        # advisory's score off as NVD's.
        "cvss_source": row.cvss_source,
        "severity": row.severity,
        "sector": row.sector,
        "risk_score": float(row.risk_score) if row.risk_score is not None else None,
        "matched_keyword": row.matched_keyword,
        "cpe_vendor": row.cpe_vendor,
        "cpe_product": row.cpe_product,
        "kev": bool(row.kev),
        "kev_date_added": row.kev_date_added.isoformat() if row.kev_date_added else None,
        "epss": float(row.epss) if row.epss is not None else None,
        "epss_percentile": (
            float(row.epss_percentile) if row.epss_percentile is not None else None
        ),
        "enriched_at": row.enriched_at.isoformat() if row.enriched_at else None,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{row.cve_id}",
        # Filled in by _attach_sector_evidence where the caller needs it: every
        # sector this CVE belongs to and what put it there.
        "sectors": None,
    }


async def _attach_sector_evidence(session: AsyncSession, rows: list[dict]) -> None:
    """Add each CVE's sectors, with the rule and advisory behind them.

    This is why a CVE appears under a sector: a CISA advisory (with its link),
    a CPE vendor match, or a description keyword.
    """
    ids = [r["id"] for r in rows]
    if not ids:
        return
    found = (await session.execute(
        select(CveSector.cve_id, CveSector.sector, CveSector.source,
               CveSector.evidence, CveSector.advisory_id, CveSector.advisory_url)
        .where(CveSector.cve_id.in_(ids))
    )).all()
    by_cve: dict[str, list[dict]] = {}
    for cve_id, sector, source, evidence, advisory_id, advisory_url in found:
        by_cve.setdefault(cve_id, []).append({
            "sector": sector,
            "source": source,              # cisa | cpe | keyword
            "evidence": evidence,
            "advisory_id": advisory_id,
            "advisory_url": advisory_url,
        })
    for row in rows:
        row["sectors"] = sorted(by_cve.get(row["id"], []),
                                key=lambda s: s["sector"])


async def _load_cves(session: AsyncSession) -> list[dict]:
    rows = (await session.execute(select(CVE))).scalars().all()
    return [_cve_to_dict(r) for r in rows]


async def _load_cves_for_scoring(session: AsyncSession) -> list[dict]:
    """CVEs expanded over their sector memberships, for scoring only.

    A CVE can sit in more than one sector once CISA advisories are in play, so
    it appears here once per sector it belongs to. Counts that describe the
    whole set — totals, severity breakdowns, the trend — must keep using
    _load_cves, where every CVE appears exactly once.
    """
    cves = await _load_cves(session)
    memberships = (await session.execute(
        select(CveSector.cve_id, CveSector.sector))).all()
    if not memberships:
        return cves
    by_id = {c["id"]: c for c in cves}
    rows = [{**by_id[cve_id], "sector": sector}
            for cve_id, sector in memberships if cve_id in by_id]
    claimed = {cve_id for cve_id, _ in memberships}
    rows += [c for c in cves if c["id"] not in claimed]
    return rows


# ─── CVE list: filtering, counts and paging ───────────────────────
NEW_WINDOW_HOURS = 24
SECTOR_OPTIONS = ["All", *SECTOR_KEYWORDS.keys(), "Unclassified"]


def _canonical_sector(name: str | None) -> str | None:
    """Accept 'energy', 'Energy', 'ENERGY' and return our stored spelling."""
    if not name:
        return None
    for known in SECTOR_KEYWORDS:
        if known.lower() == name.strip().lower():
            return known
    return None
SEVERITY_OPTIONS = ["All", "Critical", "High", "Medium", "Low", "Unscored"]
SHOW_OPTIONS = ["Everything", "Used in attacks", "New in 24 hours"]
MAX_PAGE_SIZE = 500


def _new_cutoff(hours: int = NEW_WINDOW_HOURS) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


def _sector_clause(sector: str | None):
    """Filter on resolved sector memberships, so the list agrees with the score.

    A CVE named by a CISA advisory for two sectors belongs to both, and must
    appear under both here as well — otherwise a sector's own list would be
    shorter than the CVE count its score was computed from.

    `Unclassified` means it has no membership at all, not a sector named
    'Unclassified'.
    """
    if not sector or sector.lower() == "all":
        return None
    member = select(CveSector.cve_id).where(CveSector.cve_id == CVE.cve_id)
    if sector.lower() == "unclassified":
        # Fall back to the column while cve_sectors is still empty (before the
        # first resolve run), so the filter never silently returns everything.
        return and_(CVE.sector.is_(None), ~member.exists())
    return or_(
        member.where(func.lower(CveSector.sector) == sector.lower()).exists(),
        and_(~member.exists(), func.lower(CVE.sector) == sector.lower()),
    )


def _severity_clause(severity: str | None):
    if not severity or severity.lower() == "all":
        return None
    return func.upper(CVE.severity) == severity.upper()


def _show_clauses(kev: bool | None, new: bool | None, hours: int) -> list:
    clauses = []
    if kev is not None:
        clauses.append(CVE.kev.is_(True) if kev else CVE.kev.is_(False))
    if new is not None:
        # "New" is measured from the publication date, so the first backfill —
        # which stores 90 days of CVEs at once — never counts as new.
        fresh = and_(
            CVE.published_at.is_not(None), CVE.published_at >= _new_cutoff(hours)
        )
        clauses.append(fresh if new else ~fresh)
    return clauses


def _q_clause(q: str | None):
    if not q or not q.strip():
        return None
    like = f"%{q.strip().lower()}%"
    return or_(
        func.lower(CVE.cve_id).like(like),
        func.lower(CVE.description).like(like),
    )


def _filters(
    sector: str | None, severity: str | None, kev: bool | None,
    new: bool | None, q: str | None, hours: int,
) -> list:
    clauses = [
        _sector_clause(sector), _severity_clause(severity), _q_clause(q),
        *_show_clauses(kev, new, hours),
    ]
    return [c for c in clauses if c is not None]


def _order_by(sort: str):
    """Sort orders. Unscored CVEs and CVEs without an EPSS estimate sort last
    rather than being treated as zero."""
    if sort == "epss":
        return [CVE.epss.desc().nullslast(), CVE.cve_id.asc()]
    if sort == "published":
        return [CVE.published_at.desc().nullslast(), CVE.cve_id.asc()]
    if sort == "cvss":
        return [CVE.cvss_score.desc().nullslast(), CVE.cve_id.asc()]
    # Default: what to deal with first — known-exploited before everything
    # else, then by severity.
    return [CVE.kev.desc(), CVE.cvss_score.desc().nullslast(), CVE.cve_id.asc()]


async def _count_where(session: AsyncSession, clauses: list) -> int:
    stmt = select(func.count()).select_from(CVE)
    if clauses:
        stmt = stmt.where(and_(*clauses))
    return (await session.execute(stmt)).scalar_one()


async def _option_counts(
    session: AsyncSession, sector, severity, kev, new, q, hours
) -> dict:
    """Count every filter option with the other active filters still applied.

    Each option answers "how many would I see if I picked this", so the count
    for an option replaces only its own dimension and keeps the rest — the same
    rule for all three dimensions.
    """
    counts: dict[str, dict] = {"sector": {}, "severity": {}, "show": {}}

    # Sector: each option is counted with its own clause, the same one the
    # filter uses. Grouping on CVE.sector instead would count a CVE that only
    # a CISA advisory classifies as Unclassified, so a sector could show 0
    # and still return rows when picked.
    base = _filters(None, severity, kev, new, q, hours)

    async def _count(extra=None):
        clauses = list(base) + ([extra] if extra is not None else [])
        stmt = select(func.count()).select_from(CVE)
        if clauses:
            stmt = stmt.where(and_(*clauses))
        return await session.scalar(stmt) or 0

    for option in SECTOR_OPTIONS:
        counts["sector"][option] = await _count(
            None if option == "All" else _sector_clause(option)
        )

    # Severity: same idea, grouped by severity.
    base = _filters(sector, None, kev, new, q, hours)
    stmt = select(func.upper(CVE.severity), func.count()).group_by(
        func.upper(CVE.severity)
    )
    if base:
        stmt = stmt.where(and_(*base))
    grouped = (await session.execute(stmt)).all()
    by_sev = {(row[0] or "UNSCORED"): row[1] for row in grouped}
    for option in SEVERITY_OPTIONS:
        counts["severity"][option] = (
            sum(by_sev.values()) if option == "All" else by_sev.get(option.upper(), 0)
        )

    # Show: three overlapping options, so three counts over the same base.
    base = _filters(sector, severity, None, None, q, hours)
    fresh = and_(
        CVE.published_at.is_not(None), CVE.published_at >= _new_cutoff(hours)
    )
    counts["show"]["Everything"] = await _count_where(session, base)
    counts["show"]["Used in attacks"] = await _count_where(
        session, [*base, CVE.kev.is_(True)]
    )
    counts["show"]["New in 24 hours"] = await _count_where(session, [*base, fresh])
    return counts


@app.get("/api/cves")
async def list_cves(
    request: Request,
    sector: str | None = None,
    severity: str | None = None,
    kev: bool | None = None,
    new: bool | None = None,
    q: str | None = None,
    sort: str = Query("priority", pattern="^(priority|cvss|epss|published)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    hours: int = Query(NEW_WINDOW_HOURS, ge=1, le=24 * 90),
    session: AsyncSession = Depends(get_session),
):
    """Filtered, sorted, paged CVE list.

    Called with no query parameters at all it returns the original plain array,
    so readers written against the old endpoint keep working; any parameter
    switches it to the envelope with `items`, `total` and per-option `counts`.
    """
    if not request.query_params:
        return await _load_cves(session)

    clauses = _filters(sector, severity, kev, new, q, hours)
    total = await _count_where(session, clauses)

    stmt = select(CVE)
    if clauses:
        stmt = stmt.where(and_(*clauses))
    stmt = stmt.order_by(*_order_by(sort)).limit(page_size).offset((page - 1) * page_size)
    rows = (await session.execute(stmt)).scalars().all()

    items = [_cve_row(r) for r in rows]
    await _attach_sector_evidence(session, items)

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, -(-total // page_size)),
        "sort": sort,
        "counts": await _option_counts(
            session, sector, severity, kev, new, q, hours
        ),
        "new_within_hours": hours,
    }


@app.get("/api/cves/{sector}")
async def list_cves_by_sector(
    sector: str, session: AsyncSession = Depends(get_session)
):
    rows = (
        await session.execute(
            select(CVE).where(func.lower(CVE.sector) == sector.lower())
        )
    ).scalars().all()
    return [_cve_to_dict(r) for r in rows]


@app.get("/api/risk-scores")
async def risk_scores(session: AsyncSession = Depends(get_session)):
    return compute_risk_scores(await _load_cves_for_scoring(session))


@app.get("/api/mitre-techniques")
async def mitre_techniques(session: AsyncSession = Depends(get_session)):
    """Every ICS technique, grouped into columns by tactic.

    Tactics come from the STIX `kill_chain_phases` of each technique, so a
    technique that belongs to several tactics appears in each of their columns.
    Columns are ordered the way an intrusion unfolds, from initial access to
    impact. Revoked and deprecated techniques are dropped at sync time and so
    never appear here.
    """
    rows = (
        await session.execute(select(MitreTechnique).order_by(MitreTechnique.name))
    ).scalars().all()

    by_tactic: dict[str, list] = {}
    for r in rows:
        entry = {
            "id": r.technique_id,
            "name": r.name,
            "tactics": list(r.tactics or []),
            "url": technique_url(r.technique_id),
        }
        for slug in (r.tactics or []):
            by_tactic.setdefault(slug, []).append(entry)

    known = [slug for slug, _ in TACTIC_ORDER]
    extra = sorted(slug for slug in by_tactic if slug not in known)
    columns = [
        {
            "id": slug,
            "name": tactic_label(slug),
            "techniques": sorted(by_tactic[slug], key=lambda t: t["id"]),
        }
        for slug in [*known, *extra]
        if slug in by_tactic
    ]
    return {"total": len(rows), "tactics": columns}


def _seven_day_trend(cves: list[dict]) -> dict:
    """CVEs published on each of the last 7 days, counted by publication date.

    A day with nothing published reports 0. An earlier version spread the whole
    CVE total evenly across the week whenever the real counts were all zero,
    which invented numbers that were never published on those days — a quiet
    week now reads as a quiet week.
    """
    today = datetime.now(timezone.utc).date()
    trend = {}
    for i in range(7):
        d = (today - timedelta(days=6 - i)).isoformat()
        trend[d] = 0
    for c in cves:
        pub = (c.get("published") or "")[:10]
        if pub in trend:
            trend[pub] += 1
    return trend


@app.get("/api/stats")
async def stats(session: AsyncSession = Depends(get_session)):
    cves = await _load_cves(session)          # each CVE once: totals, severity
    # Per-sector counts follow memberships, so they agree with the score and
    # with the CVE list's own sector filter.
    sector_rows = await _load_cves_for_scoring(session)
    # Unclassified means exactly what the sector filter means by it: no
    # membership and no sector on the row itself.
    claimed = {r["id"] for r in sector_rows if r["sector"] is not None}
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    sector_counts: dict = {}
    unscored = 0        # CVSS missing from every source — not counted as Low
    unclassified = 0    # matched no sector keyword — not defaulted into Energy
    kev_count = 0        # in the CISA KEV catalogue
    epss_count = 0       # has a FIRST EPSS estimate
    for c in cves:
        sev = c["severity"]
        if sev == "UNSCORED" or c["cvss"] is None:
            unscored += 1
        else:
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        if c["sector"] is None and c["id"] not in claimed:
            unclassified += 1

        if c.get("kev"):
            kev_count += 1
        if c.get("epss") is not None:
            epss_count += 1

    for row in sector_rows:
        if row["sector"] is not None:
            sector_counts[row["sector"]] = sector_counts.get(row["sector"], 0) + 1

    trend = _seven_day_trend(cves)

    scored_total = len(cves) - unscored
    scored_sum = sum(c["cvss"] for c in cves if c["cvss"] is not None and c["severity"] != "UNSCORED")

    return {
        "total": len(cves),
        "critical": sev_counts["CRITICAL"],
        "high": sev_counts["HIGH"],
        "medium": sev_counts["MEDIUM"],
        "low": sev_counts["LOW"],
        "unscored": unscored,
        "unclassified": unclassified,
        "kev": kev_count,
        "with_epss": epss_count,
        "scored_total": scored_total,
        "avg_cvss": round(scored_sum / scored_total, 2) if scored_total else 0.0,
        "sector_counts": sector_counts,
        "trend": [{"date": d, "count": v} for d, v in trend.items()],
        "last_updated": datetime.now(timezone.utc).isoformat(),
    }


# ─── New endpoints ────────────────────────────────────────────────
@app.get("/api/changes")
async def changes(
    hours: int = Query(NEW_WINDOW_HOURS, ge=1, le=24 * 90),
    session: AsyncSession = Depends(get_session),
):
    """What changed in the last `hours`.

    New CVEs are counted by publication date, so the initial 90-day backfill —
    which stores everything at one moment — is not reported as new. Sector
    movement compares the newest daily snapshot against the one before it; with
    only one snapshot stored there is nothing to compare, and the response says
    so instead of implying nothing moved.
    """
    cutoff = _new_cutoff(hours)

    fresh = and_(CVE.published_at.is_not(None), CVE.published_at >= cutoff)
    new_total = await _count_where(session, [fresh])
    new_critical = await _count_where(
        session, [fresh, func.upper(CVE.severity) == "CRITICAL"]
    )
    newly_kev = await _count_where(
        session,
        [
            CVE.kev.is_(True),
            CVE.kev_date_added.is_not(None),
            CVE.kev_date_added >= cutoff.date(),
        ],
    )

    dates = (
        await session.execute(
            select(SectorScore.snapshot_date)
            .distinct()
            .order_by(SectorScore.snapshot_date.desc())
            .limit(2)
        )
    ).scalars().all()

    sector_changes: list[dict] = []
    detail: str | None = None
    current_date = dates[0].isoformat() if dates else None
    previous_date = dates[1].isoformat() if len(dates) > 1 else None

    if not dates:
        detail = "No sector snapshot has been written yet."
    elif len(dates) == 1:
        detail = (
            "Only one daily snapshot exists so far, so there is nothing to "
            "compare it with. Sector movement appears after the next one."
        )
    else:
        rows = (
            await session.execute(
                select(SectorScore).where(SectorScore.snapshot_date.in_(dates[:2]))
            )
        ).scalars().all()
        current = {
            r.sector: r for r in rows if r.snapshot_date == dates[0]
        }
        previous = {
            r.sector: r for r in rows if r.snapshot_date == dates[1]
        }
        for sector in sorted(set(current) | set(previous)):
            now_row, before_row = current.get(sector), previous.get(sector)
            now_score = (
                float(now_row.risk_score)
                if now_row is not None and now_row.risk_score is not None
                else None
            )
            before_score = (
                float(before_row.risk_score)
                if before_row is not None and before_row.risk_score is not None
                else None
            )
            if now_score == before_score:
                continue
            sector_changes.append({
                "sector": sector,
                "from": before_score,
                "to": now_score,
                "change": (
                    round(now_score - before_score, 1)
                    if now_score is not None and before_score is not None
                    else None
                ),
            })

    return {
        "hours": hours,
        "since": cutoff.isoformat(),
        "new_cves": new_total,
        "new_critical": new_critical,
        "newly_in_kev": newly_kev,
        "sector_changes": sector_changes,
        "snapshot": {"current": current_date, "previous": previous_date},
        "detail": detail,
    }


@app.get("/api/timeline")
async def timeline(
    days: int = Query(90, ge=1, le=365),
    session: AsyncSession = Depends(get_session),
):
    """Every CVE in the window, trimmed to what the 90-day strips need.

    `sectors` is the resolved list, by the same rule the CVE list's sector
    filter uses: the memberships in cve_sectors, falling back to the stored
    column only for a CVE that has none. A CVE a CISA advisory names for two
    sectors belongs to both, so it is drawn on both strips.

    `sector` is the single stored column, kept for older readers. Nothing
    should group or filter on it: it is NULL for every CVE that only an
    advisory classifies, which is what used to leave the Water strip empty
    beside a Water list with rows in it.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    rows = (
        await session.execute(
            select(
                CVE.cve_id, CVE.sector, CVE.cvss_score, CVE.severity,
                CVE.kev, CVE.published_at,
            )
            .where(CVE.published_at.is_not(None), CVE.published_at >= cutoff)
            .order_by(CVE.published_at.asc())
        )
    ).all()

    memberships: dict[str, list[str]] = {}
    if rows:
        found = (await session.execute(
            select(CveSector.cve_id, CveSector.sector)
            .where(CveSector.cve_id.in_([r.cve_id for r in rows]))
        )).all()
        for cve_id, sector in found:
            memberships.setdefault(cve_id, []).append(sector)

    def sectors_for(row) -> list[str]:
        resolved = memberships.get(row.cve_id)
        if resolved:
            return sorted(resolved)
        return [row.sector] if row.sector else []

    return {
        "days": days,
        "from": cutoff.isoformat(),
        "to": datetime.now(timezone.utc).isoformat(),
        "items": [
            {
                "id": r.cve_id,
                "sector": r.sector,
                "sectors": sectors_for(r),
                "cvss": float(r.cvss_score) if r.cvss_score is not None else None,
                "severity": r.severity,
                "kev": bool(r.kev),
                "published_at": r.published_at.isoformat() if r.published_at else None,
            }
            for r in rows
        ],
    }


@app.get("/api/trend")
async def trend(days: int = 30, session: AsyncSession = Depends(get_session)):
    """Real historical sector risk time series from sector_scores snapshots."""
    cutoff = datetime.now(timezone.utc).date() - timedelta(days=days)
    rows = (
        await session.execute(
            select(SectorScore)
            .where(SectorScore.snapshot_date >= cutoff)
            .order_by(SectorScore.snapshot_date.asc(), SectorScore.sector.asc())
        )
    ).scalars().all()
    return [
        {
            "date": r.snapshot_date.isoformat(),
            "sector": r.sector,
            "risk_score": float(r.risk_score) if r.risk_score is not None else 0.0,
            "cve_count": r.cve_count or 0,
            "critical_count": r.critical_count or 0,
            "avg_cvss": float(r.avg_cvss) if r.avg_cvss is not None else 0.0,
        }
        for r in rows
    ]


@app.get("/api/health")
async def health_detailed(session: AsyncSession = Depends(get_session)):
    db_connected = True
    cve_count = 0
    last_sync_at = None
    last_sync_status = None
    try:
        cve_count = (
            await session.execute(select(func.count()).select_from(CVE))
        ).scalar_one()
        last = (
            await session.execute(
                select(SyncLog).order_by(SyncLog.started_at.desc()).limit(1)
            )
        ).scalar_one_or_none()
        if last:
            last_sync_at = (
                last.finished_at or last.started_at
            ).isoformat() if (last.finished_at or last.started_at) else None
            last_sync_status = last.status
    except Exception as exc:  # noqa: BLE001
        db_connected = False
        log.error("health check DB error: %s", exc)
    return {
        "status": "ok" if db_connected else "degraded",
        "db_connected": db_connected,
        "last_sync_at": last_sync_at,
        "last_sync_status": last_sync_status,
        "cve_count": cve_count,
    }


@app.get("/api/sync-status")
async def sync_status(session: AsyncSession = Depends(get_session)):
    last = (
        await session.execute(
            select(SyncLog).order_by(SyncLog.started_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    if last is None:
        return {"status": "none", "detail": "no sync has run yet"}
    return {
        "id": last.id,
        "started_at": last.started_at.isoformat() if last.started_at else None,
        "finished_at": last.finished_at.isoformat() if last.finished_at else None,
        "status": last.status,
        "cves_fetched": last.cves_fetched,
        "cves_inserted": last.cves_inserted,
        "cves_updated": last.cves_updated,
        "error_message": last.error_message,
    }


# ─── Threat-actor reference data ──────────────────────────────────
# Attributed origins of groups publicly reported to target these sectors. This
# is reference data compiled from public reporting, not observed traffic, and
# the map that draws it says so. `country_code` is what lights a country on
# that map.
@app.get("/api/threat-actors")
async def threat_actors(sector: str | None = None):
    """Groups officially linked to a sector, each with its source.

    Every country and sector link here is backed by a MITRE ATT&CK group entry
    or a CISA advisory; see backend/actors.py, which also records the claims
    that were withheld for lack of a source.
    """
    return actors_for_sector(_canonical_sector(sector) if sector else None)


@app.get("/api/known-attacks")
async def known_attacks(sector: str | None = None):
    """Documented incidents per sector. History only — never part of a score."""
    name = _canonical_sector(sector) if sector else None
    if name:
        return {"sector": name, "attacks": KNOWN_ATTACKS.get(name, [])}
    return {"sector": None, "attacks": KNOWN_ATTACKS}


@app.get("/api/summary")
async def summary(session: AsyncSession = Depends(get_session)):
    cves = await _load_cves(session)          # each CVE once: totals and trend
    risk = compute_risk_scores(await _load_cves_for_scoring(session))

    total_critical = sum(1 for c in cves if c.get("severity") == "CRITICAL")
    num_sectors = len(SECTOR_KEYWORDS)

    # Only sectors with data (non-null risk_score) can be the top threat.
    scored_sectors = {s: d for s, d in risk.items() if d.get("risk_score") is not None}
    if scored_sectors:
        top_sector_name = max(scored_sectors, key=lambda s: scored_sectors[s]["risk_score"])
        top_sector_data = scored_sectors[top_sector_name]
    else:
        top_sector_name = None
        top_sector_data = {"risk_score": None}

    sector_cves = [c for c in cves if c["sector"] == top_sector_name]
    top_cve_id = max(sector_cves, key=lambda c: c["cvss"])["id"] if sector_cves else "N/A"

    trend_counts = _seven_day_trend(cves)
    day_values = list(trend_counts.values())
    first_half_avg = sum(day_values[:3]) / 3 if day_values else 0
    last_half_avg = sum(day_values[-3:]) / 3 if day_values else 0
    trend_direction = "increasing" if last_half_avg > first_half_avg else "decreasing"

    sectors_at_risk = [
        s for s, d in risk.items()
        if d["risk_score"] is not None and d["risk_score"] >= 6.0
    ]

    return {
        "headline": f"{total_critical} critical CVEs detected across {num_sectors} sectors",
        "top_threat": {
            "sector": top_sector_name,
            "risk_score": top_sector_data["risk_score"],
            "top_cve": top_cve_id,
        },
        "trend": trend_direction,
        "sectors_at_risk": sectors_at_risk,
    }


@app.get("/health")
async def health():
    return {"status": "ok", "ts": datetime.now(timezone.utc).isoformat()}


if __name__ == "__main__":
    # Local / platform entrypoint: bind 0.0.0.0 and honor $PORT (Railway sets it),
    # falling back to 8000 when PORT is unset. Port is never hardcoded.
    import os

    import uvicorn

    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("backend.main:app", host="0.0.0.0", port=port)
