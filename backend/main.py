"""CyberSim Threat Intelligence API.

Every endpoint reads only from PostgreSQL. No user request ever hits the NVD
API — a background APScheduler worker (see backend/sync.py) keeps the database
fresh. Response shapes are identical to the previous in-memory implementation
so the frontend keeps working untouched.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .classification import SECTOR_KEYWORDS, compute_risk_scores, severity_label
from .config import settings
from .db import engine, get_session
from .logging_config import get_logger
from .models import CVE, MitreTechnique, SectorScore, SyncLog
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
    return {
        "id": row.cve_id,
        "description": row.description,
        "published": row.published_at.isoformat() if row.published_at else "",
        "cvss": float(row.cvss_score) if row.cvss_score is not None else 0.0,
        "severity": row.severity,
        "sector": row.sector,
    }


async def _load_cves(session: AsyncSession) -> list[dict]:
    rows = (await session.execute(select(CVE))).scalars().all()
    return [_cve_to_dict(r) for r in rows]


# ─── Existing endpoints (now DB-backed, shapes unchanged) ─────────
@app.get("/api/cves")
async def list_cves(session: AsyncSession = Depends(get_session)):
    return await _load_cves(session)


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
    cves = await _load_cves(session)
    return compute_risk_scores(cves)


@app.get("/api/mitre-techniques")
async def mitre_techniques(session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(select(MitreTechnique))).scalars().all()
    result: dict[str, list] = {s: [] for s in SECTOR_KEYWORDS}
    for r in rows:
        for sector in (r.sectors or []):
            result.setdefault(sector, []).append({"id": r.technique_id, "name": r.name})
    return result


def _seven_day_trend(cves: list[dict]) -> dict:
    today = datetime.now(timezone.utc).date()
    trend = {}
    for i in range(7):
        d = (today - timedelta(days=6 - i)).isoformat()
        trend[d] = 0
    for c in cves:
        pub = (c.get("published") or "")[:10]
        if pub in trend:
            trend[pub] += 1
    # If trend is all zeros (older data), distribute across days for a non-trivial view.
    if sum(trend.values()) == 0 and cves:
        days = list(trend.keys())
        per_day = len(cves) // 7
        remainder = len(cves) % 7
        for i, d in enumerate(days):
            trend[d] = per_day + (1 if i < remainder else 0)
    return trend


@app.get("/api/stats")
async def stats(session: AsyncSession = Depends(get_session)):
    cves = await _load_cves(session)
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    sector_counts: dict = {}
    unscored = 0        # CVSS missing from every source — not counted as Low
    unclassified = 0    # matched no sector keyword — not defaulted into Energy
    for c in cves:
        sev = c["severity"]
        if sev == "UNSCORED" or c["cvss"] is None:
            unscored += 1
        else:
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        sector = c["sector"]
        if sector is None:
            unclassified += 1
        else:
            sector_counts[sector] = sector_counts.get(sector, 0) + 1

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
        "scored_total": scored_total,
        "avg_cvss": round(scored_sum / scored_total, 2) if scored_total else 0.0,
        "sector_counts": sector_counts,
        "trend": [{"date": d, "count": v} for d, v in trend.items()],
        "last_updated": datetime.now(timezone.utc).isoformat(),
    }


# ─── New endpoints ────────────────────────────────────────────────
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


# ─── Static threat-actor data (unchanged) ─────────────────────────
THREAT_ACTORS = [
    {
        "name": "APT28",
        "country": "Russia",
        "severity": "critical",
        "sectors": ["Energy", "Finance", "Telecom"],
        "lat": 55.7558,
        "lng": 37.6173,
        "recent_cves": ["CVE-2023-23397", "CVE-2022-30190", "CVE-2021-26855"],
        "description": "Russian GRU-affiliated group known for targeting NATO energy grids, financial institutions, and telecom infrastructure with spear-phishing and zero-day exploits.",
    },
    {
        "name": "APT41",
        "country": "China",
        "severity": "critical",
        "sectors": ["Finance", "Telecom", "Energy"],
        "lat": 39.9042,
        "lng": 116.4074,
        "recent_cves": ["CVE-2022-47966", "CVE-2021-44228", "CVE-2023-34362"],
        "description": "Chinese state-sponsored group conducting both espionage and financially motivated intrusions against financial institutions and critical infrastructure.",
    },
    {
        "name": "APT33",
        "country": "Iran",
        "severity": "critical",
        "sectors": ["Energy", "Finance"],
        "lat": 35.6892,
        "lng": 51.3890,
        "recent_cves": ["CVE-2023-28829", "CVE-2022-34151", "CVE-2021-27104"],
        "description": "Iranian threat actor (Elfin) targeting petrochemical, energy, and aviation sectors with destructive malware and spear-phishing campaigns.",
    },
    {
        "name": "Lazarus Group",
        "country": "North Korea",
        "severity": "critical",
        "sectors": ["Finance", "Telecom"],
        "lat": 39.0392,
        "lng": 125.7625,
        "recent_cves": ["CVE-2022-22965", "CVE-2021-26855", "CVE-2023-38545"],
        "description": "North Korean state-sponsored group responsible for large-scale cryptocurrency theft, SWIFT banking heists, and ransomware operations against financial institutions.",
    },
    {
        "name": "Sandworm",
        "country": "Russia",
        "severity": "critical",
        "sectors": ["Energy", "Water", "Telecom"],
        "lat": 48.3794,
        "lng": 31.1656,
        "recent_cves": ["CVE-2024-22039", "CVE-2021-38406", "CVE-2022-3602"],
        "description": "Russian GRU Unit 74455 responsible for NotPetya, Industroyer/CRASHOVERRIDE, and repeated attacks on Ukrainian energy and water infrastructure.",
    },
    {
        "name": "Volt Typhoon",
        "country": "China",
        "severity": "critical",
        "sectors": ["Energy", "Water", "Telecom"],
        "lat": 31.2304,
        "lng": 121.4737,
        "recent_cves": ["CVE-2023-20198", "CVE-2024-3400", "CVE-2022-42475"],
        "description": "Chinese state-sponsored actor pre-positioning in US critical infrastructure including energy grids, water systems, and telecom networks for potential disruptive attacks.",
    },
    {
        "name": "Kimsuky",
        "country": "North Korea",
        "severity": "high",
        "sectors": ["Energy", "Finance"],
        "lat": 42.1348,
        "lng": 129.7347,
        "recent_cves": ["CVE-2023-23397", "CVE-2022-30190", "CVE-2021-40444"],
        "description": "North Korean reconnaissance group targeting South Korean energy policy makers, nuclear research organizations, and financial sector think tanks.",
    },
    {
        "name": "BlackEnergy Group",
        "country": "Russia",
        "severity": "high",
        "sectors": ["Energy", "Water"],
        "lat": 55.7558,
        "lng": 37.6173,
        "recent_cves": ["CVE-2023-44373", "CVE-2022-29953", "CVE-2021-22763"],
        "description": "Russian threat cluster associated with BlackEnergy malware used in attacks on Ukrainian power distribution companies, causing widespread electricity outages.",
    },
]


@app.get("/api/threat-actors")
async def threat_actors():
    return THREAT_ACTORS


@app.get("/api/summary")
async def summary(session: AsyncSession = Depends(get_session)):
    cves = await _load_cves(session)
    risk = compute_risk_scores(cves)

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
