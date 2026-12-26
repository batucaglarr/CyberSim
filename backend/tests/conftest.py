"""Test fixtures.

The API tests run against a throwaway in-memory SQLite database with the same
ORM tables, so they are fast, deterministic and never touch the real one. The
app's `get_session` dependency is overridden to point at it, and the lifespan
(which starts the background scheduler) is never run.
"""
from __future__ import annotations

import os
from datetime import date, datetime, timedelta, timezone

import pytest
import pytest_asyncio

# The app module builds its engine from DATABASE_URL at import time, so give it
# something valid-looking before anything imports it. Nothing connects to it.
os.environ.setdefault(
    "DATABASE_URL", "postgresql+asyncpg://user:pass@localhost:5432/placeholder"
)

from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    async_sessionmaker,
    create_async_engine,
)

from backend.db import get_session  # noqa: E402
from backend.main import app  # noqa: E402
from backend.models import CVE, CveSector, SectorScore  # noqa: E402

NOW = datetime.now(timezone.utc)


def make_cve(
    cve_id: str,
    *,
    cvss: float | None = 7.5,
    severity: str = "HIGH",
    sector: str | None = "Energy",
    kev: bool = False,
    kev_date_added: date | None = None,
    epss: float | None = 0.01,
    published_days_ago: float = 10.0,
    description: str = "A vulnerability in a control system.",
) -> CVE:
    return CVE(
        cve_id=cve_id,
        description=description,
        cvss_score=cvss,
        severity=severity,
        sector=sector,
        risk_score=None,
        published_at=NOW - timedelta(days=published_days_ago),
        last_modified=NOW,
        matched_keyword=None,
        cpe_vendor=None,
        cpe_product=None,
        kev=kev,
        kev_date_added=kev_date_added,
        epss=epss,
        epss_percentile=None,
        enriched_at=NOW,
    )


# A fixed set covering every filter dimension, including the awkward cases:
# unclassified sector, unscored CVSS, no EPSS estimate, and KEV membership.
# Built fresh per test: ORM instances bind to the session that persists them,
# so a shared list would leak state from one test database into the next.
def sample_cves() -> list[CVE]:
    return [
        make_cve("CVE-2026-0001", cvss=10.0, severity="CRITICAL", sector="Energy",
                 kev=True, kev_date_added=NOW.date(), epss=0.9),
        make_cve("CVE-2026-0002", cvss=9.4, severity="CRITICAL", sector="Telecom",
                 kev=True, kev_date_added=(NOW - timedelta(days=30)).date(), epss=0.44),
        make_cve("CVE-2026-0003", cvss=8.1, severity="HIGH", sector="Telecom"),
        make_cve("CVE-2026-0004", cvss=7.2, severity="HIGH", sector="Energy",
                 published_days_ago=0.2),
        make_cve("CVE-2026-0005", cvss=5.0, severity="MEDIUM", sector="Finance",
                 epss=None),
        make_cve("CVE-2026-0006", cvss=2.0, severity="LOW", sector=None,
                 description="Something about a bank payment portal."),
        make_cve("CVE-2026-0007", cvss=None, severity="UNSCORED", sector=None,
                 epss=None),
    ]


@pytest_asyncio.fixture
async def session_factory():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        # Only the tables the API reads; mitre_techniques uses a Postgres ARRAY
        # column and has its own tests.
        await conn.run_sync(CVE.__table__.create)
        await conn.run_sync(SectorScore.__table__.create)
        # cve_sectors only: cisa_advisories uses a Postgres ARRAY column that
        # SQLite cannot build, and no API endpoint reads that table directly.
        await conn.run_sync(CveSector.__table__.create)
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def seeded(session_factory):
    async with session_factory() as s:
        s.add_all(sample_cves())
        await s.commit()
    return session_factory


@pytest_asyncio.fixture
async def client(seeded):
    async def override():
        async with seeded() as s:
            yield s

    app.dependency_overrides[get_session] = override
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def empty_client(session_factory):
    """A client over a database with no CVEs and no snapshots at all."""
    async def override():
        async with session_factory() as s:
            yield s

    app.dependency_overrides[get_session] = override
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def add_snapshots(seeded):
    """Write sector_scores snapshots for the given dates.

    Ids are assigned here because the column is a BigInteger primary key, which
    SQLite does not auto-increment (only a plain INTEGER primary key is an
    alias for its rowid). Postgres assigns them itself.
    """
    async def add(rows: list[dict]):
        async with seeded() as s:
            s.add_all([
                SectorScore(id=i, **r) for i, r in enumerate(rows, start=1)
            ])
            await s.commit()
    return add


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail loudly if a test tries to reach the real internet.

    Only the outbound transport is blocked; httpx's ASGI transport, which the
    API tests use to call the app in-process, is untouched.
    """
    async def blocked(self, request):  # pragma: no cover - only runs on misuse
        raise AssertionError(
            f"test tried to make a real request to {request.url}. "
            "Replace the HTTP client with a fake instead."
        )

    monkeypatch.setattr(
        "httpx.AsyncHTTPTransport.handle_async_request", blocked, raising=True
    )
