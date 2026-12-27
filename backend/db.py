"""Async SQLAlchemy 2.x engine and session factory (asyncpg driver).

DATABASE_URL must use the postgresql+asyncpg:// scheme and points at Supabase.
Because Supabase's connection pooler (pgbouncer) does not support prepared
statements the way a direct Postgres connection does, we disable asyncpg's
statement cache to avoid "prepared statement already exists" errors.

TLS is required explicitly rather than left to negotiation. The mode is set by
the DB_SSL_MODE env var (default "require"); see get_connect_args() below. The
same connect args are reused by Alembic (backend/alembic/env.py) so migrations
connect over TLS too.
"""
from __future__ import annotations

import os
import ssl

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from .config import settings


class Base(DeclarativeBase):
    pass


def _build_ssl():
    """Map DB_SSL_MODE to an asyncpg `ssl` value.

    Defaults to "require": the connection is always encrypted, but the server
    certificate is not verified. Tightening to "verify-ca" / "verify-full"
    later is an env-var change, not a code change (see docs/configuration.md).
    """
    mode = os.getenv("DB_SSL_MODE", "require").strip().lower()

    if mode == "disable":
        return False
    if mode in ("allow", "prefer"):
        # Opportunistic TLS, negotiated by asyncpg.
        return True

    ctx = ssl.create_default_context()
    if mode == "require":
        # Encrypt, but do not verify the cert chain or hostname.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif mode == "verify-ca":
        # Verify the cert chain against trusted CAs, but not the hostname.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif mode == "verify-full":
        # Verify both the cert chain and the hostname (hardened).
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        raise RuntimeError(
            f"Invalid DB_SSL_MODE {mode!r}. Use one of: disable, allow, prefer, "
            "require, verify-ca, verify-full."
        )
    return ctx


def get_connect_args() -> dict:
    """asyncpg connect args shared by the app engine and Alembic."""
    return {
        # Required for pgbouncer-fronted Supabase pooler.
        "statement_cache_size": 0,
        # Explicit TLS instead of relying on negotiation.
        "ssl": _build_ssl(),
    }


# Supabase's pooler in session mode allows a fixed number of client
# connections (15 on the default plan) across everything that connects with
# these credentials. SQLAlchemy's defaults — pool_size 5 with max_overflow 10 —
# let a single process open all 15 by itself, so a second process (a local run
# alongside the deployed one, a migration, a manual sync) is refused with
# "max clients reached in session mode". Bounding the pool here leaves room for
# the other users of that quota; a page that opens several requests at once
# queues for a connection instead of failing.
DEFAULT_POOL_SIZE = 5
DEFAULT_MAX_OVERFLOW = 2


def _pool_settings() -> dict:
    return {
        "pool_size": int(os.getenv("DB_POOL_SIZE", str(DEFAULT_POOL_SIZE))),
        "max_overflow": int(os.getenv("DB_MAX_OVERFLOW", str(DEFAULT_MAX_OVERFLOW))),
        # Wait for a free connection rather than erroring instantly under load.
        "pool_timeout": int(os.getenv("DB_POOL_TIMEOUT", "30")),
        # Drop connections the pooler may already have closed underneath us.
        "pool_recycle": int(os.getenv("DB_POOL_RECYCLE", "1800")),
    }


def _make_engine():
    if not settings.database_url:
        raise RuntimeError(
            "DATABASE_URL is not set. Add it to backend/.env "
            "(postgresql+asyncpg://... scheme)."
        )
    return create_async_engine(
        settings.database_url,
        echo=False,
        pool_pre_ping=True,
        connect_args=get_connect_args(),
        **_pool_settings(),
    )


engine = _make_engine()

SessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_session() -> AsyncSession:
    """FastAPI dependency yielding an async session."""
    async with SessionLocal() as session:
        yield session
