"""SQLAlchemy ORM models matching the PostgreSQL schema."""
from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal

from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


class CVE(Base):
    __tablename__ = "cves"

    cve_id: Mapped[str] = mapped_column(Text, primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    severity: Mapped[str | None] = mapped_column(Text)          # CRITICAL/HIGH/MEDIUM/LOW
    sector: Mapped[str | None] = mapped_column(Text)            # energy/water/finance/telecom/null
    risk_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    matched_keyword: Mapped[str | None] = mapped_column(Text)
    cpe_vendor: Mapped[str | None] = mapped_column(Text)        # primary CPE vendor
    cpe_product: Mapped[str | None] = mapped_column(Text)       # primary CPE product
    # ─── Exploitation data ───────────────────────────────────────
    # In the CISA KEV catalogue: attackers are known to use this.
    kev: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    # FIRST EPSS: probability of exploitation in the next 30 days. NULL means
    # "no estimate" — it must never be shown or stored as 0.
    epss: Mapped[Decimal | None] = mapped_column(Numeric(6, 5))
    epss_percentile: Mapped[Decimal | None] = mapped_column(Numeric(6, 5))
    enriched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        Index("ix_cves_sector", "sector"),
        Index("ix_cves_severity", "severity"),
        Index("ix_cves_cpe_vendor", "cpe_vendor"),
        Index("ix_cves_kev", "kev"),
        Index("ix_cves_epss", epss.desc()),
        Index("ix_cves_published_at", published_at.desc()),
        Index("ix_cves_risk_score", risk_score.desc()),
    )


class SectorScore(Base):
    __tablename__ = "sector_scores"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    snapshot_date: Mapped[date] = mapped_column(Date, nullable=False)
    sector: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cve_count: Mapped[int | None] = mapped_column(Integer)
    critical_count: Mapped[int | None] = mapped_column(Integer)
    avg_cvss: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))

    __table_args__ = (
        UniqueConstraint("snapshot_date", "sector", name="uq_sector_scores_date_sector"),
    )


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    technique_id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str | None] = mapped_column(Text)
    # Kept for older readers; `tactics` is the real list — a technique can
    # belong to more than one tactic.
    tactic: Mapped[str | None] = mapped_column(Text)
    tactics: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    description: Mapped[str | None] = mapped_column(Text)
    sectors: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SyncLog(Base):
    __tablename__ = "sync_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str | None] = mapped_column(Text)            # success/partial/failed
    cves_fetched: Mapped[int | None] = mapped_column(Integer)
    cves_inserted: Mapped[int | None] = mapped_column(Integer)
    cves_updated: Mapped[int | None] = mapped_column(Integer)
    error_message: Mapped[str | None] = mapped_column(Text)
