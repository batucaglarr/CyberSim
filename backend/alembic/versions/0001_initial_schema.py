"""initial schema: cves, sector_scores, mitre_techniques, sync_log

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "cves",
        sa.Column("cve_id", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("cvss_score", sa.Numeric(3, 1), nullable=True),
        sa.Column("severity", sa.Text(), nullable=True),
        sa.Column("sector", sa.Text(), nullable=True),
        sa.Column("risk_score", sa.Numeric(3, 1), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified", sa.DateTime(timezone=True), nullable=True),
        sa.Column("matched_keyword", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_index("ix_cves_sector", "cves", ["sector"])
    op.create_index("ix_cves_severity", "cves", ["severity"])
    op.create_index("ix_cves_published_at", "cves", [sa.text("published_at DESC")])
    op.create_index("ix_cves_risk_score", "cves", [sa.text("risk_score DESC")])

    op.create_table(
        "sector_scores",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("snapshot_date", sa.Date(), nullable=False),
        sa.Column("sector", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Numeric(3, 1), nullable=True),
        sa.Column("cve_count", sa.Integer(), nullable=True),
        sa.Column("critical_count", sa.Integer(), nullable=True),
        sa.Column("avg_cvss", sa.Numeric(3, 1), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_date", "sector", name="uq_sector_scores_date_sector"),
    )

    op.create_table(
        "mitre_techniques",
        sa.Column("technique_id", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=True),
        sa.Column("tactic", sa.Text(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("sectors", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("technique_id"),
    )

    op.create_table(
        "sync_log",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.Text(), nullable=True),
        sa.Column("cves_fetched", sa.Integer(), nullable=True),
        sa.Column("cves_inserted", sa.Integer(), nullable=True),
        sa.Column("cves_updated", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("sync_log")
    op.drop_table("mitre_techniques")
    op.drop_table("sector_scores")
    op.drop_index("ix_cves_risk_score", table_name="cves")
    op.drop_index("ix_cves_published_at", table_name="cves")
    op.drop_index("ix_cves_severity", table_name="cves")
    op.drop_index("ix_cves_sector", table_name="cves")
    op.drop_table("cves")
