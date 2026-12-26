"""CISA ICS advisories, and one row per (CVE, sector) with its evidence

Revision ID: 0005_cisa_advisories
Revises: 0004_mitre_tactics

`cves.sector` stays exactly as it is: the single sector the risk score and the
existing API are built on. `cve_sectors` sits alongside it and records every
sector a CVE belongs to, which rule decided it, and the advisory behind it when
the evidence came from CISA.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0005_cisa_advisories"
down_revision = "0004_mitre_tactics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cisa_advisories",
        sa.Column("advisory_id", sa.Text(), primary_key=True),
        sa.Column("title", sa.Text(), nullable=False, server_default=""),
        sa.Column("release_date", sa.Date(), nullable=True),
        sa.Column("url", sa.Text(), nullable=False, server_default=""),
        # Our sector names, only those of the four we track.
        sa.Column("sectors", postgresql.ARRAY(sa.Text()), nullable=True),
        # Exactly what CISA wrote, so a mapping decision can always be audited.
        sa.Column("raw_sectors", sa.Text(), nullable=True),
        sa.Column("cve_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("source_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_cisa_advisories_release", "cisa_advisories",
                    [sa.text("release_date DESC")])

    op.create_table(
        "cve_sectors",
        sa.Column("cve_id", sa.Text(), nullable=False),
        sa.Column("sector", sa.Text(), nullable=False),
        # cisa | cpe | keyword — which rule put the CVE in this sector.
        sa.Column("source", sa.Text(), nullable=False),
        # What the rule matched on: an advisory id, a CPE vendor, a keyword.
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("advisory_id", sa.Text(), nullable=True),
        sa.Column("advisory_url", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", "sector"),
        sa.ForeignKeyConstraint(["cve_id"], ["cves.cve_id"], ondelete="CASCADE"),
    )
    op.create_index("ix_cve_sectors_sector", "cve_sectors", ["sector"])
    op.create_index("ix_cve_sectors_source", "cve_sectors", ["source"])


def downgrade() -> None:
    op.drop_index("ix_cve_sectors_source", table_name="cve_sectors")
    op.drop_index("ix_cve_sectors_sector", table_name="cve_sectors")
    op.drop_table("cve_sectors")
    op.drop_index("ix_cisa_advisories_release", table_name="cisa_advisories")
    op.drop_table("cisa_advisories")
