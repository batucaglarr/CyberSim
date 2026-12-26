"""Ingest CVEs named by CISA advisories.

Three changes:

* `cves.cvss_source` records where a score came from. NVD is authoritative,
  but a freshly published CVE often has no score there yet while the CISA
  advisory that named it already carries one. Storing the source means the
  page can say which it is showing rather than presenting both as the same
  thing.
* `cisa_advisories.cve_scores` keeps the per-CVE CVSS the advisory published,
  so the fallback above does not need the advisory refetched.
* `advisory_cve_lookups` remembers every CVE id we have asked NVD about and
  what came back. Without it, a CVE named by an advisory but published
  outside the 90-day window would be requested again on every single run,
  for ever.

Revision ID: 0006_advisory_cve_ingestion
Revises: 0005_cisa_advisories
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_advisory_cve_ingestion"
down_revision = "0005_cisa_advisories"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing rows were all scored from NVD; label them so the column is not
    # ambiguous for anything already stored.
    op.add_column("cves", sa.Column("cvss_source", sa.Text(), nullable=True))
    op.execute("UPDATE cves SET cvss_source = 'nvd' WHERE cvss_score IS NOT NULL")

    op.add_column(
        "cisa_advisories",
        sa.Column("cve_scores", postgresql.JSONB(), nullable=True),
    )

    op.create_table(
        "advisory_cve_lookups",
        sa.Column("cve_id", sa.Text(), primary_key=True),
        # imported | too_old | not_found | failed
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_advisory_cve_lookups_outcome", "advisory_cve_lookups", ["outcome"]
    )


def downgrade() -> None:
    op.drop_index("ix_advisory_cve_lookups_outcome",
                  table_name="advisory_cve_lookups")
    op.drop_table("advisory_cve_lookups")
    op.drop_column("cisa_advisories", "cve_scores")
    op.drop_column("cves", "cvss_source")
