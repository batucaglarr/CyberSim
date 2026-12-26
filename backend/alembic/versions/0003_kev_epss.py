"""add CISA KEV and FIRST EPSS columns to cves

Revision ID: 0003_kev_epss
Revises: 0002_cpe_columns
Create Date: 2026-12-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0003_kev_epss"
down_revision: Union[str, None] = "0002_cpe_columns"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # kev is NOT NULL with a false default: "we have never seen this in the
    # catalogue" and "it is not in the catalogue" are the same statement.
    op.add_column(
        "cves",
        sa.Column("kev", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("cves", sa.Column("kev_date_added", sa.Date(), nullable=True))
    # EPSS is a probability in [0, 1]. Nullable on purpose: no estimate must
    # read as "No estimate", never as 0.
    op.add_column("cves", sa.Column("epss", sa.Numeric(6, 5), nullable=True))
    op.add_column("cves", sa.Column("epss_percentile", sa.Numeric(6, 5), nullable=True))
    op.add_column(
        "cves", sa.Column("enriched_at", sa.DateTime(timezone=True), nullable=True)
    )
    # The CVE list is filtered by kev and sorted by epss on every page load.
    op.create_index("ix_cves_kev", "cves", ["kev"])
    op.create_index("ix_cves_epss", "cves", [sa.text("epss DESC")])


def downgrade() -> None:
    op.drop_index("ix_cves_epss", table_name="cves")
    op.drop_index("ix_cves_kev", table_name="cves")
    op.drop_column("cves", "enriched_at")
    op.drop_column("cves", "epss_percentile")
    op.drop_column("cves", "epss")
    op.drop_column("cves", "kev_date_added")
    op.drop_column("cves", "kev")
