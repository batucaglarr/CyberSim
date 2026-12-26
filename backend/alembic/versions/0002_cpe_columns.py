"""add cpe_vendor / cpe_product to cves

Revision ID: 0002_cpe_columns
Revises: 0001_initial
Create Date: 2026-12-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_cpe_columns"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("cves", sa.Column("cpe_vendor", sa.Text(), nullable=True))
    op.add_column("cves", sa.Column("cpe_product", sa.Text(), nullable=True))
    op.create_index("ix_cves_cpe_vendor", "cves", ["cpe_vendor"])


def downgrade() -> None:
    op.drop_index("ix_cves_cpe_vendor", table_name="cves")
    op.drop_column("cves", "cpe_product")
    op.drop_column("cves", "cpe_vendor")
