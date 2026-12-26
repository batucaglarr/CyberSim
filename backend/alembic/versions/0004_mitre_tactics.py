"""store every MITRE tactic per technique, not just the first

Revision ID: 0004_mitre_tactics
Revises: 0003_kev_epss
Create Date: 2026-12-26

A technique can belong to several tactics (kill_chain_phases is a list), so the
single `tactic` column could only ever hold one of them. The new `tactics`
array holds all of them; `tactic` is kept so an older reader does not break.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_mitre_tactics"
down_revision: Union[str, None] = "0003_kev_epss"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "mitre_techniques",
        sa.Column("tactics", postgresql.ARRAY(sa.Text()), nullable=True),
    )
    # Seed from the existing single value so the column is never empty between
    # this migration and the next MITRE sync.
    op.execute(
        "UPDATE mitre_techniques SET tactics = ARRAY[tactic] "
        "WHERE tactic IS NOT NULL AND tactics IS NULL"
    )


def downgrade() -> None:
    op.drop_column("mitre_techniques", "tactics")
