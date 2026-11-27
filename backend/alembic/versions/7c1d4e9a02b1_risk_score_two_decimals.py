"""Phase 3: risk-score precision — Numeric(4,1) -> Numeric(4,2).

DATABASE.md defined risk_scores.final_score / base_score /
exploitability_score as Numeric(4,1), but the SRS §3.5 worked example
recomputes to 7.74 — two decimals. Storing one decimal silently rounded
stored scores away from the displayed breakdown inputs (e.g. 9.03
stored as 9.0), breaking FR-27 recomputability. This migration widens
the three score columns to two decimals; reachability_factor (3,2) is
unchanged.

Revision ID: 7c1d4e9a02b1
Revises: 2f3aeb74652c
"""

from alembic import op
import sqlalchemy as sa

revision = "7c1d4e9a02b1"
down_revision = "2f3aeb74652c"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("risk_scores", "base_score",
                    existing_type=sa.Numeric(precision=4, scale=1),
                    type_=sa.Numeric(precision=4, scale=2))
    op.alter_column("risk_scores", "exploitability_score",
                    existing_type=sa.Numeric(precision=4, scale=1),
                    type_=sa.Numeric(precision=4, scale=2))
    op.alter_column("risk_scores", "final_score",
                    existing_type=sa.Numeric(precision=4, scale=1),
                    type_=sa.Numeric(precision=4, scale=2))


def downgrade() -> None:
    op.alter_column("risk_scores", "base_score",
                    existing_type=sa.Numeric(precision=4, scale=2),
                    type_=sa.Numeric(precision=4, scale=1))
    op.alter_column("risk_scores", "exploitability_score",
                    existing_type=sa.Numeric(precision=4, scale=2),
                    type_=sa.Numeric(precision=4, scale=1))
    op.alter_column("risk_scores", "final_score",
                    existing_type=sa.Numeric(precision=4, scale=2),
                    type_=sa.Numeric(precision=4, scale=1))
