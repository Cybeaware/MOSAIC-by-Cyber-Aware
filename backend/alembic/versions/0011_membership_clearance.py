"""Add organization membership clearance for ABAC.

Revision ID: 0011_membership_clearance
"""
from alembic import op
import sqlalchemy as sa

revision = "0011_membership_clearance"
down_revision = "0010_declassification_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "memberships",
        sa.Column("clearance_level", sa.String(24), nullable=False, server_default="internal"),
        schema="organizations",
    )
    op.create_check_constraint(
        "valid_membership_clearance",
        "memberships",
        "clearance_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
        schema="organizations",
    )


def downgrade() -> None:
    op.drop_constraint(
        "valid_membership_clearance",
        "memberships",
        schema="organizations",
        type_="check",
    )
    op.drop_column("memberships", "clearance_level", schema="organizations")
