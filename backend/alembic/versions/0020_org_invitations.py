"""Add explicit organization invitation lifecycle.

Revision ID: 0020_org_invitations
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0020_org_invitations"
down_revision = "0019_organization_invitations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # No-op: organization invitation storage is introduced by 0019.
    # This revision is reserved for the next additive lifecycle extension.
    pass


def downgrade() -> None:
    pass
