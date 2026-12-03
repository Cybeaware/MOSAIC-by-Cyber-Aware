"""Add signing key identifier to immutable audit checkpoints.

Revision ID: 0024_audit_checkpoint_key_id
"""
from alembic import op
import sqlalchemy as sa

revision = "0024_audit_checkpoint_key_id"
down_revision = "0023_retention_legal_hold"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "audit_checkpoints",
        sa.Column("signing_key_id", sa.String(length=64), nullable=True),
        schema="audit",
    )


def downgrade() -> None:
    op.drop_column("audit_checkpoints", "signing_key_id", schema="audit")
