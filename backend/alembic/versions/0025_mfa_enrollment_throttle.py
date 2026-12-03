"""Persist TOTP enrollment verification throttling.

Revision ID: 0025_mfa_enrollment_throttle
"""
from alembic import op
import sqlalchemy as sa

revision = "0025_mfa_enrollment_throttle"
down_revision = "0024_audit_checkpoint_key_id"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "user_mfa_methods",
        sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default="0"),
        schema="identity",
    )
    op.add_column(
        "user_mfa_methods",
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        schema="identity",
    )
    op.create_check_constraint(
        "ck_user_mfa_methods_failed_attempts_nonnegative",
        "user_mfa_methods",
        "failed_attempts >= 0",
        schema="identity",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_user_mfa_methods_failed_attempts_nonnegative",
        "user_mfa_methods",
        schema="identity",
        type_="check",
    )
    op.drop_column("user_mfa_methods", "locked_until", schema="identity")
    op.drop_column("user_mfa_methods", "failed_attempts", schema="identity")
