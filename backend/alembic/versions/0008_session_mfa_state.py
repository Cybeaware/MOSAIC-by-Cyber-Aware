"""Store whether the login session completed MFA.

Revision ID: 0008_session_mfa_state
"""
from alembic import op
import sqlalchemy as sa

revision = "0008_session_mfa_state"
down_revision = "0007_workers_modules_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "user_sessions",
        sa.Column("mfa_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        schema="identity",
    )


def downgrade() -> None:
    op.drop_column("user_sessions", "mfa_verified", schema="identity")
