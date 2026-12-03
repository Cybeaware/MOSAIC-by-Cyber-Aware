"""One-time MFA recovery codes and recovery-session restriction.

Revision ID: 0026_mfa_recovery_codes
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0026_mfa_recovery_codes"
down_revision = "0025_mfa_enrollment_throttle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "user_sessions",
        sa.Column("mfa_recovery_used", sa.Boolean(), nullable=False, server_default=sa.false()),
        schema="identity",
    )
    op.create_table(
        "user_mfa_recovery_codes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_user_mfa_recovery_codes_user_installation",
        ),
        sa.UniqueConstraint(
            "user_id", "identity_installation_id", "code_hash",
            name="uq_user_mfa_recovery_codes_user_hash",
        ),
        schema="identity",
    )
    op.create_index(
        "ix_identity_user_mfa_recovery_codes_user_id",
        "user_mfa_recovery_codes",
        ["user_id"],
        schema="identity",
    )
    op.execute('ALTER TABLE identity."user_mfa_recovery_codes" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE identity."user_mfa_recovery_codes" FORCE ROW LEVEL SECURITY')
    op.execute(
        'CREATE POLICY rls_user_mfa_recovery_codes_installation_scope '
        'ON identity."user_mfa_recovery_codes" '
        "USING (identity_installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (identity_installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.execute('DROP POLICY IF EXISTS rls_user_mfa_recovery_codes_installation_scope ON identity."user_mfa_recovery_codes"')
    op.drop_index("ix_identity_user_mfa_recovery_codes_user_id", table_name="user_mfa_recovery_codes", schema="identity")
    op.drop_table("user_mfa_recovery_codes", schema="identity")
    op.drop_column("user_sessions", "mfa_recovery_used", schema="identity")
