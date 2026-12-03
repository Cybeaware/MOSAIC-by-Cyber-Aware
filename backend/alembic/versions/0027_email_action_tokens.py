"""Email verification and password reset tokens.

Revision ID: 0027_email_action_tokens
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0027_email_action_tokens"
down_revision = "0026_mfa_recovery_codes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_action_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_email_action_tokens_user_installation",
        ),
        sa.UniqueConstraint("token_hash", name="uq_email_action_tokens_token_hash"),
        sa.CheckConstraint(
            "purpose IN ('email_verification', 'password_reset')",
            name="valid_email_action_token_purpose",
        ),
        schema="identity",
    )
    op.create_index(
        "ix_email_action_tokens_user_purpose",
        "email_action_tokens",
        ["user_id", "identity_installation_id", "purpose"],
        schema="identity",
    )
    op.execute('ALTER TABLE identity."email_action_tokens" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE identity."email_action_tokens" FORCE ROW LEVEL SECURITY')
    op.execute(
        'CREATE POLICY rls_email_action_tokens_installation_scope '
        'ON identity."email_action_tokens" '
        "USING (identity_installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (identity_installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.execute('DROP POLICY IF EXISTS rls_email_action_tokens_installation_scope ON identity."email_action_tokens"')
    op.drop_index("ix_email_action_tokens_user_purpose", table_name="email_action_tokens", schema="identity")
    op.drop_table("email_action_tokens", schema="identity")
