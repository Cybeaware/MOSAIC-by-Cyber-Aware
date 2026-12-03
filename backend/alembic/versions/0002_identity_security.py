"""Identity security tables: credentials, sessions, MFA and external links.

Revision ID: 0002_identity_security
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002_identity_security"
down_revision = "0001_identity_organizations"
branch_labels = None
depends_on = None


def _user_fk(name: str):
    return sa.ForeignKeyConstraint(
        ["user_id", "identity_installation_id"],
        ["identity.users.id", "identity.users.identity_installation_id"],
        ondelete="CASCADE",
        name=name,
    )


def upgrade() -> None:
    op.create_table(
        "user_credentials",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        _user_fk("fk_user_credentials_user_installation"),
        sa.UniqueConstraint("user_id", "identity_installation_id", name="uq_user_credentials_user"),
        schema="identity",
    )
    op.create_table(
        "user_mfa_methods",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("method_type", sa.String(24), nullable=False),
        sa.Column("encrypted_secret", sa.LargeBinary(), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_counter", sa.BigInteger(), nullable=True),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        _user_fk("fk_user_mfa_methods_user_installation"),
        sa.UniqueConstraint("user_id", "identity_installation_id", "method_type", name="uq_user_mfa_methods_user_type"),
        schema="identity",
    )
    op.create_table(
        "user_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoke_reason", sa.String(120), nullable=True),
        _user_fk("fk_user_sessions_user_installation"),
        sa.UniqueConstraint("token_hash", name="uq_user_sessions_token_hash"),
        schema="identity",
    )
    op.create_index("ix_identity_user_sessions_user_id", "user_sessions", ["user_id"], schema="identity")
    op.create_index("ix_identity_user_sessions_expires_at", "user_sessions", ["expires_at"], schema="identity")

    op.create_table(
        "external_identity_links",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider", sa.String(80), nullable=False),
        sa.Column("external_subject", sa.String(255), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        _user_fk("fk_external_identity_links_user_installation"),
        sa.UniqueConstraint("identity_installation_id", "provider", "external_subject", name="uq_external_identity_provider_subject"),
        schema="identity",
    )
    op.create_table(
        "user_recovery_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(40), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_reference", sa.String(120), nullable=True),
        sa.Column("details", sa.Text(), nullable=True),
        _user_fk("fk_user_recovery_events_user_installation"),
        schema="identity",
    )
    op.create_table(
        "auth_attempt_buckets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("subject_key_hash", sa.String(64), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("blocked_until", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "subject_key_hash", name="uq_auth_attempt_bucket_subject"),
        schema="security",
    )
    for table in (
        "user_credentials", "user_mfa_methods", "user_sessions",
        "external_identity_links", "user_recovery_events",
    ):
        op.execute(f'ALTER TABLE identity."{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE identity."{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY rls_{table}_installation_scope ON identity."{table}" '
            "USING (identity_installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
            "WITH CHECK (identity_installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
        )
    op.execute('ALTER TABLE security."auth_attempt_buckets" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE security."auth_attempt_buckets" FORCE ROW LEVEL SECURITY')
    op.execute(
        'CREATE POLICY rls_auth_attempt_buckets_installation_scope ON security."auth_attempt_buckets" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.drop_table("auth_attempt_buckets", schema="security")
    for table in (
        "user_recovery_events", "external_identity_links", "user_sessions",
        "user_mfa_methods", "user_credentials",
    ):
        op.drop_table(table, schema="identity")
