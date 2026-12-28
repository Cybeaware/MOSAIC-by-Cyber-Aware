"""Explicit investigation invitations with one-time token hashes.

Revision ID: 0009_investigation_invitations
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0009_investigation_invitations"
down_revision = "0008_session_mfa_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "investigation_invitations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("invited_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("invited_by_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_code", sa.String(24), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="CASCADE",
            name="fk_investigation_invitations_investigation_scope",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "invited_user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_invitations_invited_membership",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "invited_by_user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_invitations_sponsor_membership",
        ),
        sa.UniqueConstraint("token_hash", name="uq_investigation_invitations_token_hash"),
        sa.CheckConstraint(
            "role_code IN ('admin', 'operator', 'viewer')",
            name="valid_invitation_role",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'accepted', 'revoked', 'expired')",
            name="valid_invitation_status",
        ),
        sa.CheckConstraint("expires_at > created_at", name="valid_invitation_expiry"),
        schema="investigations",
    )
    op.create_index(
        "ix_investigation_invitations_scope_status",
        "investigation_invitations",
        ["installation_id", "investigation_id", "status"],
        schema="investigations",
    )
    op.create_index(
        "ix_investigation_invitations_invited_user",
        "investigation_invitations",
        ["installation_id", "invited_user_id", "status"],
        schema="investigations",
    )
    op.execute(
        'ALTER TABLE investigations."investigation_invitations" ENABLE ROW LEVEL SECURITY'
    )
    op.execute(
        'ALTER TABLE investigations."investigation_invitations" FORCE ROW LEVEL SECURITY'
    )
    op.execute(
        "CREATE POLICY rls_investigation_invitations_installation_scope "
        'ON investigations."investigation_invitations" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.drop_index(
        "ix_investigation_invitations_invited_user",
        table_name="investigation_invitations",
        schema="investigations",
    )
    op.drop_index(
        "ix_investigation_invitations_scope_status",
        table_name="investigation_invitations",
        schema="investigations",
    )
    op.drop_table("investigation_invitations", schema="investigations")
