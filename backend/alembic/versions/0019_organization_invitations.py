"""Add explicit, scoped organization invitations.

Revision ID: 0019_organization_invitations
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0019_organization_invitations"
down_revision = "0018_organization_teams"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organization_invitations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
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
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE", name="fk_organization_invitations_organization_scope",
        ),
        sa.ForeignKeyConstraint(
            ["invited_user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="RESTRICT", name="fk_organization_invitations_invited_user_scope",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "invited_by_user_id", "installation_id", "identity_installation_id"],
            ["organizations.memberships.organization_id", "organizations.memberships.user_id",
             "organizations.memberships.installation_id", "organizations.memberships.identity_installation_id"],
            ondelete="RESTRICT", name="fk_organization_invitations_sponsor_scope",
        ),
        sa.UniqueConstraint("token_hash", name="uq_organization_invitations_token_hash"),
        sa.CheckConstraint("role_code IN ('admin', 'operator', 'viewer')", name="valid_org_invitation_role"),
        sa.CheckConstraint("status IN ('pending', 'accepted', 'revoked', 'expired')", name="valid_org_invitation_status"),
        sa.CheckConstraint("expires_at > created_at", name="valid_org_invitation_expiry"),
        schema="organizations",
    )
    op.create_index(
        "uq_organization_invitation_pending",
        "organization_invitations",
        ["organization_id", "invited_user_id"],
        unique=True,
        schema="organizations",
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.create_index(
        "ix_organization_invitations_scope_status",
        "organization_invitations",
        ["installation_id", "organization_id", "status"],
        schema="organizations",
    )
    op.create_index(
        "ix_organization_invitations_invited_user",
        "organization_invitations",
        ["identity_installation_id", "invited_user_id", "status"],
        schema="organizations",
    )
    op.execute('ALTER TABLE organizations."organization_invitations" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE organizations."organization_invitations" FORCE ROW LEVEL SECURITY')
    op.execute(
        "CREATE POLICY rls_organization_invitations_installation_scope "
        'ON organizations."organization_invitations" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.drop_index("uq_organization_invitation_pending", table_name="organization_invitations", schema="organizations")
    op.drop_index("ix_organization_invitations_invited_user", table_name="organization_invitations", schema="organizations")
    op.drop_index("ix_organization_invitations_scope_status", table_name="organization_invitations", schema="organizations")
    op.drop_table("organization_invitations", schema="organizations")
