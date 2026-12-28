"""Add hierarchical organization teams and team memberships.

Revision ID: 0018_organization_teams
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0018_organization_teams"
down_revision = "0017_organization_quotas"
branch_labels = None
depends_on = None


def _tenant_rls(table: str) -> None:
    op.execute(f'ALTER TABLE organizations."{table}" ENABLE ROW LEVEL SECURITY')
    op.execute(f'ALTER TABLE organizations."{table}" FORCE ROW LEVEL SECURITY')
    op.execute(
        f"CREATE POLICY rls_{table}_installation_scope "
        f'ON organizations."{table}" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def upgrade() -> None:
    op.create_table(
        "teams",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("parent_team_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("slug", sa.String(80), nullable=False),
        sa.Column("description", sa.String(2000), nullable=False, server_default=""),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE", name="fk_teams_organization_scope",
        ),
        sa.ForeignKeyConstraint(
            ["parent_team_id", "organization_id", "installation_id"],
            ["organizations.teams.id", "organizations.teams.organization_id", "organizations.teams.installation_id"],
            ondelete="RESTRICT", name="fk_teams_parent_scope",
        ),
        sa.UniqueConstraint("id", "organization_id", "installation_id", name="uq_teams_full_scope"),
        sa.UniqueConstraint("organization_id", "installation_id", "slug", name="uq_teams_org_slug"),
        sa.CheckConstraint("status IN ('active', 'archived')", name="valid_team_status"),
        schema="organizations",
    )
    op.create_index(
        "ix_teams_org_parent",
        "teams",
        ["installation_id", "organization_id", "parent_team_id"],
        schema="organizations",
    )
    _tenant_rls("teams")

    op.create_table(
        "team_memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("team_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_code", sa.String(16), nullable=False, server_default="member"),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["team_id", "organization_id", "installation_id"],
            ["organizations.teams.id", "organizations.teams.organization_id", "organizations.teams.installation_id"],
            ondelete="CASCADE", name="fk_team_memberships_team_scope",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "user_id", "installation_id", "identity_installation_id"],
            ["organizations.memberships.organization_id", "organizations.memberships.user_id",
             "organizations.memberships.installation_id", "organizations.memberships.identity_installation_id"],
            ondelete="CASCADE", name="fk_team_memberships_org_member_scope",
        ),
        sa.UniqueConstraint("team_id", "user_id", name="uq_team_memberships_team_user"),
        sa.CheckConstraint("role_code IN ('lead', 'member')", name="valid_team_membership_role"),
        sa.CheckConstraint("status IN ('active', 'suspended', 'revoked')", name="valid_team_membership_status"),
        schema="organizations",
    )
    op.create_index(
        "ix_team_memberships_scope_user",
        "team_memberships",
        ["installation_id", "organization_id", "user_id", "status"],
        schema="organizations",
    )
    _tenant_rls("team_memberships")


def downgrade() -> None:
    op.drop_index("ix_team_memberships_scope_user", table_name="team_memberships", schema="organizations")
    op.drop_table("team_memberships", schema="organizations")
    op.drop_index("ix_teams_org_parent", table_name="teams", schema="organizations")
    op.drop_table("teams", schema="organizations")
