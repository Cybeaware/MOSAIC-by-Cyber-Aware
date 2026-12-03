"""Explicit team-to-investigation access grants.

Revision ID: 0020_investigation_teams
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0020_investigation_teams"
down_revision = "0019_organization_invitations"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.create_table(
        "investigation_teams",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("team_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_code", sa.String(24), nullable=False, server_default="viewer"),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            ["investigations.investigations.id", "investigations.investigations.organization_id", "investigations.investigations.installation_id"],
            ondelete="CASCADE", name="fk_investigation_teams_investigation_scope",
        ),
        sa.ForeignKeyConstraint(
            ["team_id", "organization_id", "installation_id"],
            ["organizations.teams.id", "organizations.teams.organization_id", "organizations.teams.installation_id"],
            ondelete="RESTRICT", name="fk_investigation_teams_team_scope",
        ),
        sa.UniqueConstraint("investigation_id", "team_id", name="uq_investigation_teams_team"),
        sa.CheckConstraint("role_code IN ('operator', 'viewer')", name="valid_investigation_team_role"),
        sa.CheckConstraint("status IN ('active', 'revoked')", name="valid_investigation_team_status"),
        schema="investigations",
    )
    op.create_index(
        "ix_investigation_teams_team_status",
        "investigation_teams",
        ["installation_id", "team_id", "status"],
        schema="investigations",
    )
    op.execute('ALTER TABLE investigations."investigation_teams" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE investigations."investigation_teams" FORCE ROW LEVEL SECURITY')
    op.execute(
        "CREATE POLICY rls_investigation_teams_installation_scope "
        'ON investigations."investigation_teams" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )

def downgrade() -> None:
    op.drop_index("ix_investigation_teams_team_status", table_name="investigation_teams", schema="investigations")
    op.drop_table("investigation_teams", schema="investigations")
