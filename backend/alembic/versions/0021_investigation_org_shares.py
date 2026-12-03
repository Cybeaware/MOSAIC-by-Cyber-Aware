"""Explicit investigation sharing with another organization in the same installation.

Revision ID: 0021_investigation_org_shares
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0021_investigation_org_shares"
down_revision = "0020_investigation_teams"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.create_table(
        "investigation_organization_shares",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("destination_organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_code", sa.String(24), nullable=False, server_default="viewer"),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id", "source_organization_id", "installation_id"],
            ["investigations.investigations.id", "investigations.investigations.organization_id", "investigations.investigations.installation_id"],
            ondelete="CASCADE", name="fk_investigation_org_shares_investigation",
        ),
        sa.ForeignKeyConstraint(
            ["destination_organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="RESTRICT", name="fk_investigation_org_shares_destination",
        ),
        sa.UniqueConstraint("investigation_id", "destination_organization_id", name="uq_investigation_org_share_destination"),
        sa.CheckConstraint("source_organization_id <> destination_organization_id", name="valid_investigation_org_share_distinct_orgs"),
        sa.CheckConstraint("role_code IN ('operator', 'viewer')", name="valid_investigation_org_share_role"),
        sa.CheckConstraint("status IN ('active', 'revoked')", name="valid_investigation_org_share_status"),
        schema="investigations",
    )
    op.create_index(
        "ix_investigation_org_shares_destination",
        "investigation_organization_shares",
        ["installation_id", "destination_organization_id", "status"],
        schema="investigations",
    )
    op.execute('ALTER TABLE investigations."investigation_organization_shares" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE investigations."investigation_organization_shares" FORCE ROW LEVEL SECURITY')
    op.execute(
        "CREATE POLICY rls_investigation_org_shares_installation_scope "
        'ON investigations."investigation_organization_shares" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )

def downgrade() -> None:
    op.drop_index("ix_investigation_org_shares_destination", table_name="investigation_organization_shares", schema="investigations")
    op.drop_table("investigation_organization_shares", schema="investigations")
