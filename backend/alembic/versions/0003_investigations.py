"""Investigations and participant scopes.

Revision ID: 0003_investigations
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_investigations"
down_revision = "0002_identity_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_memberships_org_user_installation",
        "memberships",
        ["organization_id", "user_id", "installation_id", "identity_installation_id"],
        schema="organizations",
    )
    op.create_table(
        "investigations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(180), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
        sa.Column("autonomy_mode", sa.String(16), nullable=False, server_default="manual"),
        sa.Column("classification_level", sa.String(24), nullable=False, server_default="internal"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "owner_user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigations_owner_membership",
        ),
        sa.UniqueConstraint("id", "installation_id", name="uq_investigations_id_installation"),
        sa.UniqueConstraint("id", "organization_id", "installation_id", name="uq_investigations_id_org_installation"),
        sa.CheckConstraint("status IN ('open', 'in_progress', 'closed', 'archived')", name="valid_status"),
        sa.CheckConstraint("autonomy_mode IN ('manual', 'assisted', 'automatic')", name="valid_autonomy_mode"),
        sa.CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_classification_level",
        ),
        sa.CheckConstraint("version >= 1", name="valid_version"),
        schema="investigations",
    )
    op.create_index(
        "ix_investigations_organization_created",
        "investigations",
        ["organization_id", "created_at"],
        schema="investigations",
    )
    op.create_table(
        "investigation_participants",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_code", sa.String(24), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="CASCADE",
            name="fk_investigation_participants_investigation_installation",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_participants_membership",
        ),
        sa.UniqueConstraint("investigation_id", "user_id", name="uq_investigation_participants_user"),
        sa.CheckConstraint("role_code IN ('owner', 'admin', 'operator', 'viewer')", name="valid_role_code"),
        sa.CheckConstraint("status IN ('active', 'invited', 'suspended', 'revoked')", name="valid_participant_status"),
        schema="investigations",
    )

    op.create_index(
        "uq_investigation_single_active_owner",
        "investigation_participants",
        ["investigation_id"],
        unique=True,
        schema="investigations",
        postgresql_where=sa.text("role_code = 'owner' AND status = 'active'"),
    )

    for table in ("investigations", "investigation_participants"):
        op.execute(f'ALTER TABLE investigations."{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE investigations."{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY rls_{table}_installation_scope ON investigations."{table}" '
            "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
            "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
        )


def downgrade() -> None:
    op.drop_index(
        "uq_investigation_single_active_owner",
        table_name="investigation_participants",
        schema="investigations",
    )
    op.drop_table("investigation_participants", schema="investigations")
    op.drop_index("ix_investigations_organization_created", table_name="investigations", schema="investigations")
    op.drop_table("investigations", schema="investigations")
    op.drop_constraint(
        "uq_memberships_org_user_installation",
        "memberships",
        schema="organizations",
        type_="unique",
    )
