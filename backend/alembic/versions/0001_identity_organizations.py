"""Initial identity and organization persistence.

Revision ID: 0001_identity_organizations
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_identity_organizations"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # I dodici schemi logici sono definiti dalla specifica approvata.
    # In questa prima migrazione solo identity e organizations hanno tabelle.
    for schema in (
        "identity",
        "organizations",
        "investigations",
        "osint",
        "evidence",
        "graph",
        "security",
        "classification",
        "audit",
        "reporting",
        "commercial",
        "operations",
    ):
        op.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')

    op.create_table(
        "installations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("deployment_profile", sa.String(24), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        schema="organizations",
    )
    op.create_table(
        "organizations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(180), nullable=False),
        sa.Column("slug", sa.String(80), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["installation_id"], ["organizations.installations.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("id", "installation_id", name="uq_organizations_id_installation"),
        sa.UniqueConstraint("installation_id", "slug", name="uq_organizations_installation_slug"),
        schema="organizations",
    )
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("display_name", sa.String(160), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["identity_installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_users_identity_installation",
        ),
        sa.UniqueConstraint("id", "identity_installation_id", name="uq_users_id_installation"),
        schema="identity",
    )
    op.create_index("ix_identity_users_identity_installation_id", "users", ["identity_installation_id"], schema="identity")
    op.create_table(
        "user_emails",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("normalized_email", sa.String(320), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_user_emails_user_installation",
        ),
        sa.UniqueConstraint("identity_installation_id", "normalized_email", name="uq_user_emails_installation_email"),
        schema="identity",
    )
    op.create_table(
        "memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_code", sa.String(40), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="invited"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE",
            name="fk_memberships_organization_installation",
        ),
        sa.ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="RESTRICT",
            name="fk_memberships_user_identity_installation",
        ),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_memberships_org_user"),
        sa.CheckConstraint("installation_id = identity_installation_id", name="membership_same_installation"),
        schema="organizations",
    )

    # RLS fail-closed: ogni transazione applicativa deve impostare il contesto
    # installation_id verificato dal backend. Ruolo migration/owner escluso.
    for schema, table, column in (
        ("organizations", "installations", "id"),
        ("identity", "users", "identity_installation_id"),
        ("identity", "user_emails", "identity_installation_id"),
        ("organizations", "organizations", "installation_id"),
        ("organizations", "memberships", "installation_id"),
    ):
        qualified = f'"{schema}"."{table}"'
        policy = f"rls_{table}_installation_scope"
        op.execute(f"ALTER TABLE {qualified} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {qualified} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {policy} ON {qualified} "
            f"USING ({column} = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
            f"WITH CHECK ({column} = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
        )


def downgrade() -> None:
    for schema, table in (
        ("organizations", "memberships"),
        ("identity", "user_emails"),
        ("identity", "users"),
        ("organizations", "organizations"),
        ("organizations", "installations"),
    ):
        op.drop_table(table, schema=schema)
    for schema in (
        "operations", "commercial", "reporting", "audit", "classification",
        "security", "graph", "evidence", "osint", "investigations",
        "identity", "organizations",
    ):
        op.execute(f'DROP SCHEMA IF EXISTS "{schema}"')
