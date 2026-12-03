"""Retention policies, legal holds and deletion registry.

Revision ID: 0023_retention_and_legal_hold
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0023_retention_and_legal_hold"
down_revision = "0022_evidence_annotations_append_only"
branch_labels = None
depends_on = None


def _tenant_table(name, columns, constraints=()):
    op.create_table(
        name,
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        *columns,
        *constraints,
        schema="operations",
    )
    op.execute(f'ALTER TABLE operations."{name}" ENABLE ROW LEVEL SECURITY')
    op.execute(f'ALTER TABLE operations."{name}" FORCE ROW LEVEL SECURITY')
    op.execute(
        f"CREATE POLICY rls_{name}_installation_scope ON operations.\"{name}\" "
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def upgrade() -> None:
    _tenant_table(
        "retention_policies",
        [
            sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("scope_type", sa.String(24), nullable=False),
            sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=True),
            sa.Column("data_category", sa.String(48), nullable=False),
            sa.Column("retention_days", sa.Integer(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        ],
        [
            sa.ForeignKeyConstraint(["installation_id"], ["organizations.installations.id"],
                                    ondelete="RESTRICT", name="fk_retention_policies_installation"),
            sa.UniqueConstraint("installation_id", "data_category", "scope_type", "scope_id",
                                name="uq_retention_policy_scope_category"),
            sa.CheckConstraint("scope_type IN ('installation', 'organization', 'investigation')",
                               name="valid_retention_scope_type"),
            sa.CheckConstraint(
                "data_category IN ('evidence_original', 'evidence_derivative', 'investigation_activity', "
                "'audit_event', 'operational_log', 'report_export', 'temporary_file', 'backup')",
                name="valid_retention_data_category"),
            sa.CheckConstraint("retention_days IS NULL OR retention_days BETWEEN 1 AND 36500",
                               name="valid_retention_days"),
        ],
    )
    op.create_index(
        "uq_retention_policy_installation_scope",
        "retention_policies",
        ["installation_id", "data_category"],
        unique=True,
        schema="operations",
        postgresql_where=sa.text("scope_type = 'installation' AND scope_id IS NULL"),
    )
    op.create_check_constraint(
        "valid_retention_scope_id",
        "retention_policies",
        "(scope_type = 'installation' AND scope_id IS NULL) OR "
        "(scope_type IN ('organization', 'investigation') AND scope_id IS NOT NULL)",
        schema="operations",
    )
    _tenant_table(
        "legal_holds",
        [
            sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("scope_type", sa.String(24), nullable=False),
            sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("status", sa.String(16), nullable=False, server_default="active"),
            sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("released_by", postgresql.UUID(as_uuid=True), nullable=True),
            sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        ],
        [
            sa.ForeignKeyConstraint(["installation_id"], ["organizations.installations.id"],
                                    ondelete="RESTRICT", name="fk_legal_holds_installation"),
            sa.CheckConstraint("scope_type IN ('investigation', 'resource')",
                               name="valid_legal_hold_scope_type"),
            sa.CheckConstraint("status IN ('active', 'released')", name="valid_legal_hold_status"),
        ],
    )
    _tenant_table(
        "deletion_registry",
        [
            sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("target_type", sa.String(32), nullable=False),
            sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=True),
            sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("hold_reference", postgresql.UUID(as_uuid=True), nullable=True),
            sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("completion_reference", sa.String(512), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        ],
        [
            sa.ForeignKeyConstraint(["installation_id"], ["organizations.installations.id"],
                                    ondelete="RESTRICT", name="fk_deletion_registry_installation"),
            sa.CheckConstraint("status IN ('pending', 'held', 'completed', 'cancelled')",
                               name="valid_deletion_registry_status"),
            sa.CheckConstraint("target_type IN ('evidence', 'file', 'report', 'investigation', 'temporary_object')",
                               name="valid_deletion_target_type"),
        ],
    )
    op.create_index("ix_retention_policies_scope", "retention_policies",
                    ["installation_id", "scope_type", "scope_id"], schema="operations")
    op.create_index("ix_legal_holds_scope_status", "legal_holds",
                    ["installation_id", "scope_type", "scope_id", "status"], schema="operations")
    op.create_index("ix_deletion_registry_due", "deletion_registry",
                    ["installation_id", "status", "due_at"], schema="operations")


def downgrade() -> None:
    op.drop_constraint("valid_retention_scope_id", "retention_policies", schema="operations", type_="check")
    op.drop_index("uq_retention_policy_installation_scope", table_name="retention_policies", schema="operations")
    for name in ("deletion_registry", "legal_holds", "retention_policies"):
        op.execute(f'DROP POLICY IF EXISTS rls_{name}_installation_scope ON operations."{name}"')
        op.drop_table(name, schema="operations")
