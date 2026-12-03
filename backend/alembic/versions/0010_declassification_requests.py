"""Declassification requests with tenant RLS and separation of duties.

Revision ID: 0010_declassification_requests
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0010_declassification_requests"
down_revision = "0009_investigation_invitations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "declassification_requests",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resource_type", sa.String(32), nullable=False),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("current_level", sa.String(24), nullable=False),
        sa.Column("requested_level", sa.String(24), nullable=False),
        sa.Column("requester_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("approver_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approval_reference", sa.String(160), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_declassification_requests_investigation_scope",
        ),
        sa.CheckConstraint(
            "resource_type IN ('investigation', 'evidence')",
            name="valid_declassification_resource_type",
        ),
        sa.CheckConstraint(
            "current_level IN ('public', 'internal', 'confidential', 'highly_confidential') "
            "AND requested_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_declassification_levels",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled', 'applied')",
            name="valid_declassification_status",
        ),
        sa.CheckConstraint(
            "approver_id IS NULL OR approver_id <> requester_id",
            name="declassification_separation_of_duties",
        ),
        schema="classification",
    )
    op.create_index(
        "ix_declassification_requests_investigation_status",
        "declassification_requests",
        ["installation_id", "investigation_id", "status"],
        schema="classification",
    )
    op.create_index(
        "ix_declassification_requests_resource",
        "declassification_requests",
        ["installation_id", "resource_type", "resource_id"],
        schema="classification",
    )
    op.execute(
        'ALTER TABLE classification."declassification_requests" ENABLE ROW LEVEL SECURITY'
    )
    op.execute(
        'ALTER TABLE classification."declassification_requests" FORCE ROW LEVEL SECURITY'
    )
    op.execute(
        "CREATE POLICY rls_declassification_requests_installation_scope "
        'ON classification."declassification_requests" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.drop_index(
        "ix_declassification_requests_resource",
        table_name="declassification_requests",
        schema="classification",
    )
    op.drop_index(
        "ix_declassification_requests_investigation_status",
        table_name="declassification_requests",
        schema="classification",
    )
    op.drop_table("declassification_requests", schema="classification")
