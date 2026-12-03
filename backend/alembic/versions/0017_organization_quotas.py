"""Add organization-scoped operational quotas.

Revision ID: 0017_organization_quotas
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0017_organization_quotas"
down_revision = "0016_job_priority_deadline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organization_quotas",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("max_queued_jobs", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("max_concurrent_jobs", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("max_jobs_per_day", sa.Integer(), nullable=False, server_default="1000"),
        sa.Column("max_worker_cpu", sa.Integer(), nullable=False, server_default="64"),
        sa.Column("max_worker_memory_mb", sa.BigInteger(), nullable=False, server_default="262144"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE",
            name="fk_organization_quotas_org_scope",
        ),
        sa.UniqueConstraint(
            "organization_id", "installation_id",
            name="uq_org_quotas_org_installation",
        ),
        sa.CheckConstraint("max_queued_jobs BETWEEN 1 AND 100000", name="valid_quota_queued_jobs"),
        sa.CheckConstraint("max_concurrent_jobs BETWEEN 1 AND 10000", name="valid_quota_concurrent_jobs"),
        sa.CheckConstraint("max_jobs_per_day BETWEEN 1 AND 10000000", name="valid_quota_jobs_per_day"),
        sa.CheckConstraint("max_worker_cpu BETWEEN 1 AND 100000", name="valid_quota_worker_cpu"),
        sa.CheckConstraint("max_worker_memory_mb BETWEEN 256 AND 1099511627776", name="valid_quota_worker_memory"),
        schema="operations",
    )
    op.create_index(
        "ix_organization_quotas_installation",
        "organization_quotas",
        ["installation_id", "organization_id"],
        schema="operations",
    )
    op.execute('ALTER TABLE operations."organization_quotas" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE operations."organization_quotas" FORCE ROW LEVEL SECURITY')
    op.execute(
        "CREATE POLICY rls_organization_quotas_installation_scope "
        'ON operations."organization_quotas" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.drop_index("ix_organization_quotas_installation", table_name="organization_quotas", schema="operations")
    op.drop_table("organization_quotas", schema="operations")
