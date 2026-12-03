"""Workers, module registry and asynchronous jobs.

Revision ID: 0007_workers_modules_jobs
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0007_workers_modules_jobs"
down_revision = "0006_audit_classification"
branch_labels = None
depends_on = None


def _rls(table: str):
    op.execute(f'ALTER TABLE operations."{table}" ENABLE ROW LEVEL SECURITY')
    op.execute(f'ALTER TABLE operations."{table}" FORCE ROW LEVEL SECURITY')
    op.execute(
        f'CREATE POLICY rls_{table}_installation_scope ON operations."{table}" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def upgrade() -> None:
    op.create_table(
        "modules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("module_key", sa.String(120), nullable=False),
        sa.Column("display_name", sa.String(180), nullable=False),
        sa.Column("category", sa.String(80), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(24), nullable=False, server_default="draft"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("module_key", name="uq_modules_module_key"),
        sa.CheckConstraint("status IN ('draft', 'active', 'deprecated', 'revoked')", name="valid_module_status"),
        schema="osint",
    )
    op.create_table(
        "module_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("module_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.String(80), nullable=False),
        sa.Column("manifest", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("manifest_hash", sa.String(128), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=True),
        sa.Column("license_expression", sa.String(255), nullable=False),
        sa.Column("terms_reference", sa.String(512), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="draft"),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["module_id"], ["osint.modules.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("module_id", "version", name="uq_module_versions_version"),
        sa.CheckConstraint("status IN ('draft', 'active', 'deprecated', 'revoked')", name="valid_module_version_status"),
        sa.CheckConstraint("timeout_seconds > 0", name="valid_module_timeout"),
        schema="osint",
    )

    op.create_table(
        "workers",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("worker_name", sa.String(160), nullable=False),
        sa.Column("worker_version", sa.String(80), nullable=False),
        sa.Column("region", sa.String(80), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="registered"),
        sa.Column("capabilities", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("capacity_cpu", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("capacity_memory_mb", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["installation_id"], ["organizations.installations.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("id", "installation_id", name="uq_workers_id_installation"),
        sa.UniqueConstraint("installation_id", "worker_name", name="uq_workers_installation_name"),
        sa.CheckConstraint(
            "status IN ('registered', 'online', 'busy', 'degraded', 'offline', 'revoked', 'quarantined')",
            name="valid_worker_status",
        ),
        sa.CheckConstraint("capacity_cpu >= 0 AND capacity_memory_mb >= 0", name="valid_worker_capacity"),
        schema="operations",
    )
    op.create_table(
        "worker_credentials",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("worker_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["worker_id", "installation_id"],
            ["operations.workers.id", "operations.workers.installation_id"],
            ondelete="CASCADE",
            name="fk_worker_credentials_worker_scope",
        ),
        sa.UniqueConstraint("token_hash", name="uq_worker_credentials_token_hash"),
        schema="operations",
    )
    op.create_table(
        "jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("module_version_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("assigned_worker_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("requested_by_reference", sa.String(160), nullable=False),
        sa.Column("idempotency_key", sa.String(160), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="queued"),
        sa.Column("classification_level", sa.String(24), nullable=False, server_default="internal"),
        sa.Column("input_parameters", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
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
            name="fk_jobs_investigation_scope",
        ),
        sa.ForeignKeyConstraint(["module_version_id"], ["osint.module_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["assigned_worker_id", "installation_id"],
            ["operations.workers.id", "operations.workers.installation_id"],
            ondelete="RESTRICT",
            name="fk_jobs_assigned_worker_scope",
        ),
        sa.UniqueConstraint("id", "installation_id", name="uq_jobs_id_installation"),
        sa.UniqueConstraint("installation_id", "idempotency_key", name="uq_jobs_idempotency"),
        sa.CheckConstraint(
            "status IN ('queued', 'assigned', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled', 'dead_letter')",
            name="valid_job_status",
        ),
        sa.CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_job_classification",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="valid_job_attempt_count"),
        schema="operations",
    )
    op.create_index("ix_jobs_status_created", "jobs", ["status", "created_at"], schema="operations")
    op.create_table(
        "job_attempts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("worker_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="assigned"),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_code", sa.String(120), nullable=True),
        sa.Column("output_hash", sa.String(128), nullable=True),
        sa.Column("output_metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.ForeignKeyConstraint(
            ["job_id", "installation_id"],
            ["operations.jobs.id", "operations.jobs.installation_id"],
            ondelete="CASCADE",
            name="fk_job_attempts_job_scope",
        ),
        sa.ForeignKeyConstraint(
            ["worker_id", "installation_id"],
            ["operations.workers.id", "operations.workers.installation_id"],
            ondelete="RESTRICT",
            name="fk_job_attempts_worker_scope",
        ),
        sa.UniqueConstraint("job_id", "attempt_number", name="uq_job_attempts_number"),
        sa.CheckConstraint("status IN ('assigned', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled')", name="valid_attempt_status"),
        sa.CheckConstraint("attempt_number >= 1", name="valid_attempt_number"),
        schema="operations",
    )

    for table in ("workers", "worker_credentials", "jobs", "job_attempts"):
        _rls(table)


def downgrade() -> None:
    op.drop_table("job_attempts", schema="operations")
    op.drop_index("ix_jobs_status_created", table_name="jobs", schema="operations")
    op.drop_table("jobs", schema="operations")
    op.drop_table("worker_credentials", schema="operations")
    op.drop_table("workers", schema="operations")
    op.drop_table("module_versions", schema="osint")
    op.drop_table("modules", schema="osint")
