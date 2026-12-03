"""Evidence, acquisitions, files, annotations, validations and custody events.

Revision ID: 0004_evidence
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004_evidence"
down_revision = "0003_investigations"
branch_labels = None
depends_on = None


def _scope_fk(table: str, constraint: str):
    return sa.ForeignKeyConstraint(
        ["evidence_id", "installation_id"],
        ["evidence.evidence.id", "evidence.evidence.installation_id"],
        ondelete="RESTRICT",
        name=constraint,
    )


def upgrade() -> None:
    op.create_table(
        "evidence",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(180), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(24), nullable=False, server_default="acquired"),
        sa.Column("classification_level", sa.String(24), nullable=False, server_default="internal"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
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
            name="fk_evidence_investigation_scope",
        ),
        sa.UniqueConstraint("id", "installation_id", name="uq_evidence_id_installation"),
        sa.UniqueConstraint("id", "investigation_id", "installation_id", name="uq_evidence_id_investigation_installation"),
        sa.CheckConstraint("status IN ('acquired', 'to_verify', 'verified', 'disputed', 'untrusted', 'archived')", name="valid_evidence_status"),
        sa.CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_classification_level",
        ),
        schema="evidence",
    )
    op.create_index("ix_evidence_investigation_status", "evidence", ["investigation_id", "status"], schema="evidence")

    op.create_table(
        "acquisitions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_name", sa.String(255), nullable=False),
        sa.Column("source_record_id", sa.String(512), nullable=True),
        sa.Column("method", sa.String(120), nullable=False),
        sa.Column("module_id", sa.String(120), nullable=True),
        sa.Column("module_version", sa.String(80), nullable=True),
        sa.Column("worker_reference", sa.String(120), nullable=True),
        sa.Column("acquired_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="started"),
        sa.Column("parameters", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        _scope_fk("acquisitions", "fk_acquisitions_evidence_scope"),
        sa.UniqueConstraint("id", "evidence_id", "installation_id", name="uq_acquisitions_evidence_scope"),
        sa.CheckConstraint("status IN ('started', 'completed', 'failed', 'cancelled')", name="valid_acquisition_status"),
        schema="evidence",
    )

    op.create_table(
        "evidence_files",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("acquisition_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("original_file_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("file_role", sa.String(24), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("storage_key", sa.String(512), nullable=False),
        sa.Column("original_filename", sa.String(255), nullable=False),
        sa.Column("media_type", sa.String(160), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("content_hash", sa.String(128), nullable=False),
        sa.Column("hash_algorithm", sa.String(24), nullable=False, server_default="sha256"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_files_evidence_scope",
        ),
        sa.ForeignKeyConstraint(
            ["acquisition_id", "evidence_id", "installation_id"],
            ["evidence.acquisitions.id", "evidence.acquisitions.evidence_id", "evidence.acquisitions.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_files_acquisition_scope",
        ),
        sa.ForeignKeyConstraint(
            ["original_file_id", "evidence_id", "installation_id"],
            ["evidence.evidence_files.id", "evidence.evidence_files.evidence_id", "evidence.evidence_files.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_files_original_scope",
        ),
        sa.UniqueConstraint("id", "evidence_id", "installation_id", name="uq_evidence_files_scope"),
        sa.UniqueConstraint("evidence_id", "file_role", "version", name="uq_evidence_files_role_version"),
        sa.CheckConstraint("file_role IN ('original', 'normalized', 'derivative')", name="valid_file_role"),
        sa.CheckConstraint(
            "(file_role = 'original' AND original_file_id IS NULL) OR "
            "(file_role IN ('normalized', 'derivative') AND original_file_id IS NOT NULL)",
            name="valid_file_lineage",
        ),
        sa.CheckConstraint("size_bytes >= 0 AND version >= 1", name="valid_file_size_version"),
        schema="evidence",
    )

    op.create_table(
        "custody_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("event_type", sa.String(80), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("previous_hash", sa.String(128), nullable=True),
        sa.Column("event_hash", sa.String(128), nullable=False),
        _scope_fk("custody_events", "fk_custody_events_evidence_scope"),
        sa.UniqueConstraint("id", "evidence_id", "installation_id", name="uq_custody_events_scope"),
        sa.CheckConstraint("actor_type IN ('user', 'worker', 'system')", name="valid_custody_actor_type"),
        schema="evidence",
    )
    op.execute("""
        CREATE FUNCTION evidence.reject_custody_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'custody_events is append-only';
        END;
        $$;
    """)
    op.execute("""
        CREATE TRIGGER trg_custody_events_append_only
        BEFORE UPDATE OR DELETE ON evidence.custody_events
        FOR EACH ROW EXECUTE FUNCTION evidence.reject_custody_mutation();
    """)

    op.create_table(
        "evidence_annotations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("annotation_type", sa.String(24), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        _scope_fk("evidence_annotations", "fk_evidence_annotations_evidence_scope"),
        sa.CheckConstraint("annotation_type IN ('fact', 'interpretation', 'opinion')", name="valid_annotation_type"),
        schema="evidence",
    )

    op.create_table(
        "evidence_validations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("validator_reference", sa.String(160), nullable=False),
        sa.Column("method", sa.String(160), nullable=False),
        sa.Column("validation_status", sa.String(24), nullable=False),
        sa.Column("validated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        _scope_fk("evidence_validations", "fk_evidence_validations_evidence_scope"),
        sa.CheckConstraint("validation_status IN ('verified', 'disputed', 'untrusted', 'inconclusive')", name="valid_validation_status"),
        schema="evidence",
    )

    for table in (
        "evidence", "acquisitions", "evidence_files", "custody_events",
        "evidence_annotations", "evidence_validations",
    ):
        op.execute(f'ALTER TABLE evidence."{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE evidence."{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY rls_{table}_installation_scope ON evidence."{table}" '
            "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
            "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
        )


def downgrade() -> None:
    for table in (
        "evidence_validations",
        "evidence_annotations",
        "custody_events",
        "evidence_files",
        "acquisitions",
    ):
        op.drop_table(table, schema="evidence")
    op.drop_index("ix_evidence_investigation_status", table_name="evidence", schema="evidence")
    op.drop_table("evidence", schema="evidence")
    op.execute("DROP FUNCTION IF EXISTS evidence.reject_custody_mutation()")
