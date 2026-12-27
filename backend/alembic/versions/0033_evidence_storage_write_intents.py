"""Persist immutable evidence storage write intents before object upload.

Revision ID: 0033_evidence_storage_write_intents
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0033_evidence_storage_write_intents"
down_revision = "0032_evidence_transform_execution_attestation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "storage_write_intents",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_file_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("output_file_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("storage_backend", sa.String(24), nullable=False),
        sa.Column("storage_key", sa.String(512), nullable=False),
        sa.Column("expected_sha256", sa.String(64), nullable=False),
        sa.Column("expected_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("tool_name", sa.String(120), nullable=False),
        sa.Column("tool_version", sa.String(80), nullable=False),
        sa.Column("configuration_sha256", sa.String(64), nullable=False),
        sa.Column("execution_attestation", sa.String(100), nullable=False),
        sa.Column("runner_image_digest", sa.String(255), nullable=False),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_storage_write_intents_evidence_scope",
        ),
        sa.ForeignKeyConstraint(
            ["source_file_id", "evidence_id", "installation_id"],
            ["evidence.evidence_files.id", "evidence.evidence_files.evidence_id",
             "evidence.evidence_files.installation_id"],
            ondelete="RESTRICT",
            name="fk_storage_write_intents_source_scope",
        ),
        sa.UniqueConstraint("output_file_id", name="uq_storage_write_intents_output"),
        sa.UniqueConstraint("storage_backend", "storage_key", name="uq_storage_write_intents_storage_key"),
        sa.CheckConstraint("storage_backend IN ('filesystem', 's3')", name="valid_storage_intent_backend"),
        sa.CheckConstraint("expected_size_bytes >= 0", name="valid_storage_intent_size"),
        sa.CheckConstraint("length(expected_sha256) = 64 AND expected_sha256 !~ '[^0-9a-f]'", name="valid_storage_intent_sha256"),
        sa.CheckConstraint("length(configuration_sha256) = 64 AND configuration_sha256 !~ '[^0-9a-f]'", name="valid_storage_intent_config_sha256"),
        sa.CheckConstraint("execution_attestation IN ('docker_allowlisted_no_network_readonly_root')", name="valid_storage_intent_attestation"),
        sa.CheckConstraint("runner_image_digest ~ '^sha256:[0-9a-f]{64}$'", name="valid_storage_intent_runner_digest"),
        schema="evidence",
    )
    op.create_index(
        "ix_storage_write_intents_installation_created",
        "storage_write_intents",
        ["installation_id", "created_at"],
        schema="evidence",
    )
    op.execute("ALTER TABLE evidence.storage_write_intents ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE evidence.storage_write_intents FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY rls_storage_write_intents_installation_scope
        ON evidence.storage_write_intents
        USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
        WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
    """)
    op.execute("""
        CREATE FUNCTION evidence.reject_storage_write_intent_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'storage_write_intents are append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER trg_storage_write_intents_append_only
        BEFORE UPDATE OR DELETE ON evidence.storage_write_intents
        FOR EACH ROW EXECUTE FUNCTION evidence.reject_storage_write_intent_mutation()
    """)


def downgrade() -> None:
    op.execute("""
        DROP TRIGGER IF EXISTS trg_storage_write_intents_append_only
        ON evidence.storage_write_intents
    """)
    op.execute("DROP FUNCTION IF EXISTS evidence.reject_storage_write_intent_mutation()")
    op.execute("""
        DROP POLICY IF EXISTS rls_storage_write_intents_installation_scope
        ON evidence.storage_write_intents
    """)
    op.drop_index(
        "ix_storage_write_intents_installation_created",
        table_name="storage_write_intents",
        schema="evidence",
    )
    op.drop_table("storage_write_intents", schema="evidence")
", name="valid_storage_intent_runner_digest"),
        schema="evidence",
    )
    op.create_index(
        "ix_storage_write_intents_installation_created",
        "storage_write_intents",
        ["installation_id", "created_at"],
        schema="evidence",
    )
    op.execute("ALTER TABLE evidence.storage_write_intents ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE evidence.storage_write_intents FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY rls_storage_write_intents_installation_scope
        ON evidence.storage_write_intents
        USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
        WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
    """)
    op.execute("""
        CREATE FUNCTION evidence.reject_storage_write_intent_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'storage_write_intents are append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER trg_storage_write_intents_append_only
        BEFORE UPDATE OR DELETE ON evidence.storage_write_intents
        FOR EACH ROW EXECUTE FUNCTION evidence.reject_storage_write_intent_mutation()
    """)


def downgrade() -> None:
    op.execute("""
        DROP TRIGGER IF EXISTS trg_storage_write_intents_append_only
        ON evidence.storage_write_intents
    """)
    op.execute("DROP FUNCTION IF EXISTS evidence.reject_storage_write_intent_mutation()")
    op.execute("""
        DROP POLICY IF EXISTS rls_storage_write_intents_installation_scope
        ON evidence.storage_write_intents
    """)
    op.drop_index(
        "ix_storage_write_intents_installation_created",
        table_name="storage_write_intents",
        schema="evidence",
    )
    op.drop_table("storage_write_intents", schema="evidence")
