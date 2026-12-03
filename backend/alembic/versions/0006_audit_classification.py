"""Security audit, investigation activity, classification and checkpoints.

Revision ID: 0006_audit_classification
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_audit_classification"
down_revision = "0005_graph"
branch_labels = None
depends_on = None


def _append_only_function(schema: str, function_name: str, message: str):
    op.execute(f"""
        CREATE FUNCTION {schema}.{function_name}()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION '{message}';
        END;
        $$;
    """)


def _protect_table(schema: str, table: str, function_name: str):
    op.execute(f'ALTER TABLE {schema}."{table}" ENABLE ROW LEVEL SECURITY')
    op.execute(f'ALTER TABLE {schema}."{table}" FORCE ROW LEVEL SECURITY')
    op.execute(
        f'CREATE POLICY rls_{table}_installation_scope ON {schema}."{table}" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )
    op.execute(
        f'CREATE TRIGGER trg_{table}_append_only BEFORE UPDATE OR DELETE ON {schema}."{table}" '
        f'FOR EACH ROW EXECUTE FUNCTION {schema}.{function_name}()'
    )


def upgrade() -> None:
    op.create_table(
        "security_audit_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("action", sa.String(120), nullable=False),
        sa.Column("resource_type", sa.String(120), nullable=True),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("source", sa.String(120), nullable=False),
        sa.Column("correlation_id", sa.String(120), nullable=True),
        sa.Column("policy_version", sa.String(80), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("previous_hash", sa.String(128), nullable=True),
        sa.Column("event_hash", sa.String(128), nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.CheckConstraint("result IN ('success', 'failure', 'denied')", name="valid_audit_result"),
        sa.CheckConstraint("actor_type IN ('user', 'worker', 'system')", name="valid_audit_actor_type"),
        schema="audit",
    )

    op.create_table(
        "investigation_activity",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("action", sa.String(120), nullable=False),
        sa.Column("resource_type", sa.String(120), nullable=True),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("previous_hash", sa.String(128), nullable=True),
        sa.Column("event_hash", sa.String(128), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_activity_scope",
        ),
        sa.CheckConstraint("result IN ('success', 'failure', 'denied')", name="valid_activity_result"),
        schema="audit",
    )

    op.create_table(
        "operational_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("service_name", sa.String(120), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("event_code", sa.String(120), nullable=False),
        sa.Column("correlation_id", sa.String(120), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.CheckConstraint("severity IN ('debug', 'info', 'warning', 'error', 'critical')", name="valid_log_severity"),
        schema="operations",
    )

    op.create_table(
        "audit_checkpoints",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sequence_number", sa.BigInteger(), nullable=False),
        sa.Column("first_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("last_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("merkle_root", sa.String(128), nullable=False),
        sa.Column("previous_checkpoint_hash", sa.String(128), nullable=True),
        sa.Column("checkpoint_hash", sa.String(128), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="created"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("installation_id", "sequence_number", name="uq_audit_checkpoint_sequence"),
        sa.UniqueConstraint("id", "installation_id", name="uq_audit_checkpoint_id_installation"),
        sa.CheckConstraint("event_count > 0", name="valid_checkpoint_event_count"),
        sa.CheckConstraint("status IN ('created', 'attested', 'failed')", name="valid_checkpoint_status"),
        schema="audit",
    )

    op.create_table(
        "audit_anchors",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("checkpoint_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider", sa.String(120), nullable=False),
        sa.Column("request_hash", sa.String(128), nullable=False),
        sa.Column("proof_reference", sa.String(512), nullable=True),
        sa.Column("verification_status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["checkpoint_id", "installation_id"],
            ["audit.audit_checkpoints.id", "audit.audit_checkpoints.installation_id"],
            ondelete="RESTRICT",
            name="fk_audit_anchors_checkpoint_scope",
        ),
        sa.CheckConstraint("verification_status IN ('pending', 'verified', 'failed')", name="valid_anchor_status"),
        schema="audit",
    )

    op.create_table(
        "policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_key", sa.String(120), nullable=False),
        sa.Column("version", sa.String(40), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="draft"),
        sa.Column("rules", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_by", sa.String(160), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("installation_id", "policy_key", "version", name="uq_classification_policy_version"),
        sa.CheckConstraint("status IN ('draft', 'active', 'retired')", name="valid_classification_policy_status"),
        schema="classification",
    )
    op.create_table(
        "classification_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resource_type", sa.String(120), nullable=False),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("classification_level", sa.String(24), nullable=False, server_default="internal"),
        sa.Column("sensitivity_labels", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("policy_version", sa.String(80), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("assigned_by", sa.String(160), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("installation_id", "resource_type", "resource_id", name="uq_classification_resource"),
        sa.CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_classification_level",
        ),
        sa.CheckConstraint("revision >= 1", name="valid_classification_revision"),
        schema="classification",
    )
    op.create_table(
        "classification_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resource_type", sa.String(120), nullable=False),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("previous_level", sa.String(24), nullable=True),
        sa.Column("new_level", sa.String(24), nullable=False),
        sa.Column("event_type", sa.String(40), nullable=False),
        sa.Column("source", sa.String(24), nullable=False),
        sa.Column("policy_version", sa.String(80), nullable=False),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approval_reference", sa.String(160), nullable=True),
        sa.CheckConstraint(
            "event_type IN ('assigned', 'increased', 'suggested', 'declassification_requested', 'declassified')",
            name="valid_classification_event_type",
        ),
        sa.CheckConstraint("source IN ('deterministic', 'ai', 'human', 'system')", name="valid_classification_source"),
        sa.CheckConstraint(
            "new_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_classification_new_level",
        ),
        schema="classification",
    )

    for table in ("security_audit_events", "investigation_activity", "audit_checkpoints", "audit_anchors"):
        _protect_table("audit", table, "reject_audit_mutation")
    _append_only_function("audit", "reject_audit_mutation", "audit records are append-only")

    for table in ("policies", "classification_records", "classification_events"):
        op.execute(f'ALTER TABLE classification."{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE classification."{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY rls_{table}_installation_scope ON classification."{table}" '
            "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
            "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
        )
    for table in ("security_audit_events", "investigation_activity", "audit_checkpoints", "audit_anchors"):
        # _protect_table was used only to set RLS; the append-only function
        # is created below and the trigger is attached in the next statement.
        op.execute(
            f'CREATE TRIGGER trg_{table}_append_only BEFORE UPDATE OR DELETE ON audit."{table}" '
            "FOR EACH ROW EXECUTE FUNCTION audit.reject_audit_mutation()"
        )
    op.execute('ALTER TABLE operations."operational_logs" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE operations."operational_logs" FORCE ROW LEVEL SECURITY')
    op.execute(
        "CREATE POLICY rls_operational_logs_installation_scope ON operations.operational_logs "
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )
    op.execute("""
        CREATE FUNCTION operations.reject_log_mutation()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'operational_logs is append-only';
        END;
        $$;
    """)
    op.execute("""
        CREATE TRIGGER trg_operational_logs_append_only
        BEFORE UPDATE OR DELETE ON operations.operational_logs
        FOR EACH ROW EXECUTE FUNCTION operations.reject_log_mutation();
    """)

    _append_only_function("classification", "reject_classification_event_mutation", "classification events are append-only")
    op.execute("""
        CREATE TRIGGER trg_classification_events_append_only
        BEFORE UPDATE OR DELETE ON classification.classification_events
        FOR EACH ROW EXECUTE FUNCTION classification.reject_classification_event_mutation();
    """)


def downgrade() -> None:
    op.drop_table("classification_events", schema="classification")
    op.drop_table("classification_records", schema="classification")
    op.drop_table("policies", schema="classification")
    op.drop_table("audit_anchors", schema="audit")
    op.drop_table("audit_checkpoints", schema="audit")
    op.drop_table("investigation_activity", schema="audit")
    op.drop_table("security_audit_events", schema="audit")
    op.drop_table("operational_logs", schema="operations")
    op.execute("DROP FUNCTION IF EXISTS classification.reject_classification_event_mutation()")
    op.execute("DROP FUNCTION IF EXISTS operations.reject_log_mutation()")
    op.execute("DROP FUNCTION IF EXISTS audit.reject_audit_mutation()")
