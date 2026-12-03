"""Investigation-scoped knowledge graph.

Revision ID: 0005_graph
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0005_graph"
down_revision = "0004_evidence"
branch_labels = None
depends_on = None


def _entity_fk(local_columns, constraint_name):
    return sa.ForeignKeyConstraint(
        local_columns,
        ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
        ondelete="RESTRICT",
        name=constraint_name,
    )


def upgrade() -> None:
    op.create_table(
        "entities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_type", sa.String(80), nullable=False),
        sa.Column("display_label", sa.String(255), nullable=False),
        sa.Column("resolution_status", sa.String(24), nullable=False, server_default="under_review"),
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
            name="fk_entities_investigation_scope",
        ),
        sa.UniqueConstraint("id", "investigation_id", "installation_id", name="uq_entities_investigation_scope"),
        sa.CheckConstraint("resolution_status IN ('resolved', 'under_review')", name="valid_resolution_status"),
        schema="graph",
    )

    op.create_table(
        "observations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("observation_kind", sa.String(24), nullable=False),
        sa.Column("source_reference", sa.String(512), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("confidence", sa.Numeric(5, 4), nullable=False),
        sa.Column("value", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="RESTRICT",
            name="fk_observations_entity_scope",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id", "investigation_id", "installation_id"],
            [
                "evidence.evidence.id",
                "evidence.evidence.investigation_id",
                "evidence.evidence.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_observations_evidence_same_investigation",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="valid_observation_confidence"),
        sa.CheckConstraint("observation_kind IN ('raw', 'interpretation', 'suggestion')", name="valid_observation_kind"),
        schema="graph",
    )

    op.create_table(
        "identifiers",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identifier_type", sa.String(80), nullable=False),
        sa.Column("value", sa.String(1024), nullable=False),
        sa.Column("normalized_value", sa.String(1024), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provenance_reference", sa.String(512), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="CASCADE",
            name="fk_identifiers_entity_scope",
        ),
        sa.CheckConstraint("valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from", name="valid_identifier_period"),
        schema="graph",
    )

    op.create_table(
        "entity_attributes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attribute_key", sa.String(120), nullable=False),
        sa.Column("value", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provenance_reference", sa.String(512), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="CASCADE",
            name="fk_entity_attributes_entity_scope",
        ),
        sa.CheckConstraint("valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from", name="valid_attribute_period"),
        schema="graph",
    )

    op.create_table(
        "relationships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("source_entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("relationship_type", sa.String(100), nullable=False),
        sa.Column("direction", sa.String(16), nullable=False, server_default="directed"),
        sa.Column("confidence", sa.Numeric(5, 4), nullable=False),
        sa.Column("verification_status", sa.String(24), nullable=False, server_default="suggested"),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provenance_reference", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        _entity_fk(["source_entity_id", "investigation_id", "installation_id"], "fk_relationships_source_entity_scope"),
        _entity_fk(["target_entity_id", "investigation_id", "installation_id"], "fk_relationships_target_entity_scope"),
        sa.CheckConstraint("source_entity_id <> target_entity_id", name="no_self_relationship"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="valid_relationship_confidence"),
        sa.CheckConstraint("verification_status IN ('suggested', 'verified', 'disputed', 'rejected')", name="valid_relationship_status"),
        sa.CheckConstraint("valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from", name="valid_relationship_period"),
        schema="graph",
    )

    op.create_table(
        "correlations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("source_entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("candidate_entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("method", sa.String(120), nullable=False),
        sa.Column("model_version", sa.String(120), nullable=True),
        sa.Column("score", sa.Numeric(5, 4), nullable=False),
        sa.Column("review_status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        _entity_fk(["source_entity_id", "investigation_id", "installation_id"], "fk_correlations_source_entity_scope"),
        _entity_fk(["candidate_entity_id", "investigation_id", "installation_id"], "fk_correlations_candidate_entity_scope"),
        sa.CheckConstraint("source_entity_id <> candidate_entity_id", name="no_self_correlation"),
        sa.CheckConstraint("score >= 0 AND score <= 1", name="valid_correlation_score"),
        sa.CheckConstraint("review_status IN ('pending', 'accepted', 'rejected')", name="valid_correlation_review_status"),
        schema="graph",
    )

    op.create_table(
        "entity_resolution_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("investigation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("operation", sa.String(24), nullable=False),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("event_hash", sa.String(128), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id", "installation_id"],
            ["investigations.investigations.id", "investigations.investigations.installation_id"],
            ondelete="RESTRICT",
            name="fk_entity_resolution_events_investigation_scope",
        ),
        sa.CheckConstraint("operation IN ('merge', 'split', 'confirm', 'reject')", name="valid_resolution_operation"),
        schema="graph",
    )
    op.execute("""
        CREATE FUNCTION graph.reject_resolution_event_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'entity_resolution_events is append-only';
        END;
        $$;
    """)
    op.execute("""
        CREATE TRIGGER trg_entity_resolution_events_append_only
        BEFORE UPDATE OR DELETE ON graph.entity_resolution_events
        FOR EACH ROW EXECUTE FUNCTION graph.reject_resolution_event_mutation();
    """)

    for table in (
        "entities", "observations", "identifiers", "entity_attributes",
        "relationships", "correlations", "entity_resolution_events",
    ):
        op.execute(f'ALTER TABLE graph."{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE graph."{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY rls_{table}_installation_scope ON graph."{table}" '
            "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
            "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
        )


def downgrade() -> None:
    for table in (
        "entity_resolution_events", "correlations", "relationships",
        "entity_attributes", "identifiers", "observations", "entities",
    ):
        op.drop_table(table, schema="graph")
    op.execute("DROP FUNCTION IF EXISTS graph.reject_resolution_event_mutation()")
