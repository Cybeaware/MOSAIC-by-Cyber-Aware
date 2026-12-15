"""Record immutable input/output edges for forensic evidence transformations.

Revision ID: 0031_evidence_transformations
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0031_evidence_transformations"
down_revision = "0030_entity_resolution"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_transformations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("input_file_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("output_file_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tool_name", sa.String(120), nullable=False),
        sa.Column("tool_version", sa.String(80), nullable=False),
        sa.Column("configuration_sha256", sa.String(64), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("actor_reference", sa.String(160), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_transformations_evidence_scope",
        ),
        sa.ForeignKeyConstraint(
            ["input_file_id", "evidence_id", "installation_id"],
            ["evidence.evidence_files.id", "evidence.evidence_files.evidence_id",
             "evidence.evidence_files.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_transformations_input_scope",
        ),
        sa.ForeignKeyConstraint(
            ["output_file_id", "evidence_id", "installation_id"],
            ["evidence.evidence_files.id", "evidence.evidence_files.evidence_id",
             "evidence.evidence_files.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_transformations_output_scope",
        ),
        sa.UniqueConstraint("output_file_id", name="uq_evidence_transformation_output"),
        sa.CheckConstraint("input_file_id <> output_file_id", name="no_evidence_transformation_self_link"),
        sa.CheckConstraint("length(configuration_sha256) = 64 AND configuration_sha256 !~ '[^0-9a-f]'", name="valid_transformation_config_sha256"),
        schema="evidence",
    )
    op.create_index(
        "ix_evidence_transformations_evidence_created",
        "evidence_transformations",
        ["installation_id", "evidence_id", "created_at"],
        schema="evidence",
    )
    op.execute("ALTER TABLE evidence.evidence_transformations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE evidence.evidence_transformations FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY rls_evidence_transformations_installation_scope
        ON evidence.evidence_transformations
        USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
        WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
    """)
    op.execute("""
        CREATE FUNCTION evidence.reject_transformation_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'evidence_transformations are append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER trg_evidence_transformations_append_only
        BEFORE UPDATE OR DELETE ON evidence.evidence_transformations
        FOR EACH ROW EXECUTE FUNCTION evidence.reject_transformation_mutation()
    """)


def downgrade() -> None:
    op.execute("""
        DROP TRIGGER IF EXISTS trg_evidence_transformations_append_only
        ON evidence.evidence_transformations
    """)
    op.execute("DROP FUNCTION IF EXISTS evidence.reject_transformation_mutation()")
    op.execute("""
        DROP POLICY IF EXISTS rls_evidence_transformations_installation_scope
        ON evidence.evidence_transformations
    """)
    op.drop_index(
        "ix_evidence_transformations_evidence_created",
        table_name="evidence_transformations",
        schema="evidence",
    )
    op.drop_table("evidence_transformations", schema="evidence")
", name="valid_transformation_config_sha256"),
        schema="evidence",
    )
    op.create_index(
        "ix_evidence_transformations_evidence_created",
        "evidence_transformations",
        ["installation_id", "evidence_id", "created_at"],
        schema="evidence",
    )
    op.execute("ALTER TABLE evidence.evidence_transformations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE evidence.evidence_transformations FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY rls_evidence_transformations_installation_scope
        ON evidence.evidence_transformations
        USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
        WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
    """)
    op.execute("""
        CREATE FUNCTION evidence.reject_transformation_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'evidence_transformations are append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER trg_evidence_transformations_append_only
        BEFORE UPDATE OR DELETE ON evidence.evidence_transformations
        FOR EACH ROW EXECUTE FUNCTION evidence.reject_transformation_mutation()
    """)


def downgrade() -> None:
    op.execute("""
        DROP TRIGGER IF EXISTS trg_evidence_transformations_append_only
        ON evidence.evidence_transformations
    """)
    op.execute("DROP FUNCTION IF EXISTS evidence.reject_transformation_mutation()")
    op.execute("""
        DROP POLICY IF EXISTS rls_evidence_transformations_installation_scope
        ON evidence.evidence_transformations
    """)
    op.drop_index(
        "ix_evidence_transformations_evidence_created",
        table_name="evidence_transformations",
        schema="evidence",
    )
    op.drop_table("evidence_transformations", schema="evidence")
