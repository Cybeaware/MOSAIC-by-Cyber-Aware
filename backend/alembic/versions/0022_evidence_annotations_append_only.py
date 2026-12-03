"""Make forensic evidence annotations append-only.

Revision ID: 0022_evidence_annotations_append_only
"""
from alembic import op

revision = "0022_evidence_annotations_append_only"
down_revision = "0021_investigation_org_shares"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION evidence.reject_annotation_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'evidence_annotations are append-only; add a correction annotation instead';
        END;
        $$;
    """)
    op.execute("""
        CREATE TRIGGER trg_evidence_annotations_append_only
        BEFORE UPDATE OR DELETE ON evidence.evidence_annotations
        FOR EACH ROW EXECUTE FUNCTION evidence.reject_annotation_mutation();
    """)
    op.execute("""
        ALTER TABLE evidence.evidence_annotations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE evidence.evidence_annotations FORCE ROW LEVEL SECURITY;
        CREATE POLICY rls_evidence_annotations_installation_scope
        ON evidence.evidence_annotations
        USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)
        WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid);
    """)


def downgrade() -> None:
    op.execute("""
        DROP POLICY IF EXISTS rls_evidence_annotations_installation_scope
        ON evidence.evidence_annotations;
        DROP TRIGGER IF EXISTS trg_evidence_annotations_append_only
        ON evidence.evidence_annotations;
        DROP FUNCTION IF EXISTS evidence.reject_annotation_mutation();
    """)
