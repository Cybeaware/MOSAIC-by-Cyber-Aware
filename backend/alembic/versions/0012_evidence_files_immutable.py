"""Make all evidence file version records immutable.

Revision ID: 0012_evidence_files_immutable
"""
from alembic import op

revision = "0012_evidence_files_immutable"
down_revision = "0011_membership_clearance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION evidence.reject_evidence_file_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'evidence_files are immutable; create a new file version instead';
        END;
        $$;
    """)
    op.execute("""
        CREATE TRIGGER trg_evidence_files_immutable
        BEFORE UPDATE OR DELETE ON evidence.evidence_files
        FOR EACH ROW EXECUTE FUNCTION evidence.reject_evidence_file_mutation();
    """)


def downgrade() -> None:
    op.execute("""
        DROP TRIGGER IF EXISTS trg_evidence_files_immutable
        ON evidence.evidence_files
    """)
    op.execute("""
        DROP FUNCTION IF EXISTS evidence.reject_evidence_file_mutation()
    """)
