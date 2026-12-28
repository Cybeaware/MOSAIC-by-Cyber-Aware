"""Enforce a single root, successor and hash per evidence custody chain.

Revision ID: 0035_custody_chain_unique_links
"""
from alembic import op
import sqlalchemy as sa

revision = "0035_custody_chain_unique_links"
down_revision = "0034_evidence_transformation_write_intent_link"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Do not silently bless an already-corrupt chain during migration.
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM evidence.custody_events
                GROUP BY evidence_id, installation_id
                HAVING COUNT(*) FILTER (WHERE previous_hash IS NULL) > 1
            ) THEN
                RAISE EXCEPTION 'Cannot enforce custody chain roots: duplicate roots exist';
            END IF;
            IF EXISTS (
                SELECT 1 FROM evidence.custody_events
                WHERE previous_hash IS NOT NULL
                GROUP BY evidence_id, installation_id, previous_hash
                HAVING COUNT(*) > 1
            ) THEN
                RAISE EXCEPTION 'Cannot enforce custody chain links: a hash has multiple successors';
            END IF;
            IF EXISTS (
                SELECT 1 FROM evidence.custody_events
                GROUP BY evidence_id, installation_id, event_hash
                HAVING COUNT(*) > 1
            ) THEN
                RAISE EXCEPTION 'Cannot enforce custody chain hashes: duplicate event hashes exist';
            END IF;
        END
        $$;
    """)
    op.create_index(
        "uq_custody_events_single_root",
        "custody_events",
        ["evidence_id", "installation_id"],
        unique=True,
        schema="evidence",
        postgresql_where=sa.text("previous_hash IS NULL"),
    )
    op.create_index(
        "uq_custody_events_single_successor",
        "custody_events",
        ["evidence_id", "installation_id", "previous_hash"],
        unique=True,
        schema="evidence",
        postgresql_where=sa.text("previous_hash IS NOT NULL"),
    )
    op.create_index(
        "uq_custody_events_event_hash",
        "custody_events",
        ["evidence_id", "installation_id", "event_hash"],
        unique=True,
        schema="evidence",
    )


def downgrade() -> None:
    op.drop_index("uq_custody_events_event_hash", table_name="custody_events", schema="evidence")
    op.drop_index("uq_custody_events_single_successor", table_name="custody_events", schema="evidence")
    op.drop_index("uq_custody_events_single_root", table_name="custody_events", schema="evidence")
