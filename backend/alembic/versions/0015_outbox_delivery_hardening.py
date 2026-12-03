"""Enforce Outbox/Inbox delivery invariants and identifiable worker leases.

Revision ID: 0015_outbox_delivery_hardening
"""
from alembic import op
import sqlalchemy as sa

revision = "0015_outbox_delivery_hardening"
down_revision = "0014_outbox_inbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0014 already created all Outbox/Inbox/Dead Letter columns and indexes.
    # Older claim logic could mark rows processing without an identifiable
    # lease. Return only those ambiguous rows to pending so a new dispatcher
    # can claim them with a proper token.
    op.execute("""
        UPDATE operations.outbox_events
        SET status = 'pending',
            available_at = LEAST(available_at, now()),
            locked_at = NULL,
            locked_by = NULL,
            lease_token = NULL
        WHERE status = 'processing'
          AND (locked_at IS NULL OR locked_by IS NULL OR lease_token IS NULL)
    """)
    op.execute("""
        UPDATE operations.outbox_events
        SET locked_by = NULL,
            lease_token = NULL,
            locked_at = NULL
        WHERE status <> 'processing'
    """)

    op.create_check_constraint(
        "valid_outbox_event_key",
        "outbox_events",
        "length(event_key) > 0 AND event_key = btrim(event_key)",
        schema="operations",
    )
    op.create_check_constraint(
        "valid_outbox_schema_version",
        "outbox_events",
        "length(schema_version) > 0 AND schema_version = btrim(schema_version)",
        schema="operations",
    )
    op.create_check_constraint(
        "valid_outbox_payload_hash",
        "outbox_events",
        "payload_hash IS NULL OR payload_hash ~ '^[0-9a-f]{64}$'",
        schema="operations",
    )
    op.create_check_constraint(
        "valid_outbox_lease",
        "outbox_events",
        "("
        "(status = 'processing' AND locked_at IS NOT NULL "
        "AND locked_by IS NOT NULL AND length(locked_by) > 0 AND lease_token IS NOT NULL)"
        " OR "
        "(status <> 'processing' AND locked_by IS NULL AND lease_token IS NULL)"
        ")",
        schema="operations",
    )
    op.create_check_constraint(
        "valid_inbox_payload_hash",
        "inbox_messages",
        "payload_hash IS NULL OR payload_hash ~ '^[0-9a-f]{64}$'",
        schema="operations",
    )
    op.create_check_constraint(
        "valid_dead_letter_payload_hash",
        "dead_letter_events",
        "payload_hash IS NULL OR payload_hash ~ '^[0-9a-f]{64}$'",
        schema="operations",
    )
    op.create_check_constraint(
        "valid_dead_letter_error_code",
        "dead_letter_events",
        "length(error_code) > 0 AND error_code = btrim(error_code)",
        schema="operations",
    )


def downgrade() -> None:
    op.drop_constraint(
        "valid_dead_letter_error_code",
        "dead_letter_events",
        schema="operations",
        type_="check",
    )
    op.drop_constraint(
        "valid_dead_letter_payload_hash",
        "dead_letter_events",
        schema="operations",
        type_="check",
    )
    op.drop_constraint(
        "valid_inbox_payload_hash",
        "inbox_messages",
        schema="operations",
        type_="check",
    )
    op.drop_constraint(
        "valid_outbox_lease",
        "outbox_events",
        schema="operations",
        type_="check",
    )
    op.drop_constraint(
        "valid_outbox_payload_hash",
        "outbox_events",
        schema="operations",
        type_="check",
    )
    op.drop_constraint(
        "valid_outbox_schema_version",
        "outbox_events",
        schema="operations",
        type_="check",
    )
    op.drop_constraint(
        "valid_outbox_event_key",
        "outbox_events",
        schema="operations",
        type_="check",
    )
