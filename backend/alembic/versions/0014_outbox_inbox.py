"""Durable transactional Outbox, Inbox and Dead Letter storage.

Revision ID: 0014_outbox_inbox
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0014_outbox_inbox"
down_revision = "0013_evidence_storage_version"
branch_labels = None
depends_on = None


def _enable_tenant_rls(table_name: str) -> None:
    op.execute(f'ALTER TABLE operations."{table_name}" ENABLE ROW LEVEL SECURITY')
    op.execute(f'ALTER TABLE operations."{table_name}" FORCE ROW LEVEL SECURITY')
    op.execute(
        f"CREATE POLICY rls_{table_name}_installation_scope "
        f'ON operations."{table_name}" '
        "USING (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid) "
        "WITH CHECK (installation_id = NULLIF(current_setting('mosaic.installation_id', true), '')::uuid)"
    )


def upgrade() -> None:
    op.create_table(
        "outbox_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_key", sa.String(200), nullable=False),
        sa.Column("event_type", sa.String(160), nullable=False),
        sa.Column("schema_version", sa.String(40), nullable=False, server_default="v1"),
        sa.Column("aggregate_type", sa.String(80), nullable=False),
        sa.Column("aggregate_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("payload_hash", sa.String(64), nullable=True),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("locked_by", sa.String(120), nullable=True),
        sa.Column("lease_token", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["installation_id"], ["organizations.installations.id"],
            ondelete="RESTRICT", name="fk_outbox_events_installation",
        ),
        sa.UniqueConstraint("id", "installation_id", name="uq_outbox_id_installation"),
        sa.UniqueConstraint("installation_id", "event_key", name="uq_outbox_event_key"),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'published', 'dead_letter')",
            name="valid_outbox_status",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="valid_outbox_attempt_count"),
        schema="operations",
    )
    op.create_index(
        "ix_outbox_dispatch",
        "outbox_events",
        ["installation_id", "status", "available_at", "created_at"],
        schema="operations",
    )
    _enable_tenant_rls("outbox_events")

    op.create_table(
        "inbox_messages",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("consumer_name", sa.String(120), nullable=False),
        sa.Column("message_id", sa.String(200), nullable=False),
        sa.Column("payload_hash", sa.String(64), nullable=True),
        sa.Column("status", sa.String(24), nullable=False, server_default="received"),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("outcome", sa.String(32), nullable=True),
        sa.ForeignKeyConstraint(
            ["installation_id"], ["organizations.installations.id"],
            ondelete="RESTRICT", name="fk_inbox_messages_installation",
        ),
        sa.UniqueConstraint(
            "installation_id", "consumer_name", "message_id",
            name="uq_inbox_consumer_message",
        ),
        sa.CheckConstraint(
            "status IN ('received', 'processed', 'failed')",
            name="valid_inbox_status",
        ),
        schema="operations",
    )
    op.create_index(
        "ix_inbox_received",
        "inbox_messages",
        ["installation_id", "consumer_name", "received_at"],
        schema="operations",
    )
    _enable_tenant_rls("inbox_messages")

    op.create_table(
        "dead_letter_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("outbox_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(160), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("payload_hash", sa.String(64), nullable=True),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("failed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("error_code", sa.String(80), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolution_reference", sa.String(160), nullable=True),
        sa.ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT", name="fk_dead_letter_outbox_scope",
        ),
        sa.UniqueConstraint(
            "installation_id", "outbox_event_id", name="uq_dead_letter_outbox"
        ),
        sa.CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        schema="operations",
    )
    op.create_index(
        "ix_dead_letter_open",
        "dead_letter_events",
        ["installation_id", "failed_at"],
        schema="operations",
    )
    _enable_tenant_rls("dead_letter_events")


def downgrade() -> None:
    op.drop_index("ix_dead_letter_open", table_name="dead_letter_events", schema="operations")
    op.drop_table("dead_letter_events", schema="operations")
    op.drop_index("ix_inbox_received", table_name="inbox_messages", schema="operations")
    op.drop_table("inbox_messages", schema="operations")
    op.drop_index("ix_outbox_dispatch", table_name="outbox_events", schema="operations")
    op.drop_table("outbox_events", schema="operations")
