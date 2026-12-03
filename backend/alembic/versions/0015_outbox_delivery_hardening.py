"""Outbox leases, idempotency, Inbox payload integrity and Dead Letter storage.

Revision ID: 0015_outbox_delivery_hardening
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0015_outbox_delivery_hardening"
down_revision = "0014_outbox_inbox"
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
    op.add_column(
        "outbox_events",
        sa.Column("event_key", sa.String(length=200), nullable=True),
        schema="operations",
    )
    op.execute(
        "UPDATE operations.outbox_events "
        "SET event_key = 'legacy:' || id::text WHERE event_key IS NULL"
    )
    op.alter_column(
        "outbox_events",
        "event_key",
        existing_type=sa.String(length=200),
        nullable=False,
        schema="operations",
    )
    op.add_column(
        "outbox_events",
        sa.Column("schema_version", sa.String(length=40), nullable=False, server_default="v1"),
        schema="operations",
    )
    op.add_column(
        "outbox_events",
        sa.Column("payload_hash", sa.String(length=64), nullable=True),
        schema="operations",
    )
    op.add_column(
        "outbox_events",
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        schema="operations",
    )
    op.execute(
        "UPDATE operations.outbox_events "
        "SET created_at = available_at WHERE created_at IS NULL"
    )
    op.alter_column(
        "outbox_events",
        "created_at",
        existing_type=sa.DateTime(timezone=True),
        nullable=False,
        schema="operations",
    )
    op.add_column(
        "outbox_events",
        sa.Column("locked_by", sa.String(length=120), nullable=True),
        schema="operations",
    )
    op.add_column(
        "outbox_events",
        sa.Column("lease_token", postgresql.UUID(as_uuid=True), nullable=True),
        schema="operations",
    )
    op.create_unique_constraint(
        "uq_outbox_event_key",
        "outbox_events",
        ["installation_id", "event_key"],
        schema="operations",
    )
    op.create_unique_constraint(
        "uq_outbox_id_installation",
        "outbox_events",
        ["id", "installation_id"],
        schema="operations",
    )

    op.add_column(
        "inbox_messages",
        sa.Column("payload_hash", sa.String(length=64), nullable=True),
        schema="operations",
    )
    op.add_column(
        "inbox_messages",
        sa.Column("status", sa.String(length=24), nullable=False, server_default="received"),
        schema="operations",
    )
    op.create_check_constraint(
        "valid_inbox_status",
        "inbox_messages",
        "status IN ('received', 'processed', 'failed')",
        schema="operations",
    )

    op.create_table(
        "dead_letter_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("outbox_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("installation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(length=160), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=True),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("failed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("error_code", sa.String(length=80), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolution_reference", sa.String(length=160), nullable=True),
        sa.ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        sa.UniqueConstraint(
            "installation_id", "outbox_event_id",
            name="uq_dead_letter_outbox",
        ),
        sa.CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        schema="operations",
    )
    op.create_index(
        "ix_dead_letter_installation_failed",
        "dead_letter_events",
        ["installation_id", "failed_at"],
        schema="operations",
    )
    _enable_tenant_rls("dead_letter_events")


def downgrade() -> None:
    op.drop_index(
        "ix_dead_letter_installation_failed",
        table_name="dead_letter_events",
        schema="operations",
    )
    op.drop_table("dead_letter_events", schema="operations")
    op.drop_constraint(
        "valid_inbox_status",
        "inbox_messages",
        schema="operations",
        type_="check",
    )
    op.drop_column("inbox_messages", "status", schema="operations")
    op.drop_column("inbox_messages", "payload_hash", schema="operations")
    op.drop_constraint(
        "uq_outbox_id_installation",
        "outbox_events",
        schema="operations",
        type_="unique",
    )
    op.drop_constraint(
        "uq_outbox_event_key",
        "outbox_events",
        schema="operations",
        type_="unique",
    )
    op.drop_column("outbox_events", "lease_token", schema="operations")
    op.drop_column("outbox_events", "locked_by", schema="operations")
    op.drop_column("outbox_events", "created_at", schema="operations")
    op.drop_column("outbox_events", "payload_hash", schema="operations")
    op.drop_column("outbox_events", "schema_version", schema="operations")
    op.drop_column("outbox_events", "event_key", schema="operations")
