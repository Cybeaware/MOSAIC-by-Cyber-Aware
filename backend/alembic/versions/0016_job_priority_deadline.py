"""Add explicit priority and deadline scheduling fields to jobs.

Revision ID: 0016_job_priority_deadline
"""
from alembic import op
import sqlalchemy as sa

revision = "0016_job_priority_deadline"
down_revision = "0015_outbox_delivery_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "jobs",
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
        schema="operations",
    )
    op.add_column(
        "jobs",
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=True),
        schema="operations",
    )
    op.create_check_constraint(
        "valid_job_priority",
        "jobs",
        "priority BETWEEN 0 AND 100",
        schema="operations",
    )
    op.create_index(
        "ix_jobs_queue_priority_deadline_created",
        "jobs",
        ["installation_id", "status", "priority", "deadline_at", "created_at"],
        schema="operations",
    )


def downgrade() -> None:
    op.drop_index(
        "ix_jobs_queue_priority_deadline_created",
        table_name="jobs",
        schema="operations",
    )
    op.drop_constraint(
        "valid_job_priority",
        "jobs",
        schema="operations",
        type_="check",
    )
    op.drop_column("jobs", "deadline_at", schema="operations")
    op.drop_column("jobs", "priority", schema="operations")
