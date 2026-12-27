"""Link committed evidence transformations to their durable storage intent.

Revision ID: 0034_evidence_transformation_write_intent_link
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0034_evidence_transformation_write_intent_link"
down_revision = "0033_evidence_storage_write_intents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "evidence_transformations",
        sa.Column("write_intent_id", postgresql.UUID(as_uuid=True), nullable=True),
        schema="evidence",
    )
    op.create_foreign_key(
        "fk_evidence_transformations_write_intent",
        "evidence_transformations",
        "storage_write_intents",
        ["write_intent_id"],
        ["id"],
        source_schema="evidence",
        referent_schema="evidence",
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_evidence_transformation_write_intent",
        "evidence_transformations",
        ["write_intent_id"],
        schema="evidence",
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_evidence_transformation_write_intent",
        "evidence_transformations",
        schema="evidence",
        type_="unique",
    )
    op.drop_constraint(
        "fk_evidence_transformations_write_intent",
        "evidence_transformations",
        schema="evidence",
        type_="foreignkey",
    )
    op.drop_column("evidence_transformations", "write_intent_id", schema="evidence")
