"""Add canonical pointer for merged graph entities.

Revision ID: 0030_entity_resolution_merge_pointer
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0030_entity_resolution_merge_pointer"
down_revision = "0029_graph_identifier_lookup_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "entities",
        sa.Column("canonical_entity_id", postgresql.UUID(as_uuid=True), nullable=True),
        schema="graph",
    )
    op.drop_constraint("valid_resolution_status", "entities", schema="graph", type_="check")
    op.create_check_constraint(
        "valid_resolution_status", "entities",
        "resolution_status IN ('resolved', 'under_review', 'merged')", schema="graph",
    )
    op.create_foreign_key(
        "fk_entities_canonical_entity_scope", "entities", "entities",
        ["canonical_entity_id", "investigation_id", "installation_id"],
        ["id", "investigation_id", "installation_id"],
        source_schema="graph", referent_schema="graph", ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "valid_entity_canonical_pointer", "entities",
        "(resolution_status = 'merged' AND canonical_entity_id IS NOT NULL) OR "
        "(resolution_status <> 'merged' AND canonical_entity_id IS NULL)",
        schema="graph",
    )
    op.create_check_constraint(
        "no_entity_self_merge", "entities",
        "canonical_entity_id IS NULL OR canonical_entity_id <> id", schema="graph",
    )
    op.create_index(
        "ix_graph_entities_canonical", "entities",
        ["installation_id", "investigation_id", "canonical_entity_id"],
        schema="graph", postgresql_where=sa.text("canonical_entity_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_graph_entities_canonical", table_name="entities", schema="graph")
    op.drop_constraint("no_entity_self_merge", "entities", schema="graph", type_="check")
    op.drop_constraint("valid_entity_canonical_pointer", "entities", schema="graph", type_="check")
    op.drop_constraint("fk_entities_canonical_entity_scope", "entities", schema="graph", type_="foreignkey")
    op.drop_constraint("valid_resolution_status", "entities", schema="graph", type_="check")
    op.create_check_constraint(
        "valid_resolution_status", "entities",
        "resolution_status IN ('resolved', 'under_review')", schema="graph",
    )
    op.drop_column("entities", "canonical_entity_id", schema="graph")
