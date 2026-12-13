"""Index investigation-scoped normalized identifiers for exact lookup.

Revision ID: 0029_graph_identifier_lookup_index
"""
from alembic import op

revision = "0029_graph_identifier_lookup_index"
down_revision = "0028_data_residency_regions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_graph_identifiers_scope_lookup",
        "identifiers",
        ["installation_id", "investigation_id", "normalized_value", "identifier_type"],
        schema="graph",
    )


def downgrade() -> None:
    op.drop_index(
        "ix_graph_identifiers_scope_lookup",
        table_name="identifiers",
        schema="graph",
    )
