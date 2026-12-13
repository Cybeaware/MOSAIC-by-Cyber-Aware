"""Add data residency regions to installation, organization and investigation.

Revision ID: 0028_data_residency_regions
"""
from alembic import op
import sqlalchemy as sa

revision = "0028_data_residency_regions"
down_revision = "0027_email_action_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "installations",
        sa.Column("data_region", sa.String(length=32), nullable=False, server_default="eu"),
        schema="organizations",
    )
    op.add_column(
        "organizations",
        sa.Column("data_region", sa.String(length=32), nullable=True),
        schema="organizations",
    )
    op.add_column(
        "investigations",
        sa.Column("data_region", sa.String(length=32), nullable=True),
        schema="investigations",
    )
    op.create_check_constraint(
        "valid_installation_data_region",
        "installations",
        "data_region = lower(data_region) AND length(data_region) BETWEEN 2 AND 32",
        schema="organizations",
    )
    op.create_check_constraint(
        "valid_organization_data_region",
        "organizations",
        "data_region IS NULL OR (data_region = lower(data_region) AND length(data_region) BETWEEN 2 AND 32)",
        schema="organizations",
    )
    op.create_check_constraint(
        "valid_investigation_data_region",
        "investigations",
        "data_region IS NULL OR (data_region = lower(data_region) AND length(data_region) BETWEEN 2 AND 32)",
        schema="investigations",
    )


def downgrade() -> None:
    op.drop_constraint("valid_investigation_data_region", "investigations", schema="investigations", type_="check")
    op.drop_constraint("valid_organization_data_region", "organizations", schema="organizations", type_="check")
    op.drop_constraint("valid_installation_data_region", "installations", schema="organizations", type_="check")
    op.drop_column("investigations", "data_region", schema="investigations")
    op.drop_column("organizations", "data_region", schema="organizations")
    op.drop_column("installations", "data_region", schema="organizations")
