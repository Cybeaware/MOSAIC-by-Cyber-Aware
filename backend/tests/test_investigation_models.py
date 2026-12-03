from app.db.base import Base
from app.models import Investigation, InvestigationParticipant


def test_investigation_tables_are_registered():
    assert "investigations.investigations" in Base.metadata.tables
    assert "investigations.investigation_participants" in Base.metadata.tables


def test_investigation_defaults_match_manual_internal_baseline():
    table = Base.metadata.tables["investigations.investigations"]
    assert table.c.autonomy_mode.default.arg == "manual"
    assert table.c.classification_level.default.arg == "internal"


def test_participant_scope_contains_installation_and_identity_installation():
    table = Base.metadata.tables["investigations.investigation_participants"]
    assert "installation_id" in table.c
    assert "identity_installation_id" in table.c
    assert "organization_id" in table.c
    assert "user_id" in table.c


def test_database_limits_active_investigation_owner():
    from sqlalchemy import Index
    table = Base.metadata.tables["investigations.investigation_participants"]
    indexes = [item for item in table.indexes if isinstance(item, Index)]
    assert any(index.name == "uq_investigation_single_active_owner" and index.unique for index in indexes)
