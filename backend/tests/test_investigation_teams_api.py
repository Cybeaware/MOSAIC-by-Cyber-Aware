from fastapi.testclient import TestClient
from app.postgres_main import app

def test_investigation_team_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/investigations/{investigation_id}/teams" in paths
    assert "/api/v1/investigations/{investigation_id}/teams/{team_id}" in paths

def test_investigation_team_grants_require_authenticated_actor():
    from uuid import uuid4
    response = TestClient(app).post(
        f"/api/v1/investigations/{uuid4()}/teams",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={"team_id": str(uuid4()), "role_code": "viewer"},
    )
    assert response.status_code == 401

def test_investigation_team_model_is_registered_with_tenant_scope():
    from app.models import InvestigationTeam
    assert InvestigationTeam.__table__.schema == "investigations"
    assert "installation_id" in InvestigationTeam.__table__.c
    assert "organization_id" in InvestigationTeam.__table__.c
    assert any(constraint.name == "uq_investigation_teams_team" for constraint in InvestigationTeam.__table__.constraints)


def test_investigation_team_grant_role_is_limited_to_operator_or_viewer():
    from pydantic import ValidationError
    from app.api.v1.investigation_teams import TeamGrantCreate
    from uuid import uuid4
    TeamGrantCreate(team_id=uuid4(), role_code="viewer")
    TeamGrantCreate(team_id=uuid4(), role_code="operator")
    try:
        TeamGrantCreate(team_id=uuid4(), role_code="admin")
    except ValidationError:
        pass
    else:
        raise AssertionError("Il grant team non deve assegnare ruoli amministrativi.")
