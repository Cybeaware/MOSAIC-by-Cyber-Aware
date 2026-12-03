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
