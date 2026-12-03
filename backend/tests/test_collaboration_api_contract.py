from fastapi.testclient import TestClient

from app.postgres_main import app


def test_collaboration_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/investigations/{investigation_id}/participants" in paths
    assert "/api/v1/investigations/{investigation_id}/invitations" in paths
    assert "/api/v1/invitations/accept" in paths
    assert "/api/v1/investigations/{investigation_id}/transfer-ownership" in paths


def test_invitation_accept_requires_authenticated_actor():
    from uuid import uuid4
    response = TestClient(app).post(
        "/api/v1/invitations/accept",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={"token": "x" * 40},
    )
    assert response.status_code == 401
