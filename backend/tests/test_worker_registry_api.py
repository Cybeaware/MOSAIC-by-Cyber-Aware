from uuid import uuid4

from fastapi.testclient import TestClient

from app.postgres_main import app


def test_worker_credential_rotation_route_is_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/workers/{worker_id}/credentials/rotate" in paths


def test_worker_credential_rotation_requires_authentication():
    response = TestClient(app).post(
        f"/api/v1/workers/{uuid4()}/credentials/rotate",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={"credential_ttl_days": 90},
    )
    assert response.status_code == 401


def test_worker_revocation_route_is_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/workers/{worker_id}/revoke" in paths
