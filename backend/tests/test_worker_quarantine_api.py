from uuid import uuid4

from fastapi.testclient import TestClient

from app.postgres_main import app


def test_worker_quarantine_lifecycle_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/workers/{worker_id}/quarantine" in paths
    assert "/api/v1/workers/{worker_id}/release-quarantine" in paths


def test_worker_quarantine_requires_authentication():
    response = TestClient(app).post(
        f"/api/v1/workers/{uuid4()}/quarantine",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401


def test_worker_quarantine_release_requires_authentication():
    response = TestClient(app).post(
        f"/api/v1/workers/{uuid4()}/release-quarantine",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401
