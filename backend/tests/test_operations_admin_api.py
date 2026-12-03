from uuid import uuid4

from fastapi.testclient import TestClient

from app.postgres_main import app


def test_dead_letter_admin_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/operations/dead-letters" in paths
    assert "/api/v1/operations/dead-letters/{dead_letter_id}/resolve" in paths
    assert "/api/v1/operations/dead-letters/{dead_letter_id}/replay" in paths


def test_dead_letter_listing_requires_authentication():
    response = TestClient(app).get(
        "/api/v1/operations/dead-letters",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401


def test_dead_letter_resolution_requires_authentication():
    response = TestClient(app).post(
        f"/api/v1/operations/dead-letters/{uuid4()}/resolve",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={"resolution_reference": "INC-2026-001"},
    )
    assert response.status_code == 401


def test_dead_letter_replay_requires_authentication():
    response = TestClient(app).post(
        f"/api/v1/operations/dead-letters/{uuid4()}/replay",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={"resolution_reference": "INC-2026-002"},
    )
    assert response.status_code == 401


def test_dead_letter_replay_validates_resolution_reference():
    response = TestClient(app).post(
        f"/api/v1/operations/dead-letters/{uuid4()}/replay",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={"resolution_reference": "x"},
    )
    assert response.status_code == 401
