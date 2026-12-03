from fastapi.testclient import TestClient

from app.postgres_main import app


def test_reporting_and_search_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/investigations/{investigation_id}/report" in paths
    assert "/api/v1/investigations/{investigation_id}/report/export" in paths
    assert "/api/v1/investigations/{investigation_id}/report/export/{export_format}" in paths
    assert "/api/v1/investigations/{investigation_id}/search" in paths
    assert "/api/v1/evidence/{evidence_id}/annotations" in paths


def test_unauthenticated_search_is_rejected_before_data_access():
    from uuid import uuid4
    response = TestClient(app).get(
        f"/api/v1/investigations/{uuid4()}/search",
        params={"q": "mosaic"},
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401


def test_report_export_is_post_only():
    from uuid import uuid4
    response = TestClient(app).get(
        f"/api/v1/investigations/{uuid4()}/report/export",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 405
