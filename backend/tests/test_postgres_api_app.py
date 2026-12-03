from fastapi.testclient import TestClient

from app.postgres_main import app


def test_postgresql_api_health_is_available():
    response = TestClient(app).get("/api/health")
    assert response.status_code == 200
    assert response.json()["service"] == "mosaic-postgresql-api"


def test_api_openapi_lists_initial_authenticated_routes():
    schema = app.openapi()
    paths = schema["paths"]
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/investigations" in paths
    assert "/api/v1/investigations/{investigation_id}/evidence" in paths
    assert "/api/v1/evidence/{evidence_id}/verify" in paths


def test_api_openapi_lists_authenticated_password_change_route():
    schema = app.openapi()
    operation = schema["paths"]["/api/v1/auth/change-password"]["post"]
    assert operation["responses"]["200"]


def test_api_openapi_lists_totp_enrollment_routes():
    paths = app.openapi()["paths"]
    assert "/api/v1/auth/mfa/totp/status" in paths
    assert "/api/v1/auth/mfa/totp/enroll" in paths
    assert "/api/v1/auth/mfa/totp/verify" in paths
