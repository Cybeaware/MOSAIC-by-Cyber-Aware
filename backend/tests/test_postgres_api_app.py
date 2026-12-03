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


def test_api_openapi_lists_registration_email_verification_and_recovery_routes():
    paths = app.openapi()["paths"]
    assert "/api/v1/auth/register" in paths
    assert "/api/v1/auth/verify-email" in paths
    assert "/api/v1/auth/resend-verification" in paths
    assert "/api/v1/auth/password/forgot" in paths
    assert "/api/v1/auth/password/reset" in paths


def test_registration_and_password_reset_contracts():
    import pytest
    from pydantic import ValidationError
    from app.api.v1.auth import RegisterRequest, ResetPasswordRequest, ForgotPasswordRequest

    registration = RegisterRequest(
        email="analyst@mosaic-platform.com",
        display_name="MOSAIC Analyst",
        password="StrongPassphrase2026!",
    )
    assert registration.display_name == "MOSAIC Analyst"
    with pytest.raises(ValidationError):
        RegisterRequest(
            email="analyst@mosaic-platform.com",
            display_name="A",
            password="short",
        )
    with pytest.raises(ValidationError):
        ForgotPasswordRequest(email="not-an-email")
    with pytest.raises(ValidationError):
        ResetPasswordRequest(token="too-short", new_password="StrongPassphrase2026!")


def test_email_action_tokens_are_hashed_and_installation_scoped():
    from app.db.base import Base

    table = Base.metadata.tables["identity.email_action_tokens"]
    assert table.c.token_hash.type.length == 64
    assert table.c.expires_at.nullable is False
    assert table.c.used_at.nullable is True
    assert table.c.revoked_at.nullable is True
    assert "identity_installation_id" in table.c
