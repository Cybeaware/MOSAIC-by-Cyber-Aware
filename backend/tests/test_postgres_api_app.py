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


def test_email_delivery_configuration_fails_closed_without_provider(monkeypatch):
    import pytest
    from app.security.email_delivery import EmailDeliveryError, validate_email_delivery_configuration

    for name in (
        "MOSAIC_EMAIL_SMTP_HOST",
        "MOSAIC_EMAIL_SMTP_USERNAME",
        "MOSAIC_EMAIL_SMTP_PASSWORD",
        "MOSAIC_EMAIL_FROM",
        "MOSAIC_PUBLIC_APP_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(EmailDeliveryError):
        validate_email_delivery_configuration()


def test_email_delivery_rejects_non_https_public_url_outside_localhost(monkeypatch):
    import pytest
    from app.security.email_delivery import EmailDeliveryError, validate_email_delivery_configuration

    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_PORT", "587")
    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_USERNAME", "mosaic")
    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_PASSWORD", "test-secret")
    monkeypatch.setenv("MOSAIC_EMAIL_FROM", "noreply@example.test")
    monkeypatch.setenv("MOSAIC_PUBLIC_APP_URL", "http://mosaic.example.test")
    with pytest.raises(EmailDeliveryError):
        validate_email_delivery_configuration()


def test_account_email_uses_fragment_for_secret_token(monkeypatch):
    from app.security.email_delivery import send_account_action_email

    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            assert host == "smtp.example.test"
            assert port == 587
            assert timeout == 10

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            return None

        def starttls(self, context):
            assert context is not None

        def login(self, username, password):
            assert username == "mosaic"
            assert password == "smtp-test-secret"

        def send_message(self, message):
            sent.append(message)

    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_PORT", "587")
    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_USERNAME", "mosaic")
    monkeypatch.setenv("MOSAIC_EMAIL_SMTP_PASSWORD", "smtp-test-secret")
    monkeypatch.setenv("MOSAIC_EMAIL_FROM", "noreply@example.test")
    monkeypatch.setenv("MOSAIC_PUBLIC_APP_URL", "https://mosaic.example.test")
    monkeypatch.setattr("smtplib.SMTP", FakeSMTP)

    send_account_action_email(
        recipient="analyst@mosaic-platform.com",
        display_name="Analyst",
        token="one-time-token",
        installation_id="00000000-0000-0000-0000-000000000001",
        purpose="email_verification",
    )
    body = sent[0].get_content()
    assert "https://mosaic.example.test/#mosaic_action=verify_email" in body
    assert "token=one-time-token" in body
