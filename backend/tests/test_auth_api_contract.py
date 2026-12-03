import pytest
from pydantic import ValidationError

from app.api.v1.auth import LoginRequest
from app.db.base import Base


def test_login_requires_email_and_password():
    with pytest.raises(ValidationError):
        LoginRequest(email="not-an-email", password="anything")


def test_login_accepts_optional_six_digit_totp_only():
    payload = LoginRequest(email="analyst@mosaic-platform.com", password="StrongPassphrase123")
    assert payload.otp is None
    with pytest.raises(ValidationError):
        LoginRequest(email="analyst@mosaic-platform.com", password="StrongPassphrase123", otp="12345")


def test_user_sessions_persist_mfa_verification_state():
    table = Base.metadata.tables["identity.user_sessions"]
    assert table.c.mfa_verified.nullable is False
    assert table.c.mfa_verified.default.arg is False
