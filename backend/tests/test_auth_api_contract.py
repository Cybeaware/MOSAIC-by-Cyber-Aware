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


from app.api.v1.auth import ChangePasswordRequest


def test_change_password_requires_current_and_policy_length():
    with pytest.raises(ValidationError):
        ChangePasswordRequest(current_password="old", new_password="short")
    payload = ChangePasswordRequest(
        current_password="old-password",
        new_password="new-strong-passphrase-2026",
    )
    assert payload.current_password == "old-password"


def test_change_password_rejects_oversized_values():
    with pytest.raises(ValidationError):
        ChangePasswordRequest(current_password="x" * 257, new_password="new-strong-passphrase-2026")
