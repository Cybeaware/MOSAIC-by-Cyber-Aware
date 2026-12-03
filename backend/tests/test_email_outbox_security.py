"""Test di sicurezza per payload email Outbox cifrati e inviti SMTP."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import pytest
from app.security.email_delivery import EmailDeliveryError

from app.security.email_delivery import (
    decrypt_email_outbox_token,
    encrypt_email_outbox_token,
    send_organization_invitation_email,
)


def _key(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _configure_keyring(monkeypatch, keys: dict[str, bytes], active: str) -> None:
    monkeypatch.setenv(
        "MOSAIC_EMAIL_OUTBOX_KEYRING",
        json.dumps({key_id: _key(value) for key_id, value in keys.items()}),
    )
    monkeypatch.setenv("MOSAIC_EMAIL_OUTBOX_ACTIVE_KEY_ID", active)


def test_email_outbox_token_is_encrypted_and_bound_to_invitation(monkeypatch):
    _configure_keyring(monkeypatch, {"email-2026-01": b"A" * 32}, "email-2026-01")
    envelope = encrypt_email_outbox_token(
        token="sensitive-one-time-token",
        installation_id="00000000-0000-0000-0000-000000000001",
        invitation_id="00000000-0000-0000-0000-000000000002",
    )
    assert "sensitive-one-time-token" not in json.dumps(envelope)
    assert envelope["key_id"] == "email-2026-01"
    assert decrypt_email_outbox_token(
        envelope=envelope,
        installation_id="00000000-0000-0000-0000-000000000001",
        invitation_id="00000000-0000-0000-0000-000000000002",
    ) == "sensitive-one-time-token"
    with pytest.raises(EmailDeliveryError):
        decrypt_email_outbox_token(
            envelope=envelope,
            installation_id="00000000-0000-0000-0000-000000000099",
            invitation_id="00000000-0000-0000-0000-000000000002",
        )


def test_email_outbox_decrypts_historical_key_after_rotation(monkeypatch):
    old_key = b"O" * 32
    new_key = b"N" * 32
    _configure_keyring(monkeypatch, {"old": old_key}, "old")
    envelope = encrypt_email_outbox_token(
        token="rotation-test-token",
        installation_id="installation",
        invitation_id="invitation",
    )
    _configure_keyring(monkeypatch, {"old": old_key, "new": new_key}, "new")
    assert decrypt_email_outbox_token(
        envelope=envelope, installation_id="installation", invitation_id="invitation"
    ) == "rotation-test-token"
    fresh = encrypt_email_outbox_token(
        token="fresh-token", installation_id="installation", invitation_id="invitation"
    )
    assert fresh["key_id"] == "new"


def test_email_outbox_rejects_missing_historical_key(monkeypatch):
    _configure_keyring(monkeypatch, {"old": b"O" * 32}, "old")
    envelope = encrypt_email_outbox_token(
        token="rotation-test-token",
        installation_id="installation",
        invitation_id="invitation",
    )
    _configure_keyring(monkeypatch, {"new": b"N" * 32}, "new")
    with pytest.raises(Exception):
        decrypt_email_outbox_token(
            envelope=envelope, installation_id="installation", invitation_id="invitation"
        )


def test_organization_invitation_email_uses_fragment_and_role_label(monkeypatch):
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

    send_organization_invitation_email(
        recipient="analyst@example.test",
        display_name="Analyst",
        organization_name="Cyber Aware",
        role_code="operator",
        token="organization-invitation-secret",
        installation_id="installation-id",
        expires_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
    )
    body = sent[0].get_content()
    assert "https://mosaic.example.test/#mosaic_action=accept_organization_invitation" in body
    assert "token=organization-invitation-secret" in body
    assert "Operatore" in body
    assert "2030-01-01 00:00 UTC" in body
    assert "\\n" not in body
    assert "\n" in body


def test_account_action_email_token_uses_separate_aad_domain(monkeypatch):
    _configure_keyring(monkeypatch, {"email-2026-01": b"A" * 32}, "email-2026-01")
    envelope = encrypt_email_outbox_token(
        token="account-action-secret",
        installation_id="installation",
        invitation_id="email-action-id",
        purpose="account-action",
    )
    assert decrypt_email_outbox_token(
        envelope=envelope,
        installation_id="installation",
        invitation_id="email-action-id",
        purpose="account-action",
    ) == "account-action-secret"
    with pytest.raises(EmailDeliveryError):
        decrypt_email_outbox_token(
            envelope=envelope,
            installation_id="installation",
            invitation_id="email-action-id",
        )
