from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.operations.keyring_diagnostics import run_diagnostics


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_keyring_diagnostics_validates_matching_audit_and_mfa_keyrings(monkeypatch):
    old = Ed25519PrivateKey.generate()
    active = Ed25519PrivateKey.generate()

    def private_bytes(key):
        return key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_bytes(key):
        return key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    signing = {"old": _encode(private_bytes(old)), "active": _encode(private_bytes(active))}
    verify = {"old": _encode(public_bytes(old)), "active": _encode(public_bytes(active))}
    monkeypatch.setenv("MOSAIC_AUDIT_SIGNING_KEYRING", json.dumps(signing))
    monkeypatch.setenv("MOSAIC_AUDIT_VERIFY_KEYRING", json.dumps(verify))
    monkeypatch.setenv("MOSAIC_AUDIT_ACTIVE_KEY_ID", "active")
    monkeypatch.setenv("MOSAIC_MFA_KEYRING", json.dumps({"old": _encode(b"o" * 32), "active": _encode(b"a" * 32)}))
    monkeypatch.setenv("MOSAIC_MFA_ACTIVE_KEY_ID", "active")
    monkeypatch.delenv("MOSAIC_AUDIT_SIGNING_KEY", raising=False)
    monkeypatch.delenv("MOSAIC_AUDIT_VERIFY_KEY", raising=False)
    monkeypatch.delenv("MOSAIC_MFA_ENCRYPTION_KEY", raising=False)

    result = run_diagnostics()
    assert result["status"] == "ok"
    assert result["checks"]["audit"]["active_key_id"] == "active"
    assert result["checks"]["mfa"]["active_key_id"] == "active"
    assert result["secrets_exposed"] is False
    assert result["database_modified"] is False


def test_keyring_diagnostics_fails_when_audit_key_pair_mismatches(monkeypatch):
    signer = Ed25519PrivateKey.generate()
    wrong = Ed25519PrivateKey.generate()
    signer_raw = signer.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    wrong_public = wrong.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setenv("MOSAIC_AUDIT_SIGNING_KEYRING", json.dumps({"active": _encode(signer_raw)}))
    monkeypatch.setenv("MOSAIC_AUDIT_VERIFY_KEYRING", json.dumps({"active": _encode(wrong_public)}))
    monkeypatch.setenv("MOSAIC_AUDIT_ACTIVE_KEY_ID", "active")
    monkeypatch.setenv("MOSAIC_MFA_ENCRYPTION_KEY", _encode(b"m" * 32))
    monkeypatch.delenv("MOSAIC_MFA_KEYRING", raising=False)
    monkeypatch.delenv("MOSAIC_MFA_ACTIVE_KEY_ID", raising=False)

    result = run_diagnostics()
    assert result["status"] == "failed"
    assert result["errors"]["audit"] == "RuntimeError"
    assert result["checks"]["mfa"]["status"] == "ok"
