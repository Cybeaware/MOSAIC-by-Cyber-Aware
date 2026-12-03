import os
from base64 import urlsafe_b64encode
from datetime import datetime, timezone

import pyotp
import pytest

from app.security.mfa import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    verify_totp_once,
)
from app.security.passwords import hash_password, validate_password_policy, verify_password
from app.security.tokens import create_session_token, hash_session_token


def test_passwords_use_argon2id_and_verify_correctly():
    password = "Correct-Horse-Battery-42!"
    encoded = hash_password(password)
    assert encoded.startswith("$argon2id$")
    assert verify_password(password, encoded)
    assert not verify_password("not-the-password", encoded)


def test_password_policy_rejects_short_and_excessive_values():
    with pytest.raises(ValueError):
        validate_password_policy("short")
    with pytest.raises(ValueError):
        validate_password_policy("x" * 257)


def test_session_token_is_opaque_and_only_digest_is_stored():
    token = create_session_token()
    digest = hash_session_token(token)
    assert len(token) >= 40
    assert len(digest) == 64
    assert token not in digest
    assert hash_session_token(token) == digest


def test_totp_secret_is_encrypted_and_recoverable():
    key = urlsafe_b64encode(os.urandom(32)).decode("ascii")
    secret = generate_totp_secret()
    aad = b"installation:user"
    encrypted = encrypt_totp_secret(secret, key, aad)
    assert secret.encode("ascii") not in encrypted
    assert decrypt_totp_secret(encrypted, key, aad) == secret
    with pytest.raises(RuntimeError):
        decrypt_totp_secret(encrypted, key, b"another-user")


def test_totp_verification_rejects_replayed_counter():
    secret = generate_totp_secret()
    now = datetime.now(timezone.utc)
    totp = pyotp.TOTP(secret)
    code = totp.at(now)
    accepted_counter = verify_totp_once(secret, code, None, now=now)
    assert accepted_counter is not None
    assert verify_totp_once(secret, code, accepted_counter, now=now) is None


def test_totp_keyring_writes_active_key_id_and_reads_historical_key(monkeypatch):
    import json
    from base64 import urlsafe_b64encode

    old_key = urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    new_key = urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    monkeypatch.setenv("MOSAIC_MFA_KEYRING", json.dumps({"v1": old_key, "v2": new_key}))
    monkeypatch.setenv("MOSAIC_MFA_ACTIVE_KEY_ID", "v1")
    aad = b"installation:user:totp"
    secret = generate_totp_secret()
    old_ciphertext = encrypt_totp_secret(secret, "", aad)
    assert old_ciphertext.startswith(b"MFK1")

    monkeypatch.setenv("MOSAIC_MFA_ACTIVE_KEY_ID", "v2")
    assert decrypt_totp_secret(old_ciphertext, "", aad) == secret
    new_ciphertext = encrypt_totp_secret(secret, "", aad)
    assert decrypt_totp_secret(new_ciphertext, "", aad) == secret
    assert old_ciphertext != new_ciphertext


def test_totp_keyring_unknown_historical_key_fails_closed(monkeypatch):
    import json
    from base64 import urlsafe_b64encode

    first = urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    second = urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    monkeypatch.setenv("MOSAIC_MFA_KEYRING", json.dumps({"v1": first}))
    monkeypatch.setenv("MOSAIC_MFA_ACTIVE_KEY_ID", "v1")
    ciphertext = encrypt_totp_secret(generate_totp_secret(), "", b"aad")
    monkeypatch.setenv("MOSAIC_MFA_KEYRING", json.dumps({"v2": second}))
    monkeypatch.setenv("MOSAIC_MFA_ACTIVE_KEY_ID", "v2")
    with pytest.raises(RuntimeError, match="storica non disponibile"):
        decrypt_totp_secret(ciphertext, "", b"aad")


def test_totp_keyring_requires_active_key_present(monkeypatch):
    import json
    from base64 import urlsafe_b64encode

    key = urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    monkeypatch.setenv("MOSAIC_MFA_KEYRING", json.dumps({"v1": key}))
    monkeypatch.setenv("MOSAIC_MFA_ACTIVE_KEY_ID", "missing")
    with pytest.raises(RuntimeError, match="deve identificare"):
        encrypt_totp_secret(generate_totp_secret(), "", b"aad")
