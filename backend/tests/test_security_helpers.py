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
    key = "a0QxODJYMWU5YzFhM1Z5R2d4R3lKc2d5c1U4c1B0aHdVV2lXQ1VtYz0="
    # Genera una chiave Fernet valida indipendente dall'ambiente.
    from cryptography.fernet import Fernet
    key = Fernet.generate_key().decode("ascii")
    secret = generate_totp_secret()
    encrypted = encrypt_totp_secret(secret, key)
    assert secret.encode("ascii") not in encrypted
    assert decrypt_totp_secret(encrypted, key) == secret


def test_totp_verification_rejects_replayed_counter():
    secret = generate_totp_secret()
    now = datetime.now(timezone.utc)
    totp = pyotp.TOTP(secret)
    code = totp.now()
    accepted_counter = verify_totp_once(secret, code, None, now=now)
    assert accepted_counter is not None
    assert verify_totp_once(secret, code, accepted_counter, now=now) is None
