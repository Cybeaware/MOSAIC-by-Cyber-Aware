from base64 import urlsafe_b64encode
from datetime import datetime, timezone

import pyotp

from app.security.mfa import decrypt_totp_secret, encrypt_totp_secret, verify_totp_once


def test_totp_secret_round_trip_uses_versioned_keyring(monkeypatch):
    key = urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    monkeypatch.setenv("MOSAIC_MFA_KEYRING", '{"key-2026": "' + key + '"}')
    monkeypatch.setenv("MOSAIC_MFA_ACTIVE_KEY_ID", "key-2026")
    secret = pyotp.random_base32()
    aad = b"installation:user:totp"
    encrypted = encrypt_totp_secret(secret, "", aad)
    assert encrypted.startswith(b"MFK1")
    assert decrypt_totp_secret(encrypted, "", aad) == secret


def test_totp_verification_rejects_replayed_counter():
    secret = pyotp.random_base32()
    now = datetime(2026, 12, 3, 21, 0, tzinfo=timezone.utc)
    totp = pyotp.TOTP(secret)
    code = totp.now()
    counter = verify_totp_once(secret, code, None, now=now)
    # Usa il codice relativo allo stesso istante esplicitamente, evitando il clock reale.
    code = totp.generate_otp(totp.timecode(now))
    counter = verify_totp_once(secret, code, None, now=now)
    assert counter is not None
    assert verify_totp_once(secret, code, counter, now=now) is None
