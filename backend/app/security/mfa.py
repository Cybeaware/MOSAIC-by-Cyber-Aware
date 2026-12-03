"""Utility TOTP con segreto cifrato e protezione dal replay."""
from __future__ import annotations

from datetime import datetime, timezone
import hmac

import pyotp
from cryptography.fernet import Fernet, InvalidToken


def _fernet(key: str) -> Fernet:
    if not key:
        raise RuntimeError("MOSAIC_MFA_FERNET_KEY non configurata.")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError("MOSAIC_MFA_FERNET_KEY non è una chiave Fernet valida.") from exc


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def encrypt_totp_secret(secret: str, key: str) -> bytes:
    return _fernet(key).encrypt(secret.encode("ascii"))


def decrypt_totp_secret(ciphertext: bytes, key: str) -> str:
    try:
        return _fernet(key).decrypt(ciphertext).decode("ascii")
    except (InvalidToken, UnicodeDecodeError) as exc:
        raise RuntimeError("Impossibile decifrare il segreto MFA.") from exc


def verify_totp_once(
    secret: str,
    code: str,
    last_used_counter: int | None,
    now: datetime | None = None,
    window: int = 1,
) -> int | None:
    """Restituisce il time-step valido solo se non è già stato utilizzato."""
    if len(code) != 6 or not code.isdigit():
        return None
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("Il timestamp TOTP deve includere il fuso orario.")
    totp = pyotp.TOTP(secret)
    center = totp.timecode(current)
    for offset in range(-window, window + 1):
        counter = center + offset
        if counter < 0 or (last_used_counter is not None and counter <= last_used_counter):
            continue
        expected = totp.generate_otp(counter)
        if hmac.compare_digest(expected, code):
            return counter
    return None
