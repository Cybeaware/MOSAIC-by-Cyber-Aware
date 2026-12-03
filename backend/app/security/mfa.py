"""Utility TOTP con segreto cifrato AES-256-GCM e protezione dal replay.

La chiave è fornita dall'ambiente/secret manager e non dal database.
L'integrazione con KMS/HSM e la rotazione sono ancora da completare/validare.
"""
from __future__ import annotations

from base64 import urlsafe_b64decode
from datetime import datetime, timezone
import hmac
import os

import pyotp
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _key(encoded_key: str) -> bytes:
    if not encoded_key:
        raise RuntimeError("MOSAIC_MFA_ENCRYPTION_KEY non configurata.")
    try:
        key = urlsafe_b64decode(encoded_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError("MOSAIC_MFA_ENCRYPTION_KEY non è Base64 URL-safe valida.") from exc
    if len(key) != 32:
        raise RuntimeError("MOSAIC_MFA_ENCRYPTION_KEY deve rappresentare esattamente 32 byte.")
    return key


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def encrypt_totp_secret(secret: str, encoded_key: str, associated_data: bytes) -> bytes:
    nonce = os.urandom(12)
    ciphertext = AESGCM(_key(encoded_key)).encrypt(nonce, secret.encode("ascii"), associated_data)
    return nonce + ciphertext


def decrypt_totp_secret(ciphertext: bytes, encoded_key: str, associated_data: bytes) -> str:
    if len(ciphertext) < 12 + 16:
        raise RuntimeError("Ciphertext MFA non valido.")
    try:
        plaintext = AESGCM(_key(encoded_key)).decrypt(ciphertext[:12], ciphertext[12:], associated_data)
        return plaintext.decode("ascii")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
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
