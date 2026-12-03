"""Utility TOTP AES-256-GCM, key-id versioning e protezione dal replay.

MOSAIC_MFA_KEYRING è un JSON {key_id: base64url_32_bytes}; 
MOSAIC_MFA_ACTIVE_KEY_ID seleziona la chiave usata per nuove cifrature.
I ciphertext legacy (nonce || ciphertext) restano decifrabili con la chiave
MOSAIC_MFA_ENCRYPTION_KEY durante la migrazione. KMS/HSM non è implementato.
"""
from __future__ import annotations

from base64 import urlsafe_b64decode
from datetime import datetime, timezone
import hmac
import json
import os

import pyotp
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSIONED_MAGIC = b"MFK1"
_MAX_KEY_ID_BYTES = 64


def _decode_key(encoded: str, *, setting: str) -> bytes:
    try:
        raw = urlsafe_b64decode(encoded.encode("ascii") + b"=" * (-len(encoded) % 4))
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError(f"{setting} contiene una chiave Base64 URL-safe non valida.") from exc
    if len(raw) != 32:
        raise RuntimeError(f"{setting} deve rappresentare esattamente 32 byte AES-256.")
    return raw


def _load_keyring() -> tuple[str, dict[str, bytes]] | None:
    raw_ring = os.environ.get("MOSAIC_MFA_KEYRING", "").strip()
    if not raw_ring:
        return None
    try:
        encoded_ring = json.loads(raw_ring)
    except json.JSONDecodeError as exc:
        raise RuntimeError("MOSAIC_MFA_KEYRING deve essere un oggetto JSON valido.") from exc
    if not isinstance(encoded_ring, dict) or not encoded_ring:
        raise RuntimeError("MOSAIC_MFA_KEYRING deve contenere almeno una chiave identificata.")
    keys: dict[str, bytes] = {}
    for key_id, encoded in encoded_ring.items():
        if (
            not isinstance(key_id, str)
            or not key_id
            or len(key_id.encode("utf-8")) > _MAX_KEY_ID_BYTES
            or not key_id.isascii()
            or not isinstance(encoded, str)
        ):
            raise RuntimeError("MOSAIC_MFA_KEYRING contiene un key ID o valore non valido.")
        keys[key_id] = _decode_key(encoded, setting=f"MOSAIC_MFA_KEYRING[{key_id}]")
    active = os.environ.get("MOSAIC_MFA_ACTIVE_KEY_ID", "").strip()
    if not active or active not in keys:
        raise RuntimeError("MOSAIC_MFA_ACTIVE_KEY_ID deve identificare una chiave presente nel keyring.")
    return active, keys


def _legacy_key(encoded_key: str) -> bytes:
    if not encoded_key:
        raise RuntimeError("MOSAIC_MFA_ENCRYPTION_KEY non configurata.")
    return _decode_key(encoded_key, setting="MOSAIC_MFA_ENCRYPTION_KEY")


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def encrypt_totp_secret(secret: str, encoded_key: str, associated_data: bytes) -> bytes:
    ring = _load_keyring()
    if ring is None:
        key = _legacy_key(encoded_key)
        nonce = os.urandom(12)
        return nonce + AESGCM(key).encrypt(nonce, secret.encode("ascii"), associated_data)

    active_key_id, keys = ring
    key_id = active_key_id.encode("ascii")
    nonce = os.urandom(12)
    ciphertext = AESGCM(keys[active_key_id]).encrypt(nonce, secret.encode("ascii"), associated_data)
    return _VERSIONED_MAGIC + bytes([len(key_id)]) + key_id + nonce + ciphertext


def decrypt_totp_secret(ciphertext: bytes, encoded_key: str, associated_data: bytes) -> str:
    try:
        if ciphertext.startswith(_VERSIONED_MAGIC):
            if len(ciphertext) < 4 + 1 + 1 + 12 + 16:
                raise RuntimeError("Ciphertext MFA versionato non valido.")
            key_id_length = ciphertext[4]
            if key_id_length < 1 or key_id_length > _MAX_KEY_ID_BYTES:
                raise RuntimeError("Key ID MFA non valido.")
            key_id_end = 5 + key_id_length
            if len(ciphertext) < key_id_end + 12 + 16:
                raise RuntimeError("Ciphertext MFA versionato troncato.")
            try:
                key_id = ciphertext[5:key_id_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise RuntimeError("Key ID MFA non valido.") from exc
            ring = _load_keyring()
            if ring is None or key_id not in ring[1]:
                raise RuntimeError("Chiave MFA storica non disponibile; decifratura bloccata.")
            nonce = ciphertext[key_id_end:key_id_end + 12]
            encrypted = ciphertext[key_id_end + 12:]
            plaintext = AESGCM(ring[1][key_id]).decrypt(nonce, encrypted, associated_data)
        else:
            if len(ciphertext) < 12 + 16:
                raise RuntimeError("Ciphertext MFA legacy non valido.")
            plaintext = AESGCM(_legacy_key(encoded_key)).decrypt(
                ciphertext[:12], ciphertext[12:], associated_data
            )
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
