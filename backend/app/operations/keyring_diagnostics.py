"""Diagnostica locale dei keyring MFA e Audit senza esporre materiale segreto.

Eseguire in ambiente controllato: python -m app.operations.keyring_diagnostics
Il comando effettua solo test crittografici in memoria e non modifica database o keyring.
"""
from __future__ import annotations

import json
import os
from hashlib import sha256

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.security import audit_checkpoint
from app.security import mfa


def _raw_public_key(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def audit_keyring_check() -> dict:
    signing_ring = audit_checkpoint._load_keyring("MOSAIC_AUDIT_SIGNING_KEYRING")
    verify_ring = audit_checkpoint._load_keyring("MOSAIC_AUDIT_VERIFY_KEYRING")
    if (signing_ring is None) != (verify_ring is None):
        raise RuntimeError("Keyring di firma e verifica devono essere configurati insieme.")
    if signing_ring is not None and verify_ring is not None:
        if set(signing_ring) != set(verify_ring):
            raise RuntimeError("Gli ID dei keyring Ed25519 privato e pubblico non coincidono.")
        for key_id, private_bytes in signing_ring.items():
            private = Ed25519PrivateKey.from_private_bytes(private_bytes)
            if _raw_public_key(private) != verify_ring[key_id]:
                raise RuntimeError(f"La coppia Ed25519 non corrisponde per key ID {key_id}.")
    key_id = audit_checkpoint.active_signing_key_id()
    private = audit_checkpoint.load_signing_private_key(key_id)
    public = audit_checkpoint.load_verification_public_key(key_id)
    if _raw_public_key(private) != public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ):
        raise RuntimeError("La chiave Ed25519 attiva di firma e verifica non corrisponde.")
    challenge = sha256(b"MOSAIC audit keyring diagnostics v1").digest()
    signature = private.sign(challenge)
    public.verify(signature, challenge)
    return {
        "status": "ok",
        "active_key_id": key_id,
        "retained_key_ids": sorted(signing_ring) if signing_ring is not None else [key_id],
        "mode": "keyring" if signing_ring is not None else "legacy",
    }


def mfa_keyring_check() -> dict:
    loaded = mfa._load_keyring()
    active_key_id = loaded[0] if loaded is not None else "legacy"
    sample_secret = mfa.generate_totp_secret()
    associated_data = b"mosaic-keyring-diagnostics-v1"
    encoded_legacy_key = os.environ.get("MOSAIC_MFA_ENCRYPTION_KEY", "")
    ciphertext = mfa.encrypt_totp_secret(sample_secret, encoded_legacy_key, associated_data)
    recovered = mfa.decrypt_totp_secret(ciphertext, encoded_legacy_key, associated_data)
    if recovered != sample_secret:
        raise RuntimeError("Round-trip AES-GCM MFA non riuscito.")
    return {
        "status": "ok",
        "active_key_id": active_key_id,
        "retained_key_ids": sorted(loaded[1]) if loaded is not None else ["legacy"],
        "mode": "keyring" if loaded is not None else "legacy",
    }


def run_diagnostics() -> dict:
    results = {}
    errors = {}
    for name, check in (("audit", audit_keyring_check), ("mfa", mfa_keyring_check)):
        try:
            results[name] = check()
        except Exception as exc:
            # Non stampare eccezioni: potrebbero contenere configurazioni sensibili.
            errors[name] = type(exc).__name__
    return {
        "status": "ok" if not errors else "failed",
        "checks": results,
        "errors": errors,
        "secrets_exposed": False,
        "database_modified": False,
    }


def main() -> int:
    result = run_diagnostics()
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if result["status"] == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())
