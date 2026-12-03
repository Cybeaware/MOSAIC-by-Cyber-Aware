"""Genera una chiave Ed25519 per checkpoint audit.

Eseguire su una macchina amministrativa sicura. Copiare la chiave privata nel
secret manager e conservare la chiave pubblica separatamente. Non committare
l'output e non inserirlo in file .env versionati.
"""
from __future__ import annotations

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def main() -> None:
    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    print("MOSAIC_AUDIT_SIGNING_KEY=" + _b64url(private_raw))
    print("MOSAIC_AUDIT_VERIFY_KEY=" + _b64url(public_raw))
    print("ATTENZIONE: conserva la chiave privata esclusivamente in un secret manager.")
    print("La chiave pubblica può essere distribuita ai verificatori.")
    print("Non incollare queste chiavi in chat, ticket o repository.")


if __name__ == "__main__":
    main()
