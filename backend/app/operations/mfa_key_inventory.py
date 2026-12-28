"""Inventario read-only dei ciphertext MFA per preparare la rotazione.

Richiede un installation ID esplicito e usa tenant_session/RLS.
Non decifra, modifica o stampa mai i segreti MFA.
Eseguire da backend: python -m app.operations.mfa_key_inventory --installation-id <UUID>
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from uuid import UUID

from sqlalchemy import select

from app.db.session import tenant_session
from app.models import UserMfaMethod

_MAGIC = b"MFK1"
_MAX_KEY_ID_BYTES = 64


def classify_ciphertext(ciphertext: bytes) -> tuple[str, str | None]:
    """Restituisce (categoria, key_id) senza tentare la decifratura."""
    if not isinstance(ciphertext, bytes) or not ciphertext:
        return "malformed", None
    if not ciphertext.startswith(_MAGIC):
        return ("legacy", None) if len(ciphertext) >= 28 else ("malformed", None)
    if len(ciphertext) < 4 + 1 + 1 + 12 + 16:
        return "malformed", None
    key_id_length = ciphertext[4]
    if key_id_length < 1 or key_id_length > _MAX_KEY_ID_BYTES:
        return "malformed", None
    end = 5 + key_id_length
    if len(ciphertext) < end + 12 + 16:
        return "malformed", None
    try:
        key_id = ciphertext[5:end].decode("ascii")
    except UnicodeDecodeError:
        return "malformed", None
    if not key_id:
        return "malformed", None
    return "versioned", key_id


def inventory(installation_id: UUID) -> dict:
    by_key: Counter[str] = Counter()
    legacy = 0
    malformed = 0
    total = 0

    with tenant_session(installation_id) as db:
        rows = db.scalars(
            select(UserMfaMethod.encrypted_secret)
            .where(UserMfaMethod.identity_installation_id == installation_id)
        )
        for ciphertext in rows:
            total += 1
            category, key_id = classify_ciphertext(ciphertext)
            if category == "versioned" and key_id is not None:
                by_key[key_id] += 1
            elif category == "legacy":
                legacy += 1
            else:
                malformed += 1

    return {
        "installation_id": str(installation_id),
        "total_mfa_records": total,
        "versioned_records_by_key_id": dict(sorted(by_key.items())),
        "legacy_records": legacy,
        "malformed_records": malformed,
        "database_modified": False,
        "secrets_readable_or_exposed": False,
        "rotation_ready": malformed == 0,
        "note": "La presenza di record legacy richiede la chiave legacy; ogni key ID versionato richiede la relativa chiave storica.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Inventario read-only delle chiavi MFA MOSAIC.")
    parser.add_argument("--installation-id", required=True, type=UUID)
    args = parser.parse_args()
    result = inventory(args.installation_id)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if result["rotation_ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
