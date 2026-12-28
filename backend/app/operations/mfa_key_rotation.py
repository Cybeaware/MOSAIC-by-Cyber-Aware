"""Rotazione MFA controllata, tenant-scoped e con audit append-only.

Dry-run predefinito. Per modificare i record è obbligatorio --apply.
Processa al massimo 1000 record per esecuzione e conserva intatti i record
non modificati in caso di errore (transazione unica).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select

from app.db.session import tenant_session
from app.models import SecurityAuditEvent, UserMfaMethod
from app.security.audit_chain import lock_installation_audit_chain
from app.security.mfa import _load_keyring, decrypt_totp_secret, encrypt_totp_secret


def _rotation_audit_body(event_id: UUID, installation_id: UUID, occurred_at: datetime, previous_hash: str | None) -> dict:
    """Usa esattamente il formato API legacy ricostruito dal verificatore audit."""
    return {
        "event_id": str(event_id),
        "installation_id": str(installation_id),
        "actor_type": "system",
        "actor_reference": "mfa-key-rotation",
        "action": "security.mfa_key_rotation",
        "result": "success",
        "reason": "Rotazione MFA completata per il batch richiesto.",
        "source": "api",
        "occurred_at": occurred_at.isoformat(),
        "previous_hash": previous_hash,
    }


def _event_hash(body: dict, previous_hash: str | None) -> str:
    payload = (previous_hash or "").encode("ascii") + json.dumps(
        body, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def rotate_batch(installation_id: UUID, *, apply: bool, limit: int = 250) -> dict:
    if limit < 1 or limit > 1000:
        raise ValueError("Il limite deve essere compreso tra 1 e 1000.")
    ring = _load_keyring()
    if ring is None:
        raise RuntimeError("Per la rotazione serve MOSAIC_MFA_KEYRING con una chiave attiva.")
    active_key_id, _ = ring
    legacy_key = os.environ.get("MOSAIC_MFA_ENCRYPTION_KEY", "")
    scanned = 0
    eligible = 0
    rotated = 0
    already_active = 0
    now = datetime.now(timezone.utc)

    with tenant_session(installation_id) as db:
        statement = (
            select(UserMfaMethod)
            .where(UserMfaMethod.identity_installation_id == installation_id)
            .order_by(UserMfaMethod.id)
            .with_for_update()
        )
        records = db.scalars(statement.execution_options(yield_per=100))
        for record in records:
            scanned += 1
            ciphertext = record.encrypted_secret
            key_id = None
            if ciphertext.startswith(b"MFK1") and len(ciphertext) >= 5:
                key_length = ciphertext[4]
                end = 5 + key_length
                if key_length > 0 and len(ciphertext) >= end + 28:
                    try:
                        key_id = ciphertext[5:end].decode("ascii")
                    except UnicodeDecodeError:
                        key_id = None
            if key_id == active_key_id:
                already_active += 1
                continue
            eligible += 1
            if eligible > limit:
                eligible -= 1
                break
            if not apply:
                continue
            aad = f"{installation_id}:{record.user_id}:totp".encode("utf-8")
            plaintext = decrypt_totp_secret(ciphertext, legacy_key, aad)
            replacement = encrypt_totp_secret(plaintext, legacy_key, aad)
            # Verifica indipendente prima di sostituire il ciphertext persistito.
            if decrypt_totp_secret(replacement, legacy_key, aad) != plaintext:
                raise RuntimeError("Verifica round-trip fallita; transazione annullata.")
            record.encrypted_secret = replacement
            rotated += 1

        if apply and rotated:
            lock_installation_audit_chain(db, installation_id)
            previous = db.scalar(
                select(SecurityAuditEvent)
                .where(SecurityAuditEvent.installation_id == installation_id)
                .order_by(SecurityAuditEvent.occurred_at.desc(), SecurityAuditEvent.id.desc())
                .limit(1)
                .with_for_update()
            )
            previous_hash = previous.event_hash if previous else None
            event_id = uuid4()
            body = _rotation_audit_body(event_id, installation_id, now, previous_hash)
            db.add(SecurityAuditEvent(
                id=event_id,
                installation_id=installation_id,
                actor_type="system",
                actor_reference="mfa-key-rotation",
                action="security.mfa_key_rotation",
                result="success",
                reason="Rotazione MFA completata per il batch richiesto.",
                source="api",
                occurred_at=now,
                previous_hash=previous_hash,
                event_hash=_event_hash(body, previous_hash),
                details={
                    "rotated_count": rotated,
                    "active_key_id": active_key_id,
                    "mode": "batch",
                },
            ))

    return {
        "installation_id": str(installation_id),
        "mode": "apply" if apply else "dry_run",
        "active_key_id": active_key_id,
        "scanned": scanned,
        "eligible_for_rotation": eligible,
        "already_using_active_key": already_active,
        "rotated": rotated,
        "database_modified": bool(apply and rotated),
        "secrets_exposed": False,
        "note": "Eseguire più batch fino a scanned=0 o eligible_for_rotation=0; mantenere tutte le chiavi storiche necessarie ai backup e alle copie di ripristino.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Rotazione controllata dei segreti MFA.")
    parser.add_argument("--installation-id", required=True, type=UUID)
    parser.add_argument("--limit", type=int, default=250)
    parser.add_argument("--apply", action="store_true", help="Applica la rotazione; senza questo flag esegue solo dry-run.")
    args = parser.parse_args()
    result = rotate_batch(args.installation_id, apply=args.apply, limit=args.limit)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
