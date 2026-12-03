"""Esecuzione one-shot pianificabile del checkpoint audit per una singola installazione.

Configurare MOSAIC_AUDIT_INSTALLATION_ID e usare un URL DB con ruolo runtime
non-owner/NOBYPASSRLS. Pianificare il comando periodicamente (es. ogni minuto):
la funzione applica la soglia interna 5 minuti o 10.000 nuovi eventi.
"""
from __future__ import annotations

import json
import os
from uuid import UUID

from sqlalchemy import text

from app.db.session import SessionLocal
from app.security.audit_checkpoint_service import create_checkpoint_if_due


def run_once(installation_id: UUID | None = None) -> dict:
    if installation_id is None:
        raw = os.environ.get("MOSAIC_AUDIT_INSTALLATION_ID", "").strip()
        if not raw:
            raise RuntimeError("MOSAIC_AUDIT_INSTALLATION_ID non configurato.")
        try:
            installation_id = UUID(raw)
        except ValueError as exc:
            raise RuntimeError("MOSAIC_AUDIT_INSTALLATION_ID non è un UUID valido.") from exc

    with SessionLocal.begin() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :installation_id, true)"),
            {"installation_id": str(installation_id)},
        )
        item = create_checkpoint_if_due(db, installation_id)
        if item is None:
            return {
                "status": "not_due",
                "installation_id": str(installation_id),
                "reason": "No new events or time/event threshold not reached.",
            }
        result = {
            "status": "created",
            "installation_id": str(installation_id),
            "checkpoint_id": str(item.id),
            "sequence_number": item.sequence_number,
            "event_count": item.event_count,
            "merkle_root": item.merkle_root,
            "checkpoint_hash": item.checkpoint_hash,
            "external_anchor_status": "not_anchored",
        }
        return result


def main() -> None:
    result = run_once()
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
