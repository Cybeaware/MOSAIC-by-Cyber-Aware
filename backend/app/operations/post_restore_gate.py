"""Fail-closed, read-only gate for deletion/legal-hold reconciliation after restore.

The external registry snapshot must be obtained from an independently protected
source. This command never deletes data or changes registry rows.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from uuid import UUID

from sqlalchemy import select

from app.db.session import tenant_session
from app.models import DeletionRegistryEntry, LegalHold


SNAPSHOT_FORMAT = "mosaic-deletion-registry-export-v1"
VALID_DELETION_STATUSES = {"pending", "held", "completed", "cancelled"}


def _load_snapshot(path: str) -> dict:
    source = Path(path).expanduser()
    if source.is_symlink():
        raise ValueError("Il file registro esterno non può essere un symlink.")
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != SNAPSHOT_FORMAT:
        raise ValueError("Formato export registro esterno non supportato.")
    UUID(data["installation_id"])
    exported_at = datetime.fromisoformat(data["exported_at"].replace("Z", "+00:00"))
    if exported_at.tzinfo is None:
        raise ValueError("exported_at deve includere il fuso orario.")
    if not isinstance(data.get("entries"), list) or not isinstance(data.get("active_legal_holds"), list):
        raise ValueError("Snapshot incompleto: entries e active_legal_holds devono essere array.")
    for item in data["entries"]:
        UUID(item["id"])
        UUID(item["target_id"])
        if item.get("scope_id"):
            UUID(item["scope_id"])
        if item.get("status") not in VALID_DELETION_STATUSES:
            raise ValueError("Stato cancellazione non valido nello snapshot.")
    for item in data["active_legal_holds"]:
        UUID(item["id"])
        UUID(item["scope_id"])
        if item.get("scope_type") not in {"investigation", "resource"}:
            raise ValueError("Scope legal hold non valido nello snapshot.")
    return data


def build_restore_gate_report(
    installation_id: UUID,
    restored_entries: list[dict],
    restored_holds: list[dict],
    external_snapshot: dict,
) -> dict:
    if external_snapshot.get("format") != SNAPSHOT_FORMAT:
        raise ValueError("Formato snapshot non supportato.")
    if UUID(external_snapshot["installation_id"]) != installation_id:
        raise ValueError("Installation ID dello snapshot diverso dal database ripristinato.")

    db_entries = {item["id"]: item for item in restored_entries}
    db_holds = {item["id"]: item for item in restored_holds}
    blockers = []
    external_entry_ids = set()

    for item in external_snapshot["entries"]:
        entry_id = str(UUID(item["id"]))
        external_entry_ids.add(entry_id)
        restored = db_entries.get(entry_id)
        if restored is None:
            blockers.append({
                "type": "deletion_entry_missing_after_restore",
                "registry_entry_id": entry_id,
                "external_status": item["status"],
            })
            continue
        identity_fields = ("target_type", "target_id", "scope_id")
        changed_identity = any(
            str(restored.get(field)) != (str(item.get(field)) if item.get(field) is not None else None)
            for field in identity_fields
        )
        if changed_identity:
            blockers.append({
                "type": "deletion_entry_identity_divergence",
                "registry_entry_id": entry_id,
            })
        if restored["status"] != item["status"]:
            blockers.append({
                "type": "deletion_entry_status_divergence",
                "registry_entry_id": entry_id,
                "external_status": item["status"],
                "restored_status": restored["status"],
            })

    for entry_id, restored in db_entries.items():
        if entry_id not in external_entry_ids:
            blockers.append({
                "type": "restored_deletion_entry_not_in_external_snapshot",
                "registry_entry_id": entry_id,
                "restored_status": restored["status"],
            })

    external_hold_ids = set()
    for item in external_snapshot["active_legal_holds"]:
        hold_id = str(UUID(item["id"]))
        external_hold_ids.add(hold_id)
        restored_hold = db_holds.get(hold_id)
        if restored_hold is None or restored_hold["status"] != "active":
            blockers.append({
                "type": "active_legal_hold_missing_after_restore",
                "legal_hold_id": hold_id,
            })
        elif (
            restored_hold["scope_type"] != item["scope_type"]
            or restored_hold["scope_id"] != str(UUID(item["scope_id"]))
        ):
            blockers.append({
                "type": "legal_hold_identity_divergence",
                "legal_hold_id": hold_id,
            })

    for hold_id, hold in db_holds.items():
        if hold["status"] == "active" and hold_id not in external_hold_ids:
            blockers.append({
                "type": "restored_active_hold_not_in_external_snapshot",
                "legal_hold_id": hold_id,
            })

    return {
        "format": "mosaic-post-restore-gate-report-v1",
        "installation_id": str(installation_id),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "blocked" if blockers else "review_required",
        "restore_allowed": False,
        "blockers": blockers,
        "counts": {
            "external_deletion_entries": len(external_snapshot["entries"]),
            "restored_deletion_entries": len(restored_entries),
            "external_active_legal_holds": len(external_snapshot["active_legal_holds"]),
            "restored_active_legal_holds": sum(1 for item in restored_holds if item["status"] == "active"),
        },
        "limitations": [
            "Un report senza divergenze non autorizza da solo il cutover: richiede approvazione umana e controlli applicativi/storage.",
            "Lo snapshot esterno deve provenire da un archivio indipendente, autenticato e protetto da modifiche; la firma non viene verificata da questo comando.",
            "Nessuna cancellazione fisica, modifica di stato o riapplicazione automatica viene eseguita.",
            "Le richieste di cancellazione non presenti nello snapshot esterno non possono essere rilevate.",
        ],
    }


def inspect_restored_installation(installation_id: UUID, snapshot: dict) -> dict:
    with tenant_session(installation_id) as db:
        entries = db.scalars(select(DeletionRegistryEntry).where(
            DeletionRegistryEntry.installation_id == installation_id
        )).all()
        holds = db.scalars(select(LegalHold).where(
            LegalHold.installation_id == installation_id
        )).all()
        restored_entries = [{
            "id": str(row.id), "target_type": row.target_type,
            "target_id": str(row.target_id),
            "scope_id": str(row.scope_id) if row.scope_id else None,
            "status": row.status,
        } for row in entries]
        restored_holds = [{
            "id": str(row.id), "scope_type": row.scope_type,
            "scope_id": str(row.scope_id), "status": row.status,
        } for row in holds]
    return build_restore_gate_report(installation_id, restored_entries, restored_holds, snapshot)


def main() -> int:
    parser = argparse.ArgumentParser(description="Gate read-only post-restore per cancellazioni e legal hold.")
    parser.add_argument("--installation-id", required=True, type=UUID)
    parser.add_argument("--external-registry", required=True, help="Export JSON custodito fuori dal backup ripristinato.")
    args = parser.parse_args()
    try:
        snapshot = _load_snapshot(args.external_registry)
        report = inspect_restored_installation(args.installation_id, snapshot)
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        return 2 if report["blockers"] else 3
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "error_type": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
