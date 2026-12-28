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
import subprocess
from uuid import UUID

from sqlalchemy import select, text

from app.db.session import tenant_session
from app.models import DeletionRegistryEntry, Installation, LegalHold


SNAPSHOT_FORMAT = "mosaic-deletion-registry-export-v1"
VALID_DELETION_STATUSES = {"pending", "held", "completed", "cancelled"}
MAX_EXTERNAL_REGISTRY_BYTES = 10 * 1024 * 1024


def _validate_unique_records(items: object, label: str) -> list[dict]:
    if not isinstance(items, list):
        raise ValueError(f"{label} deve essere un array.")
    normalized = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError(f"Ogni record in {label} deve essere un oggetto.")
        try:
            record_id = str(UUID(item["id"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"ID non valido in {label}.") from exc
        if record_id in seen:
            raise ValueError(f"ID duplicato in {label}: {record_id}.")
        seen.add(record_id)
        normalized.append({**item, "id": record_id})
    return normalized


def _validate_snapshot_data(data: object) -> dict:
    if not isinstance(data, dict) or data.get("format") != SNAPSHOT_FORMAT:
        raise ValueError("Formato export registro esterno non supportato.")
    try:
        installation_id = str(UUID(data["installation_id"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Installation ID snapshot non valido.") from exc
    raw_exported_at = data.get("exported_at")
    if not isinstance(raw_exported_at, str):
        raise ValueError("exported_at deve essere una stringa ISO 8601.")
    try:
        exported_at = datetime.fromisoformat(raw_exported_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("exported_at deve essere un timestamp ISO 8601 valido.") from exc
    if exported_at.tzinfo is None:
        raise ValueError("exported_at deve includere il fuso orario.")

    entries = _validate_unique_records(data.get("entries"), "entries")
    holds = _validate_unique_records(data.get("active_legal_holds"), "active_legal_holds")
    for item in entries:
        try:
            item["target_id"] = str(UUID(item["target_id"]))
            item["scope_id"] = str(UUID(item["scope_id"])) if item.get("scope_id") is not None else None
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Target o scope non valido nello snapshot.") from exc
        if item.get("status") not in VALID_DELETION_STATUSES:
            raise ValueError("Stato cancellazione non valido nello snapshot.")
        if not isinstance(item.get("target_type"), str) or not item["target_type"].strip():
            raise ValueError("Tipo target non valido nello snapshot.")
    for item in holds:
        try:
            item["scope_id"] = str(UUID(item["scope_id"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Scope legal hold non valido nello snapshot.") from exc
        if item.get("scope_type") not in {"investigation", "resource"}:
            raise ValueError("Scope legal hold non valido nello snapshot.")
    return {
        **data,
        "installation_id": installation_id,
        "entries": entries,
        "active_legal_holds": holds,
    }


def _load_snapshot(path: str) -> dict:
    source = Path(path).expanduser()
    if source.is_symlink():
        raise ValueError("Il file registro esterno non può essere un symlink.")
    if not source.is_file():
        raise ValueError("Il percorso del registro esterno deve essere un file regolare.")
    if source.stat().st_size > MAX_EXTERNAL_REGISTRY_BYTES:
        raise ValueError("Lo snapshot del registro esterno supera il limite di 10 MiB.")
    data = json.loads(source.read_text(encoding="utf-8"))
    return _validate_snapshot_data(data)


def build_restore_gate_report(
    installation_id: UUID,
    restored_entries: list[dict],
    restored_holds: list[dict],
    external_snapshot: dict,
) -> dict:
    external_snapshot = _validate_snapshot_data(external_snapshot)
    if UUID(external_snapshot["installation_id"]) != installation_id:
        raise ValueError("Installation ID dello snapshot diverso dal database ripristinato.")

    restored_entries = _validate_unique_records(restored_entries, "record ripristinati")
    restored_holds = _validate_unique_records(restored_holds, "legal hold ripristinati")
    for item in restored_entries:
        try:
            item["target_id"] = str(UUID(item["target_id"]))
            item["scope_id"] = str(UUID(item["scope_id"])) if item.get("scope_id") is not None else None
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Target o scope non valido nei record ripristinati.") from exc
        if item.get("status") not in VALID_DELETION_STATUSES:
            raise ValueError("Stato cancellazione non valido nei record ripristinati.")
        if not isinstance(item.get("target_type"), str) or not item["target_type"].strip():
            raise ValueError("Tipo target non valido nei record ripristinati.")
    for item in restored_holds:
        try:
            item["scope_id"] = str(UUID(item["scope_id"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Scope legal hold non valido nei record ripristinati.") from exc
        if item.get("scope_type") not in {"investigation", "resource"}:
            raise ValueError("Scope legal hold non valido nei record ripristinati.")
        if item.get("status") not in {"active", "released"}:
            raise ValueError("Stato legal hold non valido nei record ripristinati.")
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
        # Gli UUID sono già stati validati e canonicalizzati nei due insiemi:
        # il confronto non deve dipendere da maiuscole/minuscole.
        changed_identity = any(
            (str(restored.get(field)).lower() if restored.get(field) is not None else None)
            != (str(item.get(field)).lower() if item.get(field) is not None else None)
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


def compare_schema_revisions(expected_heads: list[str], database_revisions: list[str]) -> dict:
    """Require the restored DB Alembic revision set to equal this code's heads."""
    if not isinstance(expected_heads, list) or not expected_heads or any(
        not isinstance(item, str) or not item.strip() for item in expected_heads
    ):
        raise ValueError("Head Alembic attese non valide.")
    if not isinstance(database_revisions, list) or any(
        not isinstance(item, str) or not item.strip() for item in database_revisions
    ):
        raise ValueError("Revisioni Alembic database non valide.")
    if len(set(expected_heads)) != len(expected_heads):
        raise ValueError("Head Alembic attese duplicate.")
    if len(set(database_revisions)) != len(database_revisions):
        raise ValueError("Revisioni Alembic database duplicate.")
    expected = sorted(expected_heads)
    actual = sorted(database_revisions)
    return {
        "status": "ok" if actual == expected else "mismatch",
        "expected_heads": expected,
        "database_revisions": actual,
        "missing_heads": sorted(set(expected) - set(actual)),
        "unexpected_revisions": sorted(set(actual) - set(expected)),
    }


def attach_backup_verification(report: dict, backup_report: dict) -> dict:
    """Require the verified backup manifest to belong to this installation."""
    valid = (
        isinstance(backup_report, dict)
        and backup_report.get("status") == "verified"
        and backup_report.get("installation_id") == report.get("installation_id")
        and backup_report.get("size_matches") is True
        and backup_report.get("hash_matches") is True
        and backup_report.get("archive_valid") is True
    )
    report["backup_verification"] = backup_report if isinstance(backup_report, dict) else {
        "status": "invalid"
    }
    if not valid:
        report["blockers"].append({
            "type": "backup_artifact_not_verified",
            "backup_status": backup_report.get("status") if isinstance(backup_report, dict) else "invalid",
        })
        report["status"] = "blocked"
    return report


def attach_installation_identity_check(report: dict, installation_record_found: bool) -> dict:
    """Require the restored database to contain the requested installation row."""
    if installation_record_found is not True:
        report["blockers"].append({
            "type": "installation_identity_not_verified",
        })
        report["status"] = "blocked"
    report["installation_identity"] = {
        "status": "verified" if installation_record_found is True else "missing_or_unverified",
        "record_found": installation_record_found is True,
    }
    return report


def attach_schema_revision_check(report: dict, schema_report: dict) -> dict:
    if not isinstance(schema_report, dict) or schema_report.get("status") != "ok":
        report["blockers"].append({
            "type": "database_schema_revision_not_verified",
            "schema_status": schema_report.get("status") if isinstance(schema_report, dict) else "invalid",
        })
        report["status"] = "blocked"
    report["schema_revisions"] = schema_report
    return report


def attach_storage_reconciliation(report: dict, storage_report: dict) -> dict:
    """Merge a read-only storage inventory into the restore gate, failing closed."""
    if not isinstance(storage_report, dict):
        raise ValueError("Report riconciliazione storage non valido.")
    if storage_report.get("installation_id") != report["installation_id"]:
        raise ValueError("Installation ID riconciliazione storage non corrispondente.")
    if storage_report.get("read_only") is not True:
        raise ValueError("La riconciliazione storage deve essere esplicitamente read-only.")
    providers = storage_report.get("providers")
    if not isinstance(providers, list):
        raise ValueError("Inventario provider storage non valido.")

    storage_blockers = []
    for provider in providers:
        if not isinstance(provider, dict) or provider.get("status") != "ok":
            storage_blockers.append({
                "type": "storage_provider_not_verified",
                "backend": provider.get("backend") if isinstance(provider, dict) else None,
                "provider_status": provider.get("status") if isinstance(provider, dict) else "invalid",
            })
    if storage_report.get("status") != "ok" or storage_blockers:
        if not storage_blockers:
            storage_blockers.append({"type": "storage_reconciliation_not_clean"})
        report["blockers"].extend(storage_blockers)
        report["status"] = "blocked"
    report["storage_reconciliation"] = storage_report
    report["counts"]["storage_providers"] = len(providers)
    report["counts"]["storage_providers_verified"] = sum(
        1 for provider in providers
        if isinstance(provider, dict) and provider.get("status") == "ok"
    )
    report["limitations"].append(
        "La riconciliazione storage è read-only e confronta solo le versioni visibili ai provider e i riferimenti registrati; non prova completezza storica o autenticità."
    )
    return report


def inspect_restored_installation(installation_id: UUID, snapshot: dict) -> dict:
    with tenant_session(installation_id) as db:
        # The WHERE clause scopes the lookup to the requested UUID.  Test
        # existence rather than comparing driver-returned UUID representations:
        # some PostgreSQL adapters may expose UUID values in different wrappers.
        installation_record_found = db.scalar(
            select(Installation.id).where(Installation.id == installation_id)
        ) is not None
        entries = db.scalars(select(DeletionRegistryEntry).where(
            DeletionRegistryEntry.installation_id == installation_id
        )).all()
        holds = db.scalars(select(LegalHold).where(
            LegalHold.installation_id == installation_id
        )).all()
        try:
            from alembic.script import ScriptDirectory

            migration_dir = Path(__file__).resolve().parents[2] / "alembic"
            expected_heads = ScriptDirectory(str(migration_dir)).get_heads()
            database_revisions = list(db.execute(
                text("SELECT version_num FROM alembic_version ORDER BY version_num")
            ).scalars())
            schema_report = compare_schema_revisions(expected_heads, database_revisions)
        except Exception as exc:
            schema_report = {
                "status": "error",
                "error_type": type(exc).__name__,
                "expected_heads": [],
                "database_revisions": [],
            }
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
    report = build_restore_gate_report(installation_id, restored_entries, restored_holds, snapshot)
    report = attach_installation_identity_check(report, installation_record_found)
    report = attach_schema_revision_check(report, schema_report)

    # Run after closing the registry session: the reconciler opens its own
    # tenant-scoped read-only sessions and reads provider inventories.
    try:
        from app.security.storage_reconciliation import reconcile_installation

        storage_report = reconcile_installation(installation_id, inspect_orphans=False)
    except Exception as exc:
        storage_report = {
            "installation_id": str(installation_id),
            "status": "error",
            "read_only": True,
            "providers": [],
            "error_type": type(exc).__name__,
        }
    return attach_storage_reconciliation(report, storage_report)


def main() -> int:
    parser = argparse.ArgumentParser(description="Gate read-only post-restore per cancellazioni e legal hold.")
    parser.add_argument("--installation-id", required=True, type=UUID)
    parser.add_argument("--external-registry", required=True, help="Export JSON custodito fuori dal backup ripristinato.")
    parser.add_argument("--backup-manifest", required=True, help="Manifest del backup da cui è stato eseguito il restore.")
    parser.add_argument("--backup", required=True, help="Artefatto PostgreSQL effettivamente ripristinato.")
    args = parser.parse_args()
    try:
        from app.operations.backup_artifact import verify_manifest

        backup_report = verify_manifest(
            args.backup_manifest, args.backup, str(args.installation_id)
        )
        snapshot = _load_snapshot(args.external_registry)
        report = inspect_restored_installation(args.installation_id, snapshot)
        report = attach_backup_verification(report, backup_report)
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        return 2 if report["blockers"] else 3
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"status": "error", "error_type": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
