"""Report read-only di riconciliazione tra EvidenceFile e storage provider.

Il comando non cancella né modifica oggetti o record. Il listing S3 richiede
permessi amministrativi separati (s3:ListBucketVersions); il ruolo API non
deve ricevere tale permesso né permessi di delete.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import hashlib
import logging
import os
import sys
from typing import Iterable
from uuid import UUID

from sqlalchemy import select, text

from app.db.session import SessionLocal
from app.models import EvidenceFile, EvidenceStorageWriteIntent
from app.storage.evidence import EvidenceObjectVersion, create_evidence_storage


logger = logging.getLogger(__name__)
MAX_ORPHAN_INSPECTION_OBJECT_BYTES = 25 * 1024 * 1024
MAX_ORPHAN_INSPECTION_TOTAL_BYTES = 100 * 1024 * 1024
MAX_REFERENCED_CONTENT_OBJECT_BYTES = 1024 * 1024 * 1024
MAX_REFERENCED_CONTENT_TOTAL_BYTES = 5 * 1024 * 1024 * 1024


def verify_content_digest(
    chunks: Iterable[bytes],
    expected_hash: str,
    algorithm: str = "sha256",
    *,
    max_bytes: int | None = None,
) -> dict:
    """Verifica un digest in streaming, con limite opzionale sui byte elaborati."""
    normalized = algorithm.lower()
    if normalized not in {"sha256", "sha384"}:
        return {"status": "unsupported_algorithm", "algorithm": normalized}
    if not expected_hash or len(expected_hash) != hashlib.new(normalized).digest_size * 2:
        return {"status": "invalid_expected_digest", "algorithm": normalized}
    if max_bytes is not None and max_bytes < 0:
        raise ValueError("Il limite di verifica non può essere negativo.")
    digest = hashlib.new(normalized)
    total_bytes = 0
    for chunk in chunks:
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError("Lo storage provider deve restituire chunk binari.")
        next_total = total_bytes + len(chunk)
        if max_bytes is not None and next_total > max_bytes:
            return {
                "status": "verification_limit_exceeded",
                "algorithm": normalized,
                "size_bytes": total_bytes,
                "bytes_inspected": total_bytes,
                "limit_bytes": max_bytes,
            }
        digest.update(chunk)
        total_bytes = next_total
    actual = digest.hexdigest()
    return {
        "status": "match" if actual.lower() == expected_hash.lower() else "mismatch",
        "algorithm": normalized,
        "expected_hash": expected_hash.lower(),
        "actual_hash": actual,
        "size_bytes": total_bytes,
        "bytes_inspected": total_bytes,
    }


def compare_object_inventory(
    expected: Iterable[tuple[str, str | None]],
    observed: Iterable[EvidenceObjectVersion],
) -> dict:
    expected_set = set(expected)
    observed_versions = [item for item in observed if not item.is_delete_marker]
    observed_set = {(item.key, item.version_id) for item in observed_versions}
    missing = expected_set - observed_set
    orphaned = observed_set - expected_set
    delete_markers = [item for item in observed if item.is_delete_marker]

    versions_by_pair: dict[tuple[str, str | None], list[EvidenceObjectVersion]] = {}
    for item in observed_versions:
        versions_by_pair.setdefault((item.key, item.version_id), []).append(item)
    duplicate_observations = []
    for (key, version_id), items in sorted(
        versions_by_pair.items(), key=lambda entry: (entry[0][0], entry[0][1] or "")
    ):
        if len(items) > 1:
            metadata = {(item.size_bytes, item.last_modified.isoformat() if item.last_modified else None) for item in items}
            duplicate_observations.append({
                "key": key,
                "version_id": version_id,
                "observation_count": len(items),
                "metadata_conflict": len(metadata) > 1,
            })
    by_pair = {pair: items[0] for pair, items in versions_by_pair.items()}
    return {
        "expected_count": len(expected_set),
        "observed_version_count": len(observed_versions),
        "duplicate_observations": duplicate_observations,
        "missing": [
            {"key": key, "version_id": version_id}
            for key, version_id in sorted(missing, key=lambda item: (item[0], item[1] or ""))
        ],
        "orphaned": [
            {
                "key": key,
                "version_id": version_id,
                "size_bytes": by_pair[(key, version_id)].size_bytes,
                "last_modified": (
                    by_pair[(key, version_id)].last_modified.isoformat()
                    if by_pair[(key, version_id)].last_modified else None
                ),
            }
            for key, version_id in sorted(orphaned, key=lambda item: (item[0], item[1] or ""))
        ],
        "delete_markers": [
            {
                "key": item.key,
                "version_id": item.version_id,
                "last_modified": item.last_modified.isoformat() if item.last_modified else None,
            }
            for item in delete_markers
        ],
    }


def _inspect_orphaned_contents(
    storage,
    orphaned: list[dict],
    *,
    max_object_bytes: int = MAX_ORPHAN_INSPECTION_OBJECT_BYTES,
    max_total_bytes: int = MAX_ORPHAN_INSPECTION_TOTAL_BYTES,
) -> list[dict]:
    """Ispeziona gli orfani in streaming con budget per oggetto e per esecuzione.

    Un oggetto oltre i limiti non viene letto integralmente e non riceve un
    digest parziale presentato come verifica. Nessun oggetto viene mutato.
    """
    if max_object_bytes < 1 or max_total_bytes < 0:
        raise ValueError("I limiti di ispezione devono essere positivi.")
    checks = []
    total_inspected_bytes = 0
    for item in orphaned:
        key = item["key"]
        version_id = item["version_id"]
        listed_size = item["size_bytes"]
        base = {
            "key": key,
            "version_id": version_id,
            "algorithm": "sha256",
            "expected_hash": None,
            "listed_size_bytes": listed_size,
            "last_modified": item.get("last_modified"),
        }
        remaining = max_total_bytes - total_inspected_bytes
        if listed_size > max_object_bytes:
            checks.append({
                **base,
                "status": "inspection_limit_exceeded",
                "actual_hash": None,
                "actual_size_bytes": None,
                "bytes_inspected": 0,
                "limit_bytes": max_object_bytes,
            })
            continue
        if listed_size > remaining:
            checks.append({
                **base,
                "status": "inspection_budget_exceeded",
                "actual_hash": None,
                "actual_size_bytes": None,
                "bytes_inspected": 0,
                "remaining_budget_bytes": max(0, remaining),
            })
            continue
        actual_size = 0
        try:
            digest = hashlib.sha256()
            limit_hit = False
            for chunk in storage.iter_chunks(key, version_id):
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise TypeError("Lo storage provider deve restituire chunk binari.")
                next_size = actual_size + len(chunk)
                if next_size > max_object_bytes or total_inspected_bytes + next_size > max_total_bytes:
                    limit_hit = True
                    break
                digest.update(chunk)
                actual_size = next_size
            total_inspected_bytes += actual_size
            if limit_hit:
                checks.append({
                    **base,
                    "status": "inspection_limit_exceeded",
                    "actual_hash": None,
                    "actual_size_bytes": actual_size,
                    "bytes_inspected": actual_size,
                    "limit_bytes": min(max_object_bytes, max_total_bytes),
                })
                continue
            checks.append({
                **base,
                "status": "readable" if actual_size == listed_size else "size_mismatch",
                "actual_hash": digest.hexdigest(),
                "actual_size_bytes": actual_size,
                "bytes_inspected": actual_size,
            })
        except Exception as exc:
            total_inspected_bytes += actual_size
            logger.exception(
                "Orphan storage object inspection failed for key=%s version_id=%s",
                key,
                version_id,
            )
            checks.append({
                **base,
                "status": "error",
                "actual_hash": None,
                "actual_size_bytes": None,
                "bytes_inspected": actual_size,
                "error_type": type(exc).__name__,
            })
    return checks


def correlate_orphaned_write_intents(
    orphaned: list[dict],
    intents: list[dict],
    inspections: list[dict],
    observed_versions: list[EvidenceObjectVersion],
) -> dict:
    """Associa orfani e intenti senza recuperare o mutare alcun oggetto."""
    orphan_intent_matches = []
    orphan_hashes = {(item["key"], item["version_id"]): item for item in inspections}
    intents_by_key: dict[str, list[dict]] = {}
    orphan_versions_by_key: dict[str, set[str | None]] = {}
    for intent in intents:
        intents_by_key.setdefault(intent["key"], []).append(intent)
    for orphan in orphaned:
        orphan_versions_by_key.setdefault(orphan["key"], set()).add(orphan["version_id"])
    for orphan in orphaned:
        for intent in intents_by_key.get(orphan["key"], []):
            inspection = orphan_hashes.get((orphan["key"], orphan["version_id"]))
            actual_hash = inspection.get("actual_hash") if inspection else None
            actual_size = inspection.get("actual_size_bytes") if inspection else None
            if inspection and inspection.get("status") == "error":
                match_status = "inspection_error"
            elif inspection and inspection.get("status") == "size_mismatch":
                # Non basta che i byte coincidano: anche l'inventario del provider
                # deve riportare una dimensione coerente con quella letta.
                match_status = "inventory_metadata_mismatch"
            elif inspection and inspection.get("status") in {
                "inspection_limit_exceeded",
                "inspection_budget_exceeded",
            }:
                match_status = inspection["status"]
            elif inspection and inspection.get("status") != "readable":
                match_status = "inspection_error"
            elif inspection and actual_hash != intent["expected_sha256"]:
                match_status = "digest_mismatch"
            elif inspection and actual_size != intent["expected_size_bytes"]:
                match_status = "size_mismatch"
            elif inspection and len(orphan_versions_by_key.get(orphan["key"], set())) > 1:
                # Più versioni orfane condividono la stessa key: anche se i byte
                # coincidono, la riconciliazione non sceglie quale VersionId adottare.
                match_status = "multiple_versions_require_explicit_selection"
            elif inspection:
                match_status = "content_matches_intent"
            else:
                match_status = "candidate_requires_content_verification"
            orphan_intent_matches.append({
                "intent_id": intent["intent_id"],
                "output_file_id": intent["output_file_id"],
                "key": orphan["key"],
                "version_id": orphan["version_id"],
                "expected_sha256": intent["expected_sha256"],
                "expected_size_bytes": intent["expected_size_bytes"],
                "actual_sha256": actual_hash,
                "actual_size_bytes": actual_size,
                "status": match_status,
                "automatic_recovery": False,
            })
    observed_keys = {item.key for item in observed_versions if not item.is_delete_marker}
    unmatched_write_intents = [
        {
            "intent_id": intent["intent_id"],
            "output_file_id": intent["output_file_id"],
            "key": intent["key"],
            "expected_sha256": intent["expected_sha256"],
            "expected_size_bytes": intent["expected_size_bytes"],
            "status": "object_not_observed",
            "automatic_recovery": False,
        }
        for intent in intents if intent["key"] not in observed_keys
    ]
    return {
        "orphan_write_intent_matches": orphan_intent_matches,
        "unmatched_write_intents": unmatched_write_intents,
    }

def _expected_records_by_provider(installation_id: UUID) -> dict[str, list[dict]]:
    result: dict[str, list[dict]] = {"filesystem": [], "s3": []}
    with SessionLocal.begin() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, true)"),
            {"scope": str(installation_id)},
        )
        rows = db.scalars(
            select(EvidenceFile).where(EvidenceFile.installation_id == installation_id)
        ).all()
        for row in rows:
            if row.storage_backend not in result:
                raise RuntimeError(
                    f"Provider non supportato nel record evidenza {row.id}: {row.storage_backend}"
                )
            result[row.storage_backend].append({
                "evidence_file_id": str(row.id),
                "key": row.storage_key,
                "version_id": row.storage_version_id,
                "content_hash": row.content_hash,
                "hash_algorithm": row.hash_algorithm,
                "size_bytes": row.size_bytes,
            })
    return result


def _write_intents_by_provider(installation_id: UUID) -> dict[str, list[dict]]:
    """Legge il registro immutabile delle scritture pianificate per tenant."""
    result: dict[str, list[dict]] = {"filesystem": [], "s3": []}
    with SessionLocal.begin() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, true)"),
            {"scope": str(installation_id)},
        )
        rows = db.scalars(
            select(EvidenceStorageWriteIntent).where(
                EvidenceStorageWriteIntent.installation_id == installation_id
            ).order_by(EvidenceStorageWriteIntent.created_at.asc(), EvidenceStorageWriteIntent.id.asc())
        ).all()
        for row in rows:
            if row.storage_backend not in result:
                raise RuntimeError(
                    f"Provider non supportato nell'intento storage {row.id}: {row.storage_backend}"
                )
            result[row.storage_backend].append({
                "intent_id": str(row.id),
                "evidence_id": str(row.evidence_id),
                "source_file_id": str(row.source_file_id),
                "output_file_id": str(row.output_file_id),
                "key": row.storage_key,
                "expected_sha256": row.expected_sha256,
                "expected_size_bytes": row.expected_size_bytes,
                "tool_name": row.tool_name,
                "tool_version": row.tool_version,
                "created_at": row.created_at.isoformat(),
            })
    return result


def _expected_by_provider(installation_id: UUID) -> dict[str, set[tuple[str, str | None]]]:
    """Compatibilità con i consumer che richiedono il solo inventario."""
    records = _expected_records_by_provider(installation_id)
    return {
        backend: {(item["key"], item["version_id"]) for item in items}
        for backend, items in records.items()
    }


def _verify_expected_contents(
    storage,
    expected_records: list[dict],
    observed_versions: list[EvidenceObjectVersion],
    *,
    max_object_bytes: int = MAX_REFERENCED_CONTENT_OBJECT_BYTES,
    max_total_bytes: int = MAX_REFERENCED_CONTENT_TOTAL_BYTES,
) -> list[dict]:
    observed_pairs = {
        (item.key, item.version_id)
        for item in observed_versions
        if not item.is_delete_marker
    }
    if max_object_bytes < 1 or max_total_bytes < 0:
        raise ValueError("I limiti di verifica devono essere validi.")
    checks = []
    total_inspected_bytes = 0
    for record in expected_records:
        pair = (record["key"], record["version_id"])
        if pair not in observed_pairs:
            continue
        base = {
            "evidence_file_id": record["evidence_file_id"],
            "key": record["key"],
            "version_id": record["version_id"],
            "expected_size_bytes": record["size_bytes"],
        }
        remaining = max_total_bytes - total_inspected_bytes
        if record["size_bytes"] > max_object_bytes:
            checks.append({
                **base, "status": "verification_limit_exceeded",
                "limit_bytes": max_object_bytes, "bytes_inspected": 0,
            })
            continue
        if record["size_bytes"] > remaining:
            checks.append({
                **base, "status": "verification_budget_exceeded",
                "remaining_budget_bytes": max(0, remaining), "bytes_inspected": 0,
            })
            continue
        try:
            result = verify_content_digest(
                storage.iter_chunks(record["key"], record["version_id"]),
                record["content_hash"],
                record["hash_algorithm"],
                max_bytes=min(max_object_bytes, remaining),
            )
            inspected = result.get("bytes_inspected", result.get("size_bytes", 0))
            total_inspected_bytes += inspected
            if result["status"] == "verification_limit_exceeded":
                status = "verification_limit_exceeded"
            elif result["status"] in {"unsupported_algorithm", "invalid_expected_digest"}:
                status = result["status"]
            elif result.get("size_bytes") != record["size_bytes"]:
                status = "size_mismatch"
            else:
                status = result["status"]
            checks.append({
                **base,
                "status": status,
                "algorithm": result.get("algorithm"),
                "expected_hash": result.get("expected_hash"),
                "actual_hash": result.get("actual_hash"),
                "actual_size_bytes": result.get("size_bytes"),
                "bytes_inspected": inspected,
                **({"limit_bytes": result["limit_bytes"]} if "limit_bytes" in result else {}),
            })
        except Exception as exc:
            logger.exception(
                "Storage content verification failed for evidence_file_id=%s",
                record["evidence_file_id"],
            )
            checks.append({
                **base,
                "status": "error",
                "error_type": type(exc).__name__,
                "bytes_inspected": 0,
            })
    return checks


def reconcile_installation(installation_id: UUID, *, inspect_orphans: bool = False) -> dict:
    expected_records = _expected_records_by_provider(installation_id)
    write_intents = _write_intents_by_provider(installation_id)
    providers = []
    overall_issues = False
    orphan_inspection_budget_remaining = MAX_ORPHAN_INSPECTION_TOTAL_BYTES
    referenced_content_budget_remaining = MAX_REFERENCED_CONTENT_TOTAL_BYTES

    for backend in ("filesystem", "s3"):
        records = expected_records[backend]
        expected_items = {(item["key"], item["version_id"]) for item in records}
        if backend == "s3" and not os.environ.get("MOSAIC_S3_BUCKET", "").strip():
            if expected_items or write_intents[backend]:
                providers.append({
                    "backend": "s3",
                    "status": "skipped",
                    "expected_count": len(expected_items),
                    "write_intent_count": len(write_intents[backend]),
                    "reason": "MOSAIC_S3_BUCKET non configurato; record e intenti S3 non possono essere verificati.",
                })
                overall_issues = True
            continue

        try:
            storage = create_evidence_storage(backend, read_only=True)
            observed = list(storage.iter_object_versions(prefix=f"{installation_id}/"))
            diff = compare_object_inventory(expected_items, observed)
            content_checks = _verify_expected_contents(
                storage,
                records,
                observed,
                max_total_bytes=referenced_content_budget_remaining,
            )
            referenced_content_budget_remaining = max(
                0,
                referenced_content_budget_remaining
                - sum(item.get("bytes_inspected", 0) for item in content_checks),
            )
            orphan_content_checks = (
                _inspect_orphaned_contents(
                    storage,
                    diff["orphaned"],
                    max_total_bytes=orphan_inspection_budget_remaining,
                )
                if inspect_orphans else []
            )
            if inspect_orphans:
                orphan_inspection_budget_remaining = max(
                    0,
                    orphan_inspection_budget_remaining
                    - sum(item.get("bytes_inspected", 0) for item in orphan_content_checks),
                )
            content_issues = (
                any(item["status"] != "match" for item in content_checks)
                or any(item["status"] != "readable" for item in orphan_content_checks)
            )
            intent_correlations = correlate_orphaned_write_intents(
                diff["orphaned"],
                write_intents[backend],
                orphan_content_checks,
                observed,
            )
            intent_issues = bool(
                intent_correlations["orphan_write_intent_matches"]
                or intent_correlations["unmatched_write_intents"]
            )
            if intent_issues:
                overall_issues = True
            status = (
                "ok"
                if not any((
                    diff["missing"],
                    diff["orphaned"],
                    diff["delete_markers"],
                    diff["duplicate_observations"],
                ))
                and not content_issues
                and not intent_issues
                else "review_required"
            )
            if status != "ok":
                overall_issues = True
            providers.append({
                "backend": backend,
                "status": status,
                **diff,
                "content_checks": content_checks,
                "content_check_count": len(content_checks),
                "orphan_content_inspection": "completed" if inspect_orphans else "not_requested",
                "orphan_content_checks": orphan_content_checks,
                "write_intent_count": len(write_intents[backend]),
                **intent_correlations,
            })
        except Exception as exc:
            logger.exception(
                "Storage reconciliation inventory failed for backend=%s installation=%s",
                backend,
                installation_id,
            )
            providers.append({
                "backend": backend,
                "status": "error",
                "expected_count": len(expected_items),
                "write_intent_count": len(write_intents[backend]),
                "error_type": type(exc).__name__,
                "reason": "Inventario provider non disponibile; consultare i log amministrativi protetti.",
            })
            overall_issues = True

    return {
        "installation_id": str(installation_id),
        "generated_at": datetime.now().astimezone().isoformat(),
        "status": "review_required" if overall_issues else "ok",
        "read_only": True,
        "providers": providers,
        "limitations": [
            "Il report confronta gli oggetti/versioni visibili con i riferimenti EvidenceFile nell'installazione selezionata.",
            "Un oggetto non referenziato è segnalato come orphaned; non viene eliminato o modificato automaticamente.",
            "Gli intenti di scrittura immutabili permettono di associare un oggetto orfano alla trasformazione pianificata; un'associazione non autorizza il recupero automatico.",
            "Con --inspect-orphans, SHA-256 e dimensione effettivi vengono confrontati con quelli dell'intento; il match è un candidato di riconciliazione, non una prova di autenticità o una registrazione del file.",
            "Gli intenti senza oggetto osservato e gli oggetti senza intento restano anomalie distinte da esaminare manualmente.",
            "I digest vengono ricalcolati in streaming per ogni versione referenziata e disponibile; il match prova solo l'integrità rispetto al digest registrato, non autenticità o veridicità.",
            "Il report non prova completezza storica o conformità Object Lock/WORM.",
            "Per S3 servono credenziali amministrative read-only con s3:ListBucketVersions oltre ai permessi di lettura.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Riconciliazione read-only storage MOSAIC per installazione.")
    parser.add_argument(
        "--inspect-orphans",
        action="store_true",
        help="Legge in streaming gli oggetti orfani e ne calcola SHA-256/dimensione; non modifica lo storage.",
    )
    parser.add_argument(
        "--installation-id",
        default=os.environ.get("MOSAIC_AUDIT_INSTALLATION_ID", ""),
        help="UUID installazione (oppure MOSAIC_AUDIT_INSTALLATION_ID).",
    )
    args = parser.parse_args()
    try:
        installation_id = UUID(args.installation_id)
    except (ValueError, TypeError):
        parser.error("--installation-id deve essere un UUID valido.")
    result = reconcile_installation(installation_id, inspect_orphans=args.inspect_orphans)
    print(json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2))
    return 0 if result["status"] == "ok" else 2


if __name__ == "__main__":
    sys.exit(main())
