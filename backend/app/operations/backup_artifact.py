"""Create/verify integrity manifests for PostgreSQL custom-format backup artifacts.

This utility does not create backups, encrypt them, upload them, or restore them.
Use pg_dump/pg_restore from the same supported PostgreSQL major version.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from uuid import UUID


def _regular_file(path: str) -> Path:
    original = Path(path).expanduser()
    if original.is_symlink():
        raise ValueError("I percorsi symlink non sono accettati per gli artefatti.")
    candidate = original.resolve(strict=True)
    if not candidate.is_file():
        raise ValueError("Il percorso deve indicare un file regolare non-symlink.")
    if candidate.stat().st_size <= 0:
        raise ValueError("L'artefatto backup è vuoto.")
    return candidate


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_custom_archive(path: Path) -> None:
    result = subprocess.run(
        ["pg_restore", "--list", str(path)],
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise ValueError("pg_restore --list non riconosce un archivio custom valido.")


def create_manifest(backup_path: str, output_path: str, installation_id: str) -> dict:
    installation = UUID(installation_id)
    backup = _regular_file(backup_path)
    _validate_custom_archive(backup)
    manifest = {
        "format": "mosaic-postgresql-backup-manifest-v1",
        "installation_id": str(installation),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "artifact": backup.name,
        "size_bytes": backup.stat().st_size,
        "hash_algorithm": "sha256",
        "sha256": _sha256(backup),
        "archive_validation": "pg_restore_list_success",
        "signature": None,
        "limitations": [
            "Manifest non firmato: conservare in archivio separato e autenticato o firmarlo con KMS/HSM.",
            "La verifica dell'archivio non dimostra che il backup sia ripristinabile o completo.",
            "Questo comando non crea, cifra, trasferisce o ripristina backup.",
        ],
    }
    destination = Path(output_path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".partial")
    temporary.write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.replace(destination)
    return manifest


def verify_manifest(manifest_path: str, backup_path: str) -> dict:
    manifest_file = _regular_file(manifest_path)
    backup = _regular_file(backup_path)
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if manifest.get("format") != "mosaic-postgresql-backup-manifest-v1":
        raise ValueError("Formato manifest non supportato.")
    if manifest.get("hash_algorithm") != "sha256":
        raise ValueError("Algoritmo digest del manifest non supportato.")
    expected_size = manifest.get("size_bytes")
    actual_size = backup.stat().st_size
    actual_hash = _sha256(backup)
    size_matches = actual_size == expected_size
    hash_matches = actual_hash == manifest.get("sha256")
    archive_valid = False
    if size_matches and hash_matches:
        _validate_custom_archive(backup)
        archive_valid = True
    return {
        "status": "verified" if size_matches and hash_matches and archive_valid else "mismatch",
        "size_matches": size_matches,
        "hash_matches": hash_matches,
        "archive_valid": archive_valid,
        "expected_size_bytes": expected_size,
        "actual_size_bytes": actual_size,
        "expected_sha256": manifest.get("sha256"),
        "actual_sha256": actual_hash,
        "installation_id": manifest.get("installation_id"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Manifest SHA-256 per backup PostgreSQL MOSAIC.")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-manifest")
    create.add_argument("--backup", required=True)
    create.add_argument("--output", required=True)
    create.add_argument("--installation-id", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--backup", required=True)
    args = parser.parse_args()
    try:
        if args.command == "create-manifest":
            result = create_manifest(args.backup, args.output, args.installation_id)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        result = verify_manifest(args.manifest, args.backup)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["status"] == "verified" else 2
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"status": "error", "error_type": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
