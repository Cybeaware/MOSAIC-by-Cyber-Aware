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
import os
import re
import tempfile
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


def _validate_manifest(manifest: object) -> dict:
    if not isinstance(manifest, dict):
        raise ValueError("Il manifest deve essere un oggetto JSON.")
    if manifest.get("format") != "mosaic-postgresql-backup-manifest-v1":
        raise ValueError("Formato manifest non supportato.")
    try:
        installation_id = str(UUID(manifest["installation_id"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Installation ID mancante o non valido nel manifest.") from exc
    if manifest.get("hash_algorithm") != "sha256":
        raise ValueError("Algoritmo digest del manifest non supportato.")
    expected_hash = manifest.get("sha256")
    if not isinstance(expected_hash, str) or re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None:
        raise ValueError("Digest SHA-256 del manifest non valido.")
    expected_size = manifest.get("size_bytes")
    if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size <= 0:
        raise ValueError("Dimensione backup del manifest non valida.")
    artifact = manifest.get("artifact")
    if not isinstance(artifact, str) or not artifact or Path(artifact).name != artifact:
        raise ValueError("Nome artefatto nel manifest non valido.")
    if manifest.get("archive_validation") != "pg_restore_list_success":
        raise ValueError("Il manifest non attesta una validazione archivio supportata.")
    if manifest.get("signature") is not None:
        raise ValueError("Le firme manifest non sono verificate da questo comando; formato rifiutato.")
    try:
        generated_at = datetime.fromisoformat(str(manifest["generated_at"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Timestamp generazione manifest non valido.") from exc
    if generated_at.tzinfo is None:
        raise ValueError("Il timestamp del manifest deve includere il fuso orario.")
    return {**manifest, "installation_id": installation_id}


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
    destination_input = Path(output_path).expanduser()
    if destination_input.is_symlink():
        raise ValueError("Il percorso di output del manifest non può essere un symlink.")
    destination = destination_input.resolve()
    if destination == backup:
        raise ValueError("Il manifest non può sovrascrivere l'artefatto backup.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".partial", dir=destination.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as temporary:
            temporary.write(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, destination)
        if os.name == "posix":
            directory_fd = os.open(destination.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    return manifest


def verify_manifest(
    manifest_path: str,
    backup_path: str,
    expected_installation_id: str,
) -> dict:
    manifest_file = _regular_file(manifest_path)
    backup = _regular_file(backup_path)
    try:
        raw_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Il manifest non contiene JSON UTF-8 valido.") from exc
    manifest = _validate_manifest(raw_manifest)
    try:
        expected_installation = str(UUID(expected_installation_id))
    except (TypeError, ValueError) as exc:
        raise ValueError("Installation ID atteso non valido.") from exc
    if manifest["installation_id"] != expected_installation:
        raise ValueError("Installation ID del manifest diverso da quello atteso.")
    if backup.name != manifest["artifact"]:
        raise ValueError("Il nome del backup non corrisponde all'artefatto dichiarato nel manifest.")
    expected_size = manifest["size_bytes"]
    actual_size = backup.stat().st_size
    actual_hash = _sha256(backup)
    size_matches = actual_size == expected_size
    hash_matches = actual_hash == manifest["sha256"]
    archive_valid = False
    if size_matches and hash_matches:
        _validate_custom_archive(backup)
        # Re-read after pg_restore --list: the path could have been replaced or
        # modified between the initial digest and archive inspection.
        post_validation_size = backup.stat().st_size
        post_validation_hash = _sha256(backup)
        size_matches = post_validation_size == expected_size
        hash_matches = post_validation_hash == manifest["sha256"]
        actual_size = post_validation_size
        actual_hash = post_validation_hash
        archive_valid = size_matches and hash_matches
    return {
        "status": "verified" if size_matches and hash_matches and archive_valid else "mismatch",
        "size_matches": size_matches,
        "hash_matches": hash_matches,
        "archive_valid": archive_valid,
        "expected_size_bytes": expected_size,
        "actual_size_bytes": actual_size,
        "expected_sha256": manifest["sha256"],
        "actual_sha256": actual_hash,
        "installation_id": manifest["installation_id"],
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
    verify.add_argument("--installation-id", required=True)
    args = parser.parse_args()
    try:
        if args.command == "create-manifest":
            result = create_manifest(args.backup, args.output, args.installation_id)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        result = verify_manifest(args.manifest, args.backup, args.installation_id)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["status"] == "verified" else 2
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"status": "error", "error_type": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
