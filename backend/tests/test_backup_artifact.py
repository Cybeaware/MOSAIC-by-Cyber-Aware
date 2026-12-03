import json
import hashlib

import pytest

from app.operations import backup_artifact


def test_create_and_verify_backup_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"postgres custom archive fixture")
    manifest = tmp_path / "mosaic.dump.manifest.json"

    created = backup_artifact.create_manifest(
        str(backup),
        str(manifest),
        "123e4567-e89b-42d3-a456-426614174000",
    )
    verified = backup_artifact.verify_manifest(str(manifest), str(backup))

    assert created["sha256"] == hashlib.sha256(backup.read_bytes()).hexdigest()
    assert verified["status"] == "verified"
    assert verified["archive_valid"] is True


def test_verify_detects_backup_tampering(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"original")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )
    backup.write_bytes(b"tampered")

    result = backup_artifact.verify_manifest(str(manifest), str(backup))

    assert result["status"] == "mismatch"
    assert result["hash_matches"] is False
    assert result["archive_valid"] is False


def test_backup_manifest_rejects_symlink_artifact(tmp_path):
    target = tmp_path / "target.dump"
    target.write_bytes(b"backup")
    link = tmp_path / "linked.dump"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="symlink"):
        backup_artifact._regular_file(str(link))


def test_backup_manifest_rejects_invalid_installation_uuid(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"backup")

    with pytest.raises(ValueError):
        backup_artifact.create_manifest(str(backup), str(tmp_path / "manifest.json"), "not-an-uuid")
