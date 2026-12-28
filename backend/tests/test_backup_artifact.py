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
    verified = backup_artifact.verify_manifest(str(manifest), str(backup), "123e4567-e89b-42d3-a456-426614174000")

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

    result = backup_artifact.verify_manifest(str(manifest), str(backup), "123e4567-e89b-42d3-a456-426614174000")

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

def test_verify_rejects_manifest_with_invalid_digest_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["sha256"] = "not-a-sha256"
    manifest.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="Digest SHA-256"):
        backup_artifact.verify_manifest(str(manifest), str(backup), "123e4567-e89b-42d3-a456-426614174000")


def test_verify_rejects_manifest_for_a_different_artifact_name(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )
    renamed = tmp_path / "renamed.dump"
    renamed.write_bytes(backup.read_bytes())

    with pytest.raises(ValueError, match="nome del backup"):
        backup_artifact.verify_manifest(str(manifest), str(renamed), "123e4567-e89b-42d3-a456-426614174000")


def test_create_manifest_rejects_output_symlink_and_backup_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "manifest-link.json"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="symlink"):
        backup_artifact.create_manifest(
            str(backup), str(link), "123e4567-e89b-42d3-a456-426614174000"
        )
    with pytest.raises(ValueError, match="sovrascrivere"):
        backup_artifact.create_manifest(
            str(backup), str(backup), "123e4567-e89b-42d3-a456-426614174000"
        )
    assert backup.read_bytes() == b"valid backup bytes"


def test_create_manifest_writes_valid_json_without_partial_file(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    manifest = tmp_path / "manifest.json"

    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )

    assert json.loads(manifest.read_text(encoding="utf-8"))["artifact"] == "mosaic.dump"
    assert not list(tmp_path.glob("*.partial"))
    assert not list(tmp_path.glob(".*.partial"))

def test_verify_rejects_signature_metadata_it_cannot_authenticate(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["signature"] = {"algorithm": "ed25519", "value": "unverified"}
    manifest.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="firme manifest non sono verificate"):
        backup_artifact.verify_manifest(str(manifest), str(backup), "123e4567-e89b-42d3-a456-426614174000")



def test_verify_requires_expected_installation_to_match_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )

    with pytest.raises(ValueError, match="Installation ID del manifest diverso"):
        backup_artifact.verify_manifest(
            str(manifest),
            str(backup),
            "123e4567-e89b-42d3-a456-426614174099",
        )


def test_verify_rejects_invalid_expected_installation_id(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )

    with pytest.raises(ValueError, match="Installation ID atteso non valido"):
        backup_artifact.verify_manifest(str(manifest), str(backup), "not-a-uuid")


def test_verify_accepts_expected_installation_id_with_equivalent_uuid_casing(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"valid backup bytes")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )

    result = backup_artifact.verify_manifest(
        str(manifest),
        str(backup),
        "123E4567-E89B-42D3-A456-426614174000",
    )

    assert result["status"] == "verified"
    assert result["installation_id"] == "123e4567-e89b-42d3-a456-426614174000"


def test_verify_detects_backup_changed_during_archive_inspection(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", lambda _path: None)
    backup = tmp_path / "mosaic.dump"
    backup.write_bytes(b"original valid archive")
    manifest = tmp_path / "manifest.json"
    backup_artifact.create_manifest(
        str(backup), str(manifest), "123e4567-e89b-42d3-a456-426614174000"
    )

    def mutate_during_validation(path):
        path.write_bytes(b"changed during pg_restore inspection")

    monkeypatch.setattr(backup_artifact, "_validate_custom_archive", mutate_during_validation)

    result = backup_artifact.verify_manifest(
        str(manifest),
        str(backup),
        "123e4567-e89b-42d3-a456-426614174000",
    )

    assert result["status"] == "mismatch"
    assert result["size_matches"] is False
    assert result["hash_matches"] is False
    assert result["archive_valid"] is False
