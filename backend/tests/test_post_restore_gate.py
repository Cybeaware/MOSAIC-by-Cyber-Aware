import json
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from app.operations.post_restore_gate import (
    SNAPSHOT_FORMAT,
    _load_snapshot,
    attach_backup_verification,
    attach_installation_identity_check,
    attach_schema_revision_check,
    attach_storage_reconciliation,
    compare_schema_revisions,
    build_restore_gate_report,
    inspect_restored_installation,
)


INSTALLATION = UUID("123e4567-e89b-42d3-a456-426614174000")


def snapshot(entries=None, holds=None):
    return {
        "format": SNAPSHOT_FORMAT,
        "installation_id": str(INSTALLATION),
        "exported_at": "2026-12-03T12:00:00+00:00",
        "entries": entries or [],
        "active_legal_holds": holds or [],
    }


def test_restore_gate_blocks_when_external_deletion_is_missing_from_restored_database():
    entry_id = str(uuid4())
    external = snapshot(entries=[{
        "id": entry_id,
        "target_type": "evidence",
        "target_id": str(uuid4()),
        "scope_id": None,
        "status": "pending",
    }])

    report = build_restore_gate_report(INSTALLATION, [], [], external)

    assert report["status"] == "blocked"
    assert report["restore_allowed"] is False
    assert report["blockers"][0]["type"] == "deletion_entry_missing_after_restore"


def test_restore_gate_blocks_when_deletion_status_was_rolled_back():
    entry_id = str(uuid4())
    target_id = str(uuid4())
    external = snapshot(entries=[{
        "id": entry_id, "target_type": "file", "target_id": target_id,
        "scope_id": None, "status": "completed",
    }])
    restored = [{
        "id": entry_id, "target_type": "file", "target_id": target_id,
        "scope_id": None, "status": "pending",
    }]

    report = build_restore_gate_report(INSTALLATION, restored, [], external)

    assert report["status"] == "blocked"
    assert any(item["type"] == "deletion_entry_status_divergence" for item in report["blockers"])


def test_restore_gate_blocks_when_active_legal_hold_is_missing():
    hold_id = str(uuid4())
    external = snapshot(holds=[{
        "id": hold_id, "scope_type": "resource", "scope_id": str(uuid4()),
    }])

    report = build_restore_gate_report(INSTALLATION, [], [], external)

    assert report["blockers"][0]["type"] == "active_legal_hold_missing_after_restore"


def test_restore_gate_never_authorizes_cutover_automatically():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())

    assert report["blockers"] == []
    assert report["status"] == "review_required"
    assert report["restore_allowed"] is False


def test_restore_gate_rejects_snapshot_for_another_installation():
    external = snapshot()
    external["installation_id"] = str(uuid4())

    with pytest.raises(ValueError, match="Installation ID"):
        build_restore_gate_report(INSTALLATION, [], [], external)


def test_load_snapshot_rejects_invalid_shape(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text('{"format":"wrong"}', encoding="utf-8")

    with pytest.raises((ValueError, KeyError)):
        _load_snapshot(str(path))


def test_restore_gate_blocks_when_deletion_target_identity_changed():
    entry_id = str(uuid4())
    external_target = str(uuid4())
    restored_target = str(uuid4())
    external = snapshot(entries=[{
        "id": entry_id, "target_type": "evidence", "target_id": external_target,
        "scope_id": None, "status": "pending",
    }])
    restored = [{
        "id": entry_id, "target_type": "evidence", "target_id": restored_target,
        "scope_id": None, "status": "pending",
    }]

    report = build_restore_gate_report(INSTALLATION, restored, [], external)

    assert any(item["type"] == "deletion_entry_identity_divergence" for item in report["blockers"])


def test_restore_gate_blocks_unexpected_restored_registry_entries():
    restored_id = str(uuid4())
    restored = [{
        "id": restored_id, "target_type": "report", "target_id": str(uuid4()),
        "scope_id": None, "status": "pending",
    }]

    report = build_restore_gate_report(INSTALLATION, restored, [], snapshot())

    assert any(item["type"] == "restored_deletion_entry_not_in_external_snapshot" for item in report["blockers"])


def test_restore_gate_blocks_if_external_active_hold_was_released_in_restored_db():
    hold_id = str(uuid4())
    scope_id = str(uuid4())
    external = snapshot(holds=[{
        "id": hold_id, "scope_type": "resource", "scope_id": scope_id,
    }])
    restored_holds = [{
        "id": hold_id, "scope_type": "resource", "scope_id": scope_id,
        "status": "released",
    }]

    report = build_restore_gate_report(INSTALLATION, [], restored_holds, external)

    assert any(item["type"] == "active_legal_hold_missing_after_restore" for item in report["blockers"])


def test_restore_gate_blocks_if_legal_hold_scope_changed():
    hold_id = str(uuid4())
    external_scope = str(uuid4())
    restored_scope = str(uuid4())
    external = snapshot(holds=[{
        "id": hold_id, "scope_type": "resource", "scope_id": external_scope,
    }])
    restored_holds = [{
        "id": hold_id, "scope_type": "resource", "scope_id": restored_scope,
        "status": "active",
    }]

    report = build_restore_gate_report(INSTALLATION, [], restored_holds, external)

    assert any(item["type"] == "legal_hold_identity_divergence" for item in report["blockers"])


def test_restore_gate_rejects_duplicate_external_deletion_entry_ids():
    entry_id = str(uuid4())
    item = {
        "id": entry_id,
        "target_type": "evidence",
        "target_id": str(uuid4()),
        "scope_id": None,
        "status": "pending",
    }
    external = snapshot(entries=[item, {**item, "target_id": str(uuid4())}])

    with pytest.raises(ValueError, match="ID duplicato"):
        build_restore_gate_report(INSTALLATION, [], [], external)


def test_restore_gate_rejects_duplicate_restored_deletion_entry_ids():
    entry_id = str(uuid4())
    item = {
        "id": entry_id,
        "target_type": "evidence",
        "target_id": str(uuid4()),
        "scope_id": None,
        "status": "pending",
    }

    with pytest.raises(ValueError, match="ID duplicato"):
        build_restore_gate_report(INSTALLATION, [item, dict(item)], [], snapshot())


def test_restore_gate_rejects_non_object_snapshot_records():
    external = snapshot(entries=["not-an-object"])

    with pytest.raises(ValueError, match="deve essere un oggetto"):
        build_restore_gate_report(INSTALLATION, [], [], external)

def test_load_snapshot_rejects_duplicate_deletion_registry_ids(tmp_path):
    entry_id = str(uuid4())
    target_id = str(uuid4())
    data = snapshot(entries=[
        {"id": entry_id, "target_type": "evidence", "target_id": target_id,
         "scope_id": None, "status": "pending"},
        {"id": entry_id, "target_type": "evidence", "target_id": target_id,
         "scope_id": None, "status": "pending"},
    ])
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="ID duplicato"):
        _load_snapshot(str(path))


def test_load_snapshot_rejects_duplicate_active_legal_hold_ids(tmp_path):
    hold_id = str(uuid4())
    scope_id = str(uuid4())
    data = snapshot(holds=[
        {"id": hold_id, "scope_type": "resource", "scope_id": scope_id},
        {"id": hold_id, "scope_type": "resource", "scope_id": scope_id},
    ])
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="ID duplicato"):
        _load_snapshot(str(path))


def test_load_snapshot_rejects_oversized_external_registry(tmp_path):
    from app.operations.post_restore_gate import MAX_EXTERNAL_REGISTRY_BYTES

    path = tmp_path / "registry.json"
    path.write_bytes(b" " * (MAX_EXTERNAL_REGISTRY_BYTES + 1))

    with pytest.raises(ValueError, match="10 MiB"):
        _load_snapshot(str(path))

def test_load_snapshot_rejects_non_string_export_timestamp(tmp_path):
    data = snapshot()
    data["exported_at"] = {"unexpected": "object"}
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="stringa ISO 8601"):
        _load_snapshot(str(path))


def test_load_snapshot_rejects_invalid_export_timestamp(tmp_path):
    data = snapshot()
    data["exported_at"] = "not-a-timestamp"
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="timestamp ISO 8601"):
        _load_snapshot(str(path))



def test_restore_gate_normalizes_equivalent_uuid_casing_for_targets_and_holds():
    entry_id = str(uuid4())
    target_id = str(uuid4())
    hold_id = str(uuid4())
    scope_id = str(uuid4())
    external = snapshot(
        entries=[{
            "id": entry_id,
            "target_type": "evidence",
            "target_id": target_id.upper(),
            "scope_id": None,
            "status": "pending",
        }],
        holds=[{
            "id": hold_id,
            "scope_type": "resource",
            "scope_id": scope_id.upper(),
        }],
    )
    restored_entries = [{
        "id": entry_id.upper(),
        "target_type": "evidence",
        "target_id": target_id,
        "scope_id": None,
        "status": "pending",
    }]
    restored_holds = [{
        "id": hold_id.upper(),
        "scope_type": "resource",
        "scope_id": scope_id,
        "status": "active",
    }]

    report = build_restore_gate_report(INSTALLATION, restored_entries, restored_holds, external)

    assert report["blockers"] == []
    assert report["status"] == "review_required"
    assert report["restore_allowed"] is False


def test_restore_gate_rejects_malformed_restored_target_uuid():
    restored = [{
        "id": str(uuid4()),
        "target_type": "evidence",
        "target_id": "not-a-uuid",
        "scope_id": None,
        "status": "pending",
    }]

    with pytest.raises(ValueError, match="Target o scope non valido"):
        build_restore_gate_report(INSTALLATION, restored, [], snapshot())


def test_restore_gate_rejects_unknown_restored_legal_hold_status():
    restored_holds = [{
        "id": str(uuid4()),
        "scope_type": "resource",
        "scope_id": str(uuid4()),
        "status": "pending",
    }]

    with pytest.raises(ValueError, match="Stato legal hold non valido"):
        build_restore_gate_report(INSTALLATION, [], restored_holds, snapshot())



def test_restore_gate_blocks_when_storage_inventory_reports_missing_objects():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    storage = {
        "installation_id": str(INSTALLATION),
        "status": "review_required",
        "read_only": True,
        "providers": [{
            "backend": "s3",
            "status": "review_required",
            "missing": [{"key": "installation/evidence.bin", "version_id": "v1"}],
            "duplicate_observations": [],
        }],
    }

    merged = attach_storage_reconciliation(report, storage)

    assert merged["status"] == "blocked"
    assert merged["restore_allowed"] is False
    assert merged["blockers"][0]["type"] == "storage_provider_not_verified"
    assert merged["storage_reconciliation"] == storage


def test_restore_gate_blocks_when_storage_inventory_is_unavailable():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    storage = {
        "installation_id": str(INSTALLATION),
        "status": "error",
        "read_only": True,
        "providers": [],
        "error_type": "ConnectionError",
    }

    merged = attach_storage_reconciliation(report, storage)

    assert merged["status"] == "blocked"
    assert any(item["type"] == "storage_reconciliation_not_clean" for item in merged["blockers"])


def test_restore_gate_rejects_storage_report_for_another_installation():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    storage = {
        "installation_id": str(uuid4()),
        "status": "ok",
        "read_only": True,
        "providers": [],
    }

    with pytest.raises(ValueError, match="Installation ID"):
        attach_storage_reconciliation(report, storage)


def test_restore_gate_rejects_non_read_only_storage_report():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    storage = {
        "installation_id": str(INSTALLATION),
        "status": "ok",
        "read_only": False,
        "providers": [],
    }

    with pytest.raises(ValueError, match="read-only"):
        attach_storage_reconciliation(report, storage)


def test_restore_gate_accepts_only_clean_storage_provider_inventory():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    storage = {
        "installation_id": str(INSTALLATION),
        "status": "ok",
        "read_only": True,
        "providers": [{"backend": "filesystem", "status": "ok"}],
    }

    merged = attach_storage_reconciliation(report, storage)

    assert merged["status"] == "review_required"
    assert merged["blockers"] == []
    assert merged["restore_allowed"] is False
    assert merged["counts"]["storage_providers_verified"] == 1



def test_restore_gate_requires_exact_current_alembic_heads():
    result = compare_schema_revisions(["0034_head"], ["0034_head"])

    assert result["status"] == "ok"
    assert result["missing_heads"] == []
    assert result["unexpected_revisions"] == []


def test_restore_gate_blocks_when_database_schema_is_behind_current_code():
    result = compare_schema_revisions(["0034_head"], ["0033_previous"])

    assert result["status"] == "mismatch"
    assert result["missing_heads"] == ["0034_head"]
    assert result["unexpected_revisions"] == ["0033_previous"]


def test_restore_gate_blocks_when_database_has_multiple_unexpected_revisions():
    result = compare_schema_revisions(["0034_head"], ["0034_head", "legacy_branch"])

    assert result["status"] == "mismatch"
    assert result["unexpected_revisions"] == ["legacy_branch"]


def test_restore_gate_rejects_duplicate_database_schema_revisions():
    with pytest.raises(ValueError, match="duplicate"):
        compare_schema_revisions(["0034_head"], ["0034_head", "0034_head"])


def test_restore_gate_blocks_if_schema_revision_cannot_be_verified():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())

    merged = attach_schema_revision_check(report, {
        "status": "error",
        "error_type": "ProgrammingError",
    })

    assert merged["status"] == "blocked"
    assert merged["blockers"][0]["type"] == "database_schema_revision_not_verified"



def test_all_alembic_revision_ids_fit_postgresql_version_column():
    from alembic.script import ScriptDirectory

    migration_dir = Path(__file__).resolve().parents[1] / "alembic"
    revisions = list(ScriptDirectory(str(migration_dir)).walk_revisions())

    assert revisions
    assert all(len(item.revision) <= 32 for item in revisions)



def test_restore_gate_blocks_when_installation_record_is_missing():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())

    merged = attach_installation_identity_check(report, False)

    assert merged["status"] == "blocked"
    assert merged["restore_allowed"] is False
    assert merged["installation_identity"]["record_found"] is False
    assert merged["blockers"][0]["type"] == "installation_identity_not_verified"


def test_restore_gate_records_verified_installation_identity():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())

    merged = attach_installation_identity_check(report, True)

    assert merged["installation_identity"] == {
        "status": "verified",
        "record_found": True,
    }
    assert merged["blockers"] == []



def test_inspect_restored_installation_blocks_when_installation_row_is_absent(monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    class FakeSession:
        def scalar(self, _statement):
            return None

        def scalars(self, _statement):
            return SimpleNamespace(all=lambda: [])

        def execute(self, _statement):
            return SimpleNamespace(scalars=lambda: [])

    @contextmanager
    def fake_tenant_session(_installation_id):
        yield FakeSession()

    monkeypatch.setattr(
        "app.operations.post_restore_gate.tenant_session",
        fake_tenant_session,
    )
    monkeypatch.setattr(
        "app.operations.post_restore_gate.compare_schema_revisions",
        lambda _expected, _actual: {"status": "ok"},
    )
    monkeypatch.setattr(
        "app.security.storage_reconciliation.reconcile_installation",
        lambda installation_id, inspect_orphans=False: {
            "installation_id": str(installation_id),
            "status": "ok",
            "read_only": True,
            "providers": [],
        },
    )

    report = inspect_restored_installation(INSTALLATION, snapshot())

    assert report["status"] == "blocked"
    assert report["restore_allowed"] is False
    assert report["installation_identity"]["record_found"] is False
    assert any(
        item["type"] == "installation_identity_not_verified"
        for item in report["blockers"]
    )



def test_restore_gate_blocks_when_backup_manifest_verification_fails():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    merged = attach_backup_verification(report, {
        "status": "mismatch", "installation_id": str(INSTALLATION),
        "size_matches": True, "hash_matches": False, "archive_valid": False,
    })
    assert merged["status"] == "blocked"
    assert merged["restore_allowed"] is False
    assert merged["blockers"][-1]["type"] == "backup_artifact_not_verified"


def test_restore_gate_accepts_only_verified_backup_for_same_installation():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    backup = {
        "status": "verified", "installation_id": str(INSTALLATION),
        "size_matches": True, "hash_matches": True, "archive_valid": True,
    }
    merged = attach_backup_verification(report, backup)
    assert merged["backup_verification"] == backup
    assert merged["blockers"] == []


def test_restore_gate_rejects_verified_backup_for_another_installation():
    report = build_restore_gate_report(INSTALLATION, [], [], snapshot())
    backup = {
        "status": "verified", "installation_id": str(uuid4()),
        "size_matches": True, "hash_matches": True, "archive_valid": True,
    }
    merged = attach_backup_verification(report, backup)
    assert merged["status"] == "blocked"
    assert merged["blockers"][-1]["type"] == "backup_artifact_not_verified"



def test_restore_gate_returns_controlled_error_when_pg_restore_times_out(monkeypatch, capsys):
    import sys
    import subprocess
    from app.operations import backup_artifact, post_restore_gate

    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="pg_restore --list", timeout=120)

    monkeypatch.setattr(backup_artifact, "verify_manifest", timeout)
    monkeypatch.setattr(sys, "argv", [
        "post_restore_gate",
        "--installation-id", str(INSTALLATION),
        "--external-registry", "registry.json",
        "--backup-manifest", "backup.manifest.json",
        "--backup", "backup.dump",
    ])

    assert post_restore_gate.main() == 2
    captured = capsys.readouterr()
    assert '"status": "error"' in captured.err
    assert "Traceback" not in captured.err
