from datetime import datetime, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from uuid import uuid4

from fastapi.testclient import TestClient
from app.postgres_main import app
from app.models import EvidenceTransformation
from app.api.v1.evidence import _custody_chain_integrity, _order_custody_events, _transformation_lineage_integrity, _verify_stored_file_integrity, _verify_storage_intent_object, _verify_storage_object_content, _verify_recovery_custody_record
from app.api.v1.reports import _ordered_custody_export


def _event(evidence_id, event_id, previous_hash, event_type, occurred_at):
    body = {
        "event_id": str(event_id),
        "evidence_id": str(evidence_id),
        "actor_reference": "synthetic-actor",
        "event_type": event_type,
        "details": {"source": "synthetic"},
        "occurred_at": occurred_at.isoformat(),
        "previous_hash": previous_hash,
    }
    digest = sha256(
        (previous_hash or "").encode("ascii")
        + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return SimpleNamespace(
        id=event_id, actor_reference="synthetic-actor", event_type=event_type,
        details={"source": "synthetic"}, occurred_at=occurred_at,
        previous_hash=previous_hash, event_hash=digest,
    )


def test_custody_chain_integrity_accepts_valid_linked_events():
    evidence_id = uuid4()
    first = _event(evidence_id, uuid4(), None, "evidence_acquired", datetime.now(timezone.utc))
    second = _event(evidence_id, uuid4(), first.event_hash, "integrity_verified", datetime.now(timezone.utc))
    assert _custody_chain_integrity([first, second], evidence_id) is True


def test_custody_chain_integrity_rejects_modified_event_and_broken_link():
    evidence_id = uuid4()
    first = _event(evidence_id, uuid4(), None, "evidence_acquired", datetime.now(timezone.utc))
    second = _event(evidence_id, uuid4(), "0" * 64, "integrity_verified", datetime.now(timezone.utc))
    assert _custody_chain_integrity([first, second], evidence_id) is False
    first.details["source"] = "tampered"
    assert _custody_chain_integrity([first], evidence_id) is False


def test_evidence_provenance_route_is_registered_and_requires_authentication():
    paths = app.openapi()["paths"]
    assert "/api/v1/evidence/{evidence_id}/provenance" in paths
    response = TestClient(app).get(
        f"/api/v1/evidence/{uuid4()}/provenance",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401



def test_custody_chain_order_uses_hash_links_not_timestamp_or_uuid():
    evidence_id = uuid4()
    instant = datetime.now(timezone.utc)
    first = _event(evidence_id, uuid4(), None, "acquired", instant)
    second = _event(evidence_id, uuid4(), first.event_hash, "verified", instant)
    # Passa gli eventi in ordine casuale: timestamp uguali e UUID non definiscono la catena.
    ordered, links_valid = _order_custody_events([second, first])
    assert links_valid is True
    assert [item.event_hash for item in ordered] == [first.event_hash, second.event_hash]
    assert _custody_chain_integrity(ordered, evidence_id) is True


def test_custody_chain_order_rejects_forks_and_disconnected_events():
    evidence_id = uuid4()
    instant = datetime.now(timezone.utc)
    root = _event(evidence_id, uuid4(), None, "acquired", instant)
    branch_a = _event(evidence_id, uuid4(), root.event_hash, "annotation", instant)
    branch_b = _event(evidence_id, uuid4(), root.event_hash, "download", instant)
    ordered, links_valid = _order_custody_events([root, branch_a, branch_b])
    assert ordered == []
    assert links_valid is False

    orphan = _event(evidence_id, uuid4(), "f" * 64, "orphan", instant)
    ordered, links_valid = _order_custody_events([root, orphan])
    assert ordered == []
    assert links_valid is False


def test_custody_chain_order_rejects_multiple_roots_and_closed_cycles():
    evidence_id = uuid4()
    instant = datetime.now(timezone.utc)

    root_a = _event(evidence_id, uuid4(), None, "acquired_a", instant)
    root_b = _event(evidence_id, uuid4(), None, "acquired_b", instant)
    ordered, links_valid = _order_custody_events([root_a, root_b])
    assert ordered == []
    assert links_valid is False

    first = _event(evidence_id, uuid4(), None, "cycle_a", instant)
    second = _event(evidence_id, uuid4(), None, "cycle_b", instant)
    # La funzione di ordinamento verifica il grafo dei link; l'integrità
    # crittografica dei singoli eventi viene controllata separatamente.
    first.previous_hash = second.event_hash
    second.previous_hash = first.event_hash
    ordered, links_valid = _order_custody_events([first, second])
    assert ordered == []
    assert links_valid is False


def test_custody_chain_order_rejects_duplicate_event_hashes():
    evidence_id = uuid4()
    event = _event(evidence_id, uuid4(), None, "acquired", datetime.now(timezone.utc))
    ordered, links_valid = _order_custody_events([event, event])
    assert ordered == []
    assert links_valid is False


def test_report_custody_export_uses_hash_order_and_rejects_invalid_chain():
    evidence_id = uuid4()
    instant = datetime.now(timezone.utc)
    first = _event(evidence_id, uuid4(), None, "acquired", instant)
    second = _event(evidence_id, uuid4(), first.event_hash, "verified", instant)

    ordered, valid = _ordered_custody_export([second, first], evidence_id)
    assert valid is True
    assert [item.event_hash for item in ordered] == [first.event_hash, second.event_hash]

    orphan = _event(evidence_id, uuid4(), "f" * 64, "orphan", instant)
    visible_events, invalid = _ordered_custody_export([first, orphan], evidence_id)
    assert invalid is False
    assert visible_events == [first, orphan]



def test_evidence_download_integrity_headers_are_exposed_to_browser():
    response = TestClient(app).get(
        f"/api/v1/evidence/{uuid4()}/download",
        headers={"Origin": "http://localhost:5173", "X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401
    exposed = {item.strip().lower() for item in response.headers.get("access-control-expose-headers", "").split(",")}
    assert "x-content-sha256" in exposed
    assert "content-disposition" in exposed



def test_scoped_evidence_file_download_route_is_registered():
    schema = app.openapi()
    operation = schema["paths"]["/api/v1/evidence/{evidence_id}/files/{file_id}/download"]["get"]
    assert operation["responses"]["200"]["description"] == "Successful Response"



def test_evidence_derivative_registration_route_is_documented_and_authenticated():
    route = "/api/v1/evidence/{evidence_id}/files/{source_file_id}/derivatives"
    operation = app.openapi()["paths"][route]["post"]
    assert operation["responses"]["201"]["description"] == "Successful Response"
    response = TestClient(app).post(
        route.format(evidence_id=uuid4(), source_file_id=uuid4()),
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        data={
            "tool_name": "synthetic-tool",
            "tool_version": "1.0",
            "configuration_sha256": "a" * 64,
        },
    )
    assert response.status_code == 401


def test_evidence_transformation_model_is_scoped_and_append_only_contract_is_migrated():
    table = EvidenceTransformation.__table__
    assert table.schema == "evidence"
    assert {"evidence_id", "installation_id", "input_file_id", "output_file_id",
            "tool_name", "tool_version", "configuration_sha256", "actor_reference"} <= set(table.columns.keys())
    assert any(constraint.name == "uq_evidence_transformation_output" for constraint in table.constraints)
    assert any((constraint.name or "").endswith("no_evidence_transformation_self_link") for constraint in table.constraints)


def test_evidence_derivative_route_requires_authentication_and_is_multipart():
    route = "/api/v1/evidence/{evidence_id}/files/{source_file_id}/derivatives"
    operation = app.openapi()["paths"][route]["post"]
    assert operation["responses"]["201"]["description"] == "Successful Response"
    assert "multipart/form-data" in operation["requestBody"]["content"]
    response = TestClient(app).post(
        route.format(evidence_id=uuid4(), source_file_id=uuid4()),
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        data={
            "tool_name": "synthetic-tool",
            "tool_version": "1.0",
            "configuration_sha256": "a" * 64,
        },
    )
    assert response.status_code == 401


def test_transformation_lineage_integrity_accepts_rooted_input_output_chain():
    evidence_id = uuid4()
    original_id = uuid4()
    derivative_id = uuid4()
    original = SimpleNamespace(
        id=original_id, file_role="original", original_file_id=None, content_hash="a" * 64
    )
    derivative = SimpleNamespace(
        id=derivative_id, file_role="derivative", original_file_id=original_id, content_hash="b" * 64
    )
    transformation = SimpleNamespace(
        id=uuid4(), input_file_id=original_id, output_file_id=derivative_id,
        configuration_sha256="c" * 64,
    )
    result = _transformation_lineage_integrity([original, derivative], [transformation])
    assert result["valid"] is True
    assert result["transformation_count"] == 1
    assert result["issues"] == []


def test_transformation_lineage_integrity_rejects_non_hex_configuration_digest():
    original_id = uuid4()
    derivative_id = uuid4()
    original = SimpleNamespace(
        id=original_id, file_role="original", original_file_id=None, content_hash="a" * 64
    )
    derivative = SimpleNamespace(
        id=derivative_id, file_role="derivative", original_file_id=original_id, content_hash="b" * 64
    )
    transformation = SimpleNamespace(
        id=uuid4(), input_file_id=original_id, output_file_id=derivative_id,
        configuration_sha256="g" * 64,
    )
    result = _transformation_lineage_integrity([original, derivative], [transformation])
    assert result["valid"] is False
    assert any(issue["code"] == "invalid_configuration_sha256" for issue in result["issues"])


def test_transformation_lineage_integrity_rejects_cycles_and_untracked_derivatives():
    original_id = uuid4()
    first_id = uuid4()
    second_id = uuid4()
    original = SimpleNamespace(
        id=original_id, file_role="original", original_file_id=None, content_hash="a" * 64
    )
    first = SimpleNamespace(
        id=first_id, file_role="derivative", original_file_id=original_id, content_hash="b" * 64
    )
    second = SimpleNamespace(
        id=second_id, file_role="derivative", original_file_id=original_id, content_hash="c" * 64
    )
    orphan = SimpleNamespace(
        id=uuid4(), file_role="derivative", original_file_id=original_id, content_hash="f" * 64
    )
    first_edge = SimpleNamespace(
        id=uuid4(), input_file_id=first_id, output_file_id=second_id, configuration_sha256="d" * 64
    )
    second_edge = SimpleNamespace(
        id=uuid4(), input_file_id=second_id, output_file_id=first_id, configuration_sha256="e" * 64
    )
    result = _transformation_lineage_integrity([original, first, second, orphan], [first_edge, second_edge])
    assert result["valid"] is False
    assert any(item["code"] == "lineage_cycle" for item in result["issues"])
    assert any(item["code"] == "derived_file_without_transformation" for item in result["issues"])



def test_derivative_source_integrity_verifies_streamed_bytes_and_size():
    payload = b"original forensic bytes"
    source = SimpleNamespace(
        id=uuid4(),
        hash_algorithm="sha256",
        content_hash=sha256(payload).hexdigest(),
        size_bytes=len(payload),
        storage_key="tenant/investigation/original.bin",
        storage_version_id="version-1",
    )

    class Storage:
        def iter_chunks(self, key, version_id, *, chunk_bytes):
            assert key == source.storage_key
            assert version_id == source.storage_version_id
            yield payload[:7]
            yield payload[7:]

    _verify_stored_file_integrity(Storage(), source)


def test_derivative_source_integrity_rejects_hash_or_size_mismatch():
    from fastapi import HTTPException
    import pytest

    payload = b"tampered bytes"
    source = SimpleNamespace(
        id=uuid4(),
        hash_algorithm="sha256",
        content_hash=sha256(b"expected bytes").hexdigest(),
        size_bytes=len(payload),
        storage_key="tenant/investigation/original.bin",
        storage_version_id="version-1",
    )

    class Storage:
        def iter_chunks(self, key, version_id, *, chunk_bytes):
            yield payload

    with pytest.raises(HTTPException) as captured:
        _verify_stored_file_integrity(Storage(), source)
    assert captured.value.status_code == 409


def test_derivative_source_integrity_rejects_oversized_storage_stream_early():
    from fastapi import HTTPException
    import pytest

    source = SimpleNamespace(
        id=uuid4(),
        hash_algorithm="sha256",
        content_hash=sha256(b"x").hexdigest(),
        size_bytes=1,
        storage_key="tenant/investigation/original.bin",
        storage_version_id="version-1",
    )

    class Storage:
        def iter_chunks(self, key, version_id, *, chunk_bytes):
            yield b"xx"

    with pytest.raises(HTTPException) as captured:
        _verify_stored_file_integrity(Storage(), source)
    assert captured.value.status_code == 409



def test_storage_recovery_notes_must_be_nonblank_and_are_normalized():
    import pytest
    from pydantic import ValidationError
    from app.api.v1.evidence import EvidenceStorageRecoveryRequest

    valid = EvidenceStorageRecoveryRequest(
        confirmation="ADOPT_VERIFIED_ORPHAN",
        notes="   Recovery approved after digest verification   ",
    )
    assert valid.notes == "Recovery approved after digest verification"

    for notes in ("          ", "short"):
        with pytest.raises(ValidationError):
            EvidenceStorageRecoveryRequest(
                confirmation="ADOPT_VERIFIED_ORPHAN",
                notes=notes,
            )


def test_storage_intent_recovery_accepts_only_the_pinned_builtin_transform_identity():
    import pytest
    from fastapi import HTTPException
    from app.api.v1.evidence import _verify_storage_intent_transform

    valid = SimpleNamespace(
        tool_name="mosaic.text_utf8_normalize",
        tool_version="1.0.0",
        execution_attestation="docker_allowlisted_no_network_readonly_root",
        runner_image_digest="sha256:" + "a" * 64,
        configuration_sha256="b" * 64,
    )
    _verify_storage_intent_transform(valid)

    for field, value in (
        ("tool_name", "arbitrary.shell.command"),
        ("tool_version", "9.9.9"),
        ("execution_attestation", "operator_declared_external_execution"),
        ("runner_image_digest", "mutable:latest"),
        ("configuration_sha256", "not-a-digest"),
    ):
        candidate = SimpleNamespace(**vars(valid))
        setattr(candidate, field, value)
        with pytest.raises(HTTPException) as rejected:
            _verify_storage_intent_transform(candidate)
        assert rejected.value.status_code == 409


def test_storage_intent_recovery_requires_exact_provider_version_and_verified_digest():
    from fastapi import HTTPException
    import pytest

    payload = b"orphaned transformed bytes"
    intent = SimpleNamespace(
        id=uuid4(),
        storage_backend="s3",
        storage_key="tenant/investigation/derivative.bin",
        expected_sha256=sha256(payload).hexdigest(),
        expected_size_bytes=len(payload),
    )

    class Storage:
        def __init__(self, content):
            self.content = content
            self.requested = None

        def exists(self, key, version_id):
            self.requested = (key, version_id)
            return True

        def iter_chunks(self, key, version_id, *, chunk_bytes):
            assert (key, version_id) == self.requested
            yield self.content[:5]
            yield self.content[5:]

    storage = Storage(payload)
    verified = _verify_storage_intent_object(storage, intent, "version-exact-7")
    assert verified == {"sha256": sha256(payload).hexdigest(), "size_bytes": len(payload)}
    assert storage.requested == (intent.storage_key, "version-exact-7")

    with pytest.raises(HTTPException) as missing_version:
        _verify_storage_intent_object(storage, intent, None)
    assert missing_version.value.status_code == 422

    with pytest.raises(HTTPException) as null_version:
        _verify_storage_intent_object(storage, intent, "null")
    assert null_version.value.status_code == 422


def test_storage_intent_recovery_rejects_mismatch_and_oversized_content():
    from fastapi import HTTPException
    import pytest

    expected = b"expected bytes"
    intent = SimpleNamespace(
        id=uuid4(),
        storage_backend="filesystem",
        storage_key="tenant/investigation/derivative.bin",
        expected_sha256=sha256(expected).hexdigest(),
        expected_size_bytes=len(expected),
    )

    class Storage:
        def __init__(self, content):
            self.content = content

        def exists(self, key, version_id):
            return True

        def iter_chunks(self, key, version_id, *, chunk_bytes):
            yield self.content

    with pytest.raises(HTTPException) as mismatch:
        _verify_storage_intent_object(Storage(b"tampered bytes"), intent, None)
    assert mismatch.value.status_code == 409

    with pytest.raises(HTTPException) as unsupported_version:
        _verify_storage_intent_object(Storage(expected), intent, "unexpected-version")
    assert unsupported_version.value.status_code == 422

    with pytest.raises(HTTPException) as too_large:
        _verify_storage_intent_object(Storage(expected + b"x"), intent, None)
    assert too_large.value.status_code == 409


def test_storage_intent_recovery_rejects_missing_objects_and_invalid_metadata():
    from fastapi import HTTPException
    import pytest

    intent = SimpleNamespace(
        id=uuid4(),
        storage_backend="filesystem",
        storage_key="tenant/investigation/derivative.bin",
        expected_sha256="g" * 64,
        expected_size_bytes=5,
    )

    class MissingStorage:
        def exists(self, key, version_id):
            return False

        def iter_chunks(self, key, version_id, *, chunk_bytes):
            raise AssertionError("Non deve leggere un oggetto assente")
            yield b""

    with pytest.raises(HTTPException) as invalid_metadata:
        _verify_storage_intent_object(MissingStorage(), intent, None)
    assert invalid_metadata.value.status_code == 409

    intent.expected_sha256 = sha256(b"data").hexdigest()
    with pytest.raises(HTTPException) as missing_object:
        _verify_storage_intent_object(MissingStorage(), intent, None)
    assert missing_object.value.status_code == 409


def test_storage_write_intent_recovery_route_is_owner_mfa_protected_and_authenticated():
    route = "/api/v1/evidence/storage-write-intents/{intent_id}/recover"
    operation = app.openapi()["paths"][route]["post"]
    assert operation["responses"]["201"]["description"] == "Successful Response"
    response = TestClient(app).post(
        route.format(intent_id=uuid4()),
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={
            "confirmation": "ADOPT_VERIFIED_ORPHAN",
            "notes": "Synthetic recovery test note",
        },
    )
    assert response.status_code == 401



def test_storage_orphan_recovery_requires_owner_role_and_verified_mfa():
    from fastapi import HTTPException
    import pytest
    from app.api.v1.evidence import _require_storage_recovery_owner

    owner = SimpleNamespace(
        mfa_verified=True,
        memberships=(SimpleNamespace(role_code="Owner", status="active"),),
    )
    _require_storage_recovery_owner(owner)

    admin = SimpleNamespace(
        mfa_verified=True,
        memberships=(SimpleNamespace(role_code="Admin", status="active"),),
    )
    with pytest.raises(HTTPException) as not_owner:
        _require_storage_recovery_owner(admin)
    assert not_owner.value.status_code == 403

    owner_without_mfa = SimpleNamespace(
        mfa_verified=False,
        memberships=(SimpleNamespace(role_code="Owner", status="active"),),
    )
    with pytest.raises(HTTPException) as no_mfa:
        _require_storage_recovery_owner(owner_without_mfa)
    assert no_mfa.value.status_code == 403



def test_storage_recovery_candidate_listing_is_read_only_and_authenticated():
    route = "/api/v1/evidence/storage-write-intents/recovery-candidates"
    operation = app.openapi()["paths"][route]["get"]
    assert operation["responses"]["200"]["description"] == "Successful Response"
    response = TestClient(app).get(
        route,
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401


def test_storage_intent_recovery_is_idempotent_after_committed_adoption():
    import inspect
    from app.api.v1.evidence import (
        recover_evidence_storage_write_intent,
        execute_evidence_transformation,
    )

    recovery = inspect.getsource(recover_evidence_storage_write_intent)
    transform = inspect.getsource(execute_evidence_transformation)
    assert "EvidenceTransformation.write_intent_id == intent.id" in recovery
    assert "idempotent_replay" in recovery
    assert "response.status_code = 200" in recovery
    assert "verified_existing = _verify_storage_intent_object(" in recovery
    assert "existing_transformation.write_intent_id" not in recovery
    assert "write_intent_id=intent.id" in recovery
    assert "write_intent_id=write_intent.id" in transform
    assert "adottato solo parzialmente" in recovery
    assert "non corrispondono: recupero bloccato" in recovery



def test_recovery_replay_requires_exactly_one_valid_custody_event():
    import inspect
    from app.api.v1.evidence import (
        _verify_recovery_custody_record,
        recover_evidence_storage_write_intent,
    )

    recovery_source = inspect.getsource(recover_evidence_storage_write_intent)
    assert "select(CustodyEvent)" in recovery_source
    assert "_verify_recovery_custody_record(" in recovery_source
    assert "catena di custodia non documenta" in recovery_source

    intent_id = uuid4()
    output_id = uuid4()
    evidence_id = uuid4()
    event = SimpleNamespace(
        id=uuid4(),
        evidence_id=evidence_id,
        actor_reference="owner-1",
        event_type="evidence_derivative_recovered",
        details={"write_intent_id": str(intent_id), "derivative_file_id": str(output_id)},
        occurred_at=datetime.now(timezone.utc),
        previous_hash=None,
        event_hash="",
    )
    body = {
        "event_id": str(event.id),
        "evidence_id": str(evidence_id),
        "actor_reference": event.actor_reference,
        "event_type": event.event_type,
        "details": event.details,
        "occurred_at": event.occurred_at.isoformat(),
        "previous_hash": None,
    }
    event.event_hash = sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert _verify_recovery_custody_record([event], evidence_id, intent_id, output_id)
    assert not _verify_recovery_custody_record([], evidence_id, intent_id, output_id)
    assert not _verify_recovery_custody_record([event], evidence_id, uuid4(), output_id)
    assert not _verify_recovery_custody_record([event, event], evidence_id, intent_id, output_id)


def test_transform_finalization_serializes_against_manual_orphan_recovery():
    import inspect
    from app.api.v1.evidence import execute_evidence_transformation

    source = inspect.getsource(execute_evidence_transformation)
    intent_lock = source.index("select(EvidenceStorageWriteIntent)")
    recovered_check = source.index("already_recovered")
    evidence_lock = source.index("select(Evidence).where(")
    assert intent_lock < recovered_check < evidence_lock
    assert "EvidenceFile.id == derivative_id" in source
    assert "Il derivato è già stato adottato tramite recupero." in source




def test_evidence_provenance_exports_recorded_execution_attestation_and_intent():
    import inspect
    from app.api.v1.evidence import get_evidence_provenance

    source = inspect.getsource(get_evidence_provenance)
    assert '"execution_attestation": item.execution_attestation' in source
    assert '"runner_image_digest": item.runner_image_digest' in source
    assert '"write_intent_id": str(item.write_intent_id) if item.write_intent_id else None' in source
    assert '"execution_attestation": "operator_declared_external_execution"' not in source


def test_manual_recovery_and_automatic_transform_share_lock_order():
    import inspect
    from app.api.v1.evidence import (
        execute_evidence_transformation,
        recover_evidence_storage_write_intent,
    )

    for operation in (recover_evidence_storage_write_intent, execute_evidence_transformation):
        source = inspect.getsource(operation)
        intent_lock = source.index("select(EvidenceStorageWriteIntent)")
        evidence_lock = source.index("select(Evidence).where(")
        assert intent_lock < evidence_lock
        assert ".with_for_update()" in source[intent_lock:evidence_lock]
        assert ".with_for_update()" in source[evidence_lock:]


def test_storage_object_content_verification_uses_exact_s3_version_and_checks_digest():
    import pytest
    from fastapi import HTTPException

    payload = b"verified manual derivative"
    digest = sha256(payload).hexdigest()

    class Storage:
        def __init__(self, content):
            self.content = content
            self.calls = []

        def exists(self, key, version_id):
            self.calls.append(("exists", key, version_id))
            return True

        def iter_chunks(self, key, version_id, *, chunk_bytes):
            self.calls.append(("iter_chunks", key, version_id))
            yield self.content[:7]
            yield self.content[7:]

    storage = Storage(payload)
    result = _verify_storage_object_content(
        storage,
        storage_backend="s3",
        storage_key="tenant/case/derivative.bin",
        expected_sha256=digest,
        expected_size_bytes=len(payload),
        version_id=" exact-version-9 ",
        reference_id="test-manual-derivative",
    )
    assert result == {"sha256": digest, "size_bytes": len(payload)}
    assert storage.calls == [
        ("exists", "tenant/case/derivative.bin", "exact-version-9"),
        ("iter_chunks", "tenant/case/derivative.bin", "exact-version-9"),
    ]

    with pytest.raises(HTTPException) as missing_version:
        _verify_storage_object_content(
            storage,
            storage_backend="s3",
            storage_key="tenant/case/derivative.bin",
            expected_sha256=digest,
            expected_size_bytes=len(payload),
            version_id=None,
            reference_id="test-manual-derivative",
        )
    assert missing_version.value.status_code == 422

    with pytest.raises(HTTPException) as blank_version:
        _verify_storage_object_content(
            storage,
            storage_backend="s3",
            storage_key="tenant/case/derivative.bin",
            expected_sha256=digest,
            expected_size_bytes=len(payload),
            version_id="   ",
            reference_id="test-manual-derivative",
        )
    assert blank_version.value.status_code == 422

    with pytest.raises(HTTPException) as mismatch:
        _verify_storage_object_content(
            Storage(b"tampered derivative"),
            storage_backend="s3",
            storage_key="tenant/case/derivative.bin",
            expected_sha256=digest,
            expected_size_bytes=len(payload),
            version_id="exact-version-9",
            reference_id="test-manual-derivative",
        )
    assert mismatch.value.status_code == 409


def test_original_upload_endpoint_verifies_persisted_bytes_before_database_registration():
    import inspect
    from app.api.v1.evidence import upload_evidence

    source = inspect.getsource(upload_evidence)
    verification = source.index("_verify_storage_object_content(")
    evidence_insert = source.index("record = Evidence(")
    assert verification < evidence_insert
    assert "storage_backend=storage.backend_name" in source[verification:evidence_insert]
    assert "storage_key=storage_key" in source[verification:evidence_insert]
    assert "expected_sha256=digest.hexdigest()" in source[verification:evidence_insert]
    assert "expected_size_bytes=size" in source[verification:evidence_insert]
    assert "version_id=stored_object.version_id" in source[verification:evidence_insert]


def test_manual_derivative_endpoint_validates_lineage_and_verifies_persisted_bytes():
    import inspect
    from app.api.v1.evidence import create_evidence_derivative

    source = inspect.getsource(create_evidence_derivative)
    assert 'source.file_role not in {"original", "normalized", "derivative"}' in source
    assert 'root_original_id = source.id if source.file_role == "original" else source.original_file_id' in source
    assert "if root_original_id is None:" in source
    assert "verified_output = _verify_storage_object_content(" in source
    assert "version_id=stored_object.version_id" in source
    assert "expected_sha256=digest.hexdigest()" in source
    assert "expected_size_bytes=size" in source
    assert "db.rollback()" in source

def test_s3_recovery_verifies_the_selected_object_version_not_the_latest():
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from botocore.exceptions import ClientError
    from app.storage.evidence import S3EvidenceStorage

    class Body:
        def __init__(self, value):
            self.value = value

        def iter_chunks(self, chunk_size=1024):
            for offset in range(0, len(self.value), chunk_size):
                yield self.value[offset:offset + chunk_size]

        def close(self):
            pass

    class VersionedS3:
        def __init__(self):
            self.objects = {}
            self.latest = {}
            self.counter = 0
            self.read_versions = []

        def get_bucket_versioning(self, **kwargs):
            return {"Status": "Enabled"}

        def put_object(self, **kwargs):
            self.counter += 1
            version = f"version-{self.counter}"
            value = kwargs["Body"].read()
            self.objects[(kwargs["Key"], version)] = value
            self.latest[kwargs["Key"]] = version
            return {"VersionId": version}

        def head_object(self, **kwargs):
            key = (kwargs["Key"], kwargs.get("VersionId") or self.latest.get(kwargs["Key"]))
            if key not in self.objects:
                raise ClientError(
                    {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
                    "HeadObject",
                )
            return {}

        def get_object(self, **kwargs):
            version = kwargs.get("VersionId") or self.latest.get(kwargs["Key"])
            self.read_versions.append(version)
            key = (kwargs["Key"], version)
            if key not in self.objects:
                raise ClientError(
                    {"Error": {"Code": "NoSuchKey"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
                    "GetObject",
                )
            return {"Body": Body(self.objects[key])}

    client = VersionedS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=True,
    )
    key = "tenant/investigation/derivative.bin"
    first_payload = b"recovered bytes from the recorded version"
    latest_payload = b"later replacement must not be adopted"

    with TemporaryDirectory() as directory:
        first_path = Path(directory) / "first.bin"
        first_path.write_bytes(first_payload)
        first = storage.store_file(
            first_path, key, content_type="application/octet-stream",
            sha256_hex=sha256(first_payload).hexdigest(),
        )
        latest_path = Path(directory) / "latest.bin"
        latest_path.write_bytes(latest_payload)
        latest = storage.store_file(
            latest_path, key, content_type="application/octet-stream",
            sha256_hex=sha256(latest_payload).hexdigest(),
        )

    intent = SimpleNamespace(
        id=uuid4(),
        storage_backend="s3",
        storage_key=key,
        expected_sha256=sha256(first_payload).hexdigest(),
        expected_size_bytes=len(first_payload),
    )
    verified = _verify_storage_intent_object(storage, intent, first.version_id)
    assert verified == {
        "sha256": sha256(first_payload).hexdigest(),
        "size_bytes": len(first_payload),
    }
    assert client.read_versions[-1] == first.version_id
    assert latest.version_id != first.version_id

    from fastapi import HTTPException
    import pytest
    with pytest.raises(HTTPException) as mismatch:
        _verify_storage_intent_object(storage, intent, latest.version_id)
    assert mismatch.value.status_code == 409
    assert client.read_versions[-1] == latest.version_id




def test_recovery_idempotency_requires_custody_details_to_match_write_intent():
    evidence_id = uuid4()
    intent_id = uuid4()
    output_file_id = uuid4()
    occurred_at = datetime.now(timezone.utc)
    expected = {
        "source_file_id": str(uuid4()),
        "source_sha256": "d" * 64,
        "storage_backend": "s3",
        "storage_key": "installation/investigation/output.bin",
        "storage_version_id": "version-exact-1",
        "sha256": "a" * 64,
        "size_bytes": 42,
        "tool_name": "mosaic.text_utf8_normalize",
        "tool_version": "1.0.0",
        "configuration_sha256": "b" * 64,
        "execution_attestation": "docker_allowlisted_no_network_readonly_root",
        "runner_image_digest": "sha256:" + "c" * 64,
        "recovery_method": "manual_owner_adoption_after_digest_and_size_verification",
    }

    def build_event(details):
        event_id = uuid4()
        body = {
            "event_id": str(event_id),
            "evidence_id": str(evidence_id),
            "actor_reference": "synthetic-owner",
            "event_type": "evidence_derivative_recovered",
            "details": details,
            "occurred_at": occurred_at.isoformat(),
            "previous_hash": None,
        }
        event_hash = sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return SimpleNamespace(
            id=event_id,
            actor_reference="synthetic-owner",
            event_type="evidence_derivative_recovered",
            details=details,
            occurred_at=occurred_at,
            previous_hash=None,
            event_hash=event_hash,
        )

    details = {
        "write_intent_id": str(intent_id),
        "derivative_file_id": str(output_file_id),
        **expected,
    }
    valid_event = build_event(details)
    assert _verify_recovery_custody_record(
        [valid_event], evidence_id, intent_id, output_file_id, expected
    ) is True

    altered_details = {**details, "storage_version_id": "different-version"}
    internally_valid_but_mismatched_event = build_event(altered_details)
    assert _verify_recovery_custody_record(
        [internally_valid_but_mismatched_event],
        evidence_id,
        intent_id,
        output_file_id,
        expected,
    ) is False

def test_recovery_idempotency_rejects_duplicate_matching_custody_events():
    evidence_id = uuid4()
    intent_id = uuid4()
    output_file_id = uuid4()
    event_id = uuid4()
    occurred_at = datetime.now(timezone.utc)
    details = {
        "write_intent_id": str(intent_id),
        "derivative_file_id": str(output_file_id),
    }
    body = {
        "event_id": str(event_id),
        "evidence_id": str(evidence_id),
        "actor_reference": "synthetic-owner",
        "event_type": "evidence_derivative_recovered",
        "details": details,
        "occurred_at": occurred_at.isoformat(),
        "previous_hash": None,
    }
    event_hash = sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    event = SimpleNamespace(
        id=event_id,
        actor_reference="synthetic-owner",
        event_type="evidence_derivative_recovered",
        details=details,
        occurred_at=occurred_at,
        previous_hash=None,
        event_hash=event_hash,
    )
    assert _verify_recovery_custody_record(
        [event, event], evidence_id, intent_id, output_file_id, {}
    ) is False



def test_transformation_lineage_rejects_missing_root_original_and_scope_mismatch():
    evidence_id = uuid4()
    installation_id = uuid4()
    other_evidence_id = uuid4()
    original_id = uuid4()
    derivative_id = uuid4()
    original = SimpleNamespace(
        id=original_id,
        evidence_id=evidence_id,
        installation_id=installation_id,
        file_role="original",
        original_file_id=None,
        content_hash="a" * 64,
    )
    derivative = SimpleNamespace(
        id=derivative_id,
        evidence_id=evidence_id,
        installation_id=installation_id,
        file_role="derivative",
        original_file_id=uuid4(),
        content_hash="b" * 64,
    )
    transformation = SimpleNamespace(
        id=uuid4(),
        evidence_id=other_evidence_id,
        installation_id=installation_id,
        input_file_id=original_id,
        output_file_id=derivative_id,
        configuration_sha256="c" * 64,
    )
    result = _transformation_lineage_integrity([original, derivative], [transformation])
    codes = {issue["code"] for issue in result["issues"]}
    assert result["valid"] is False
    assert "transformation_scope_mismatch" in codes
    assert "original_reference_mismatch" in codes
    assert "missing_or_invalid_root_original" in codes


def test_transformation_lineage_rejects_duplicate_file_and_transformation_ids():
    evidence_id = uuid4()
    installation_id = uuid4()
    original_id = uuid4()
    derivative_id = uuid4()
    transformation_id = uuid4()
    original = SimpleNamespace(
        id=original_id, evidence_id=evidence_id, installation_id=installation_id,
        file_role="original", original_file_id=None, content_hash="a" * 64,
    )
    derivative = SimpleNamespace(
        id=derivative_id, evidence_id=evidence_id, installation_id=installation_id,
        file_role="derivative", original_file_id=original_id, content_hash="b" * 64,
    )
    transformation = SimpleNamespace(
        id=transformation_id, evidence_id=evidence_id, installation_id=installation_id,
        input_file_id=original_id, output_file_id=derivative_id, configuration_sha256="c" * 64,
    )
    duplicate_original = SimpleNamespace(**vars(original))
    duplicate_transformation = SimpleNamespace(**vars(transformation))
    result = _transformation_lineage_integrity(
        [original, duplicate_original, derivative],
        [transformation, duplicate_transformation],
    )
    codes = {issue["code"] for issue in result["issues"]}
    assert result["valid"] is False
    assert "duplicate_file_id" in codes
    assert "duplicate_transformation_id" in codes


def test_transformation_lineage_cycle_detection_handles_deep_graph_without_recursion():
    evidence_id = uuid4()
    installation_id = uuid4()
    original_id = uuid4()
    original = SimpleNamespace(
        id=original_id, evidence_id=evidence_id, installation_id=installation_id,
        file_role="original", original_file_id=None, content_hash="a" * 64,
    )
    files = [original]
    transformations = []
    previous_id = original_id
    for index in range(1200):
        output_id = uuid4()
        files.append(SimpleNamespace(
            id=output_id, evidence_id=evidence_id, installation_id=installation_id,
            file_role="derivative", original_file_id=original_id,
            content_hash=f"{index + 1:064x}",
        ))
        transformations.append(SimpleNamespace(
            id=uuid4(), evidence_id=evidence_id, installation_id=installation_id,
            input_file_id=previous_id, output_file_id=output_id,
            configuration_sha256="c" * 64,
        ))
        previous_id = output_id

    result = _transformation_lineage_integrity(files, transformations)
    assert result["valid"] is True
    assert result["transformation_count"] == 1200



def test_custody_chain_tip_query_uses_hash_successors_not_timestamps():
    from sqlalchemy.dialects import postgresql
    from app.api.v1.evidence import _custody_chain_tip_statement

    evidence = SimpleNamespace(id=uuid4(), installation_id=uuid4())
    statement = _custody_chain_tip_statement(evidence)
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert "NOT (EXISTS" in sql
    assert "previous_hash" in sql
    assert "ORDER BY" not in sql
    assert "FOR UPDATE" in sql



def test_custody_event_validates_entire_existing_chain_before_append():
    import inspect
    from app.api.v1.evidence import _custody_event

    source = inspect.getsource(_custody_event)
    assert "select(CustodyEvent)" in source
    assert "_order_custody_events(existing_events)" in source
    assert "_custody_chain_integrity(ordered_events, evidence.id)" in source
    assert source.index("_custody_chain_integrity") < source.index("db.add(CustodyEvent(")
    assert "Custody chain integrity check failed" in source


def test_provenance_keeps_invalid_custody_records_visible_without_claiming_order():
    import inspect
    from app.api.v1.evidence import get_evidence_provenance

    source = inspect.getsource(get_evidence_provenance)
    assert "ordered_events, links_valid = _order_custody_events(stored_events)" in source
    assert "events = ordered_events if chain_valid else stored_events" in source
    assert '"custody_event_count": len(stored_events)' in source
    assert '"event_count": len(stored_events)' in source


def test_download_verifies_exact_stored_bytes_before_returning_content():
    import pytest
    from fastapi import HTTPException
    from app.api.v1.evidence import _read_verified_evidence_file

    payload = b"original evidence bytes"
    expected_hash = sha256(payload).hexdigest()

    class Storage:
        def __init__(self, value, exists=True):
            self.value = value
            self.exists_value = exists
            self.read_versions = []

        def exists(self, key, version_id):
            self.read_versions.append(("exists", key, version_id))
            return self.exists_value

        def iter_chunks(self, key, version_id, *, chunk_bytes):
            self.read_versions.append(("read", key, version_id))
            yield self.value[:5]
            yield self.value[5:]

    evidence_file = SimpleNamespace(
        id=uuid4(),
        content_hash=expected_hash,
        hash_algorithm="sha256",
        size_bytes=len(payload),
        storage_key="tenant/case/original.bin",
        storage_version_id="version-exact-4",
    )
    storage = Storage(payload)
    assert _read_verified_evidence_file(storage, evidence_file) == payload
    assert storage.read_versions == [
        ("exists", evidence_file.storage_key, evidence_file.storage_version_id),
        ("read", evidence_file.storage_key, evidence_file.storage_version_id),
    ]

    with pytest.raises(HTTPException) as corrupted:
        _read_verified_evidence_file(Storage(b"tampered evidence"), evidence_file)
    assert corrupted.value.status_code == 409

    with pytest.raises(HTTPException) as missing:
        _read_verified_evidence_file(Storage(payload, exists=False), evidence_file)
    assert missing.value.status_code == 404

    oversized_metadata = SimpleNamespace(**{**vars(evidence_file), "size_bytes": 25 * 1024 * 1024 + 1})
    with pytest.raises(HTTPException) as oversized:
        _read_verified_evidence_file(storage, oversized_metadata)
    assert oversized.value.status_code == 409


def test_both_evidence_download_endpoints_verify_content_before_response():
    import inspect
    from app.api.v1.evidence import download_evidence, download_evidence_file

    for endpoint in (download_evidence, download_evidence_file):
        source = inspect.getsource(endpoint)
        assert "_read_verified_evidence_file(storage, evidence_file)" in source
        assert "return Response(" in source
        assert "StreamingResponse(" not in source
