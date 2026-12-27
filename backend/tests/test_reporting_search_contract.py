from fastapi.testclient import TestClient

from app.postgres_main import app


def test_reporting_and_search_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/investigations/{investigation_id}/report" in paths
    assert "/api/v1/investigations/{investigation_id}/report/export" in paths
    assert "/api/v1/investigations/{investigation_id}/report/export/{export_format}" in paths
    assert "/api/v1/investigations/{investigation_id}/search" in paths
    assert "/api/v1/evidence/{evidence_id}/annotations" in paths


def test_unauthenticated_search_is_rejected_before_data_access():
    from uuid import uuid4
    response = TestClient(app).get(
        f"/api/v1/investigations/{uuid4()}/search",
        params={"q": "mosaic"},
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401


def test_report_export_is_post_only():
    from uuid import uuid4
    response = TestClient(app).get(
        f"/api/v1/investigations/{uuid4()}/report/export",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 405


def test_evidence_export_package_contains_verified_manifests():
    import hashlib
    import io
    import json
    import zipfile
    from types import SimpleNamespace
    from uuid import uuid4

    from app.api.v1.reports import _build_export_zip

    investigation = SimpleNamespace(id=uuid4(), classification_level="confidential")
    report = {
        "evidence": [{
            "id": str(uuid4()),
            "title": "Synthetic evidence",
            "status": "acquired",
            "classification_level": "confidential",
            "original_file": {
                "filename": "synthetic.txt",
                "size_bytes": 8,
                "hash_algorithm": "sha256",
                "content_hash": "a" * 64,
            },
            "annotations": [{"type": "fact", "content": "synthetic"}],
            "files": [{"id": str(uuid4()), "role": "original", "content_hash": "b" * 64}],
            "transformations": [{"id": str(uuid4()), "input_file_id": "input", "output_file_id": "output"}],
            "transformation_lineage_integrity": {"valid": True, "issues": []},
            "custody_chain_integrity": {"valid": True, "event_count": 1},
            "validations": [],
        }],
        "activity_chain_integrity": {
            "valid": True, "event_count": 4, "verified_count": 4, "findings": [],
        },
        "correlations": [
            {"id": str(uuid4()), "source_entity_id": str(uuid4()), "candidate_entity_id": str(uuid4()),
             "method": "shared_identifier", "model_version": None, "score": 0.875,
             "review_status": "pending", "rationale": "Synthetic shared identifier", "created_at": "2026-01-01T00:00:00Z"},
            {"id": str(uuid4()), "source_entity_id": str(uuid4()), "candidate_entity_id": str(uuid4()),
             "method": "shared_identifier", "model_version": None, "score": 1.0,
             "review_status": "accepted", "rationale": "Synthetic analyst review", "created_at": "2026-01-02T00:00:00Z"},
        ],
    }
    package, report_hash, manifest_hash = _build_export_zip(report, investigation)
    with zipfile.ZipFile(package) as archive:
        assert set(archive.namelist()) == {"report.json", "evidence-manifest.json", "manifest.json"}
        report_bytes = archive.read("report.json")
        evidence_manifest_bytes = archive.read("evidence-manifest.json")
        manifest_bytes = archive.read("manifest.json")
        manifest = json.loads(manifest_bytes)
        assert hashlib.sha256(report_bytes).hexdigest() == report_hash
        assert hashlib.sha256(manifest_bytes).hexdigest() == manifest_hash
        files = {item["path"]: item for item in manifest["files"]}
        assert files["report.json"]["sha256"] == report_hash
        assert files["evidence-manifest.json"]["sha256"] == hashlib.sha256(evidence_manifest_bytes).hexdigest()
        evidence_manifest = json.loads(evidence_manifest_bytes)
        assert evidence_manifest["correlation_summary"] == {
            "total": 2, "pending": 1, "accepted": 1, "rejected": 0,
        }
        assert evidence_manifest["audit_chain_integrity"] == {
            "valid": True, "event_count": 4, "verified_count": 4, "finding_count": 0,
        }
        assert evidence_manifest["evidence"][0]["annotation_count"] == 1
        assert evidence_manifest["evidence"][0]["file_count"] == 1
        assert evidence_manifest["evidence"][0]["transformation_count"] == 1
        assert evidence_manifest["evidence"][0]["transformation_lineage_integrity_valid"] is True
        assert evidence_manifest["evidence"][0]["custody_chain_integrity_valid"] is True



def test_report_activity_chain_integrity_detects_broken_links_and_hashes():
    import hashlib
    import json
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from uuid import uuid4

    from app.api.v1.reports import _activity_integrity_export
    from app.security.integrity import investigation_activity_body

    occurred_at = datetime(2026, 12, 15, tzinfo=timezone.utc)
    first = SimpleNamespace(
        id=uuid4(), investigation_id=uuid4(), actor_reference="analyst:test",
        action="investigation.created", details={"synthetic": True},
        occurred_at=occurred_at, previous_hash=None, event_hash="",
    )
    first_body = investigation_activity_body(first)
    first.event_hash = hashlib.sha256(
        b"" + json.dumps(first_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    second = SimpleNamespace(
        id=uuid4(), investigation_id=first.investigation_id, actor_reference="analyst:test",
        action="evidence.added", details={"synthetic": True},
        occurred_at=occurred_at, previous_hash=first.event_hash, event_hash="",
    )
    second_body = investigation_activity_body(second)
    second.event_hash = hashlib.sha256(
        second.previous_hash.encode("ascii")
        + json.dumps(second_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    valid = _activity_integrity_export([first, second])
    assert valid["valid"] is True
    assert valid["event_count"] == 2
    assert valid["verified_count"] == 2
    assert valid["findings"] == []

    second.event_hash = "0" * 64
    invalid = _activity_integrity_export([first, second])
    assert invalid["valid"] is False
    assert invalid["verified_count"] == 1
    assert any(item["code"] == "event_hash_mismatch" for item in invalid["findings"])



def test_provenance_index_links_evidence_files_observations_and_entities_deterministically():
    from uuid import uuid4

    from app.api.v1.reports import _build_provenance_index

    evidence_id, file_id, entity_id, observation_id = [str(uuid4()) for _ in range(4)]
    report = {
        "evidence": [{
            "id": evidence_id, "title": "Synthetic evidence",
            "files": [{
                "id": file_id, "role": "original", "filename": "sample.txt",
                "content_hash": "a" * 64,
            }],
            "transformations": [],
        }],
        "entities": [{
            "id": entity_id, "entity_type": "domain",
            "display_label": "example.test", "resolution_status": "under_review",
        }],
        "observations": [{
            "id": observation_id, "entity_id": entity_id, "evidence_id": evidence_id,
            "observation_kind": "suggestion", "confidence": 0.5,
            "source_reference": "job:synthetic",
        }],
        "relationships": [],
        "correlations": [],
    }

    first = _build_provenance_index(report)
    second = _build_provenance_index(report)
    assert first == second
    assert first["summary"] == {
        "node_count": 4, "edge_count": 3, "evidence_count": 1,
        "file_count": 1, "entity_count": 1, "observation_count": 1,
        "relationship_count": 0, "correlation_count": 0,
    }
    assert {
        (item["source"], item["target"], item["relation"])
        for item in first["edges"]
    } == {
        (f"evidence:{evidence_id}", f"file:{file_id}", "contains_file"),
        (f"evidence:{evidence_id}", f"observation:{observation_id}", "supports_observation"),
        (f"observation:{observation_id}", f"entity:{entity_id}", "describes_entity"),
    }


def test_provenance_index_preserves_storage_write_intent_on_transformation_edge():
    from uuid import uuid4

    from app.api.v1.reports import _build_provenance_index

    evidence_id, source_id, output_id, intent_id = [str(uuid4()) for _ in range(4)]
    report = {
        "evidence": [{
            "id": evidence_id,
            "title": "Recovery replay",
            "files": [],
            "transformations": [{
                "input_file_id": source_id,
                "output_file_id": output_id,
                "tool_name": "mosaic.text_utf8_normalize",
                "tool_version": "1.0.0",
                "configuration_sha256": "a" * 64,
                "execution_attestation": "docker_allowlisted_no_network_readonly_root",
                "write_intent_id": intent_id,
            }],
        }],
        "entities": [],
        "observations": [],
        "relationships": [],
        "correlations": [],
    }

    index = _build_provenance_index(report)
    edge = next(item for item in index["edges"] if item["relation"] == "transformed_into")
    assert edge["write_intent_id"] == intent_id
    assert edge["tool"] == "mosaic.text_utf8_normalize"

def test_zip_export_preserves_transform_attestation_and_write_intent_end_to_end():
    import io
    import json
    import zipfile
    from types import SimpleNamespace
    from uuid import uuid4

    from app.api.v1.reports import _build_export_zip, _build_provenance_index

    evidence_id, source_id, output_id, intent_id = [str(uuid4()) for _ in range(4)]
    transformation = {
        "id": str(uuid4()),
        "input_file_id": source_id,
        "output_file_id": output_id,
        "tool_name": "mosaic.text_utf8_normalize",
        "tool_version": "1.0.0",
        "configuration_sha256": "a" * 64,
        "execution_attestation": "docker_allowlisted_no_network_readonly_root",
        "runner_image_digest": "sha256:" + "b" * 64,
        "write_intent_id": intent_id,
    }
    report = {
        "evidence": [{
            "id": evidence_id,
            "title": "Synthetic transformation",
            "status": "acquired",
            "classification_level": "internal",
            "original_file": {
                "filename": "source.txt",
                "size_bytes": 4,
                "hash_algorithm": "sha256",
                "content_hash": "c" * 64,
            },
            "annotations": [],
            "files": [
                {"id": source_id, "role": "original", "content_hash": "c" * 64},
                {"id": output_id, "role": "derivative", "content_hash": "d" * 64},
            ],
            "transformations": [transformation],
            "transformation_lineage_integrity": {"valid": True, "issues": []},
            "custody_chain_integrity": {"valid": True, "event_count": 1},
            "validations": [],
        }],
        "entities": [],
        "observations": [],
        "relationships": [],
        "correlations": [],
        "activity_chain_integrity": {"valid": True, "event_count": 1, "verified_count": 1, "findings": []},
    }
    report["provenance_index"] = _build_provenance_index(report)
    package, _, _ = _build_export_zip(
        report,
        SimpleNamespace(id=uuid4(), classification_level="internal"),
    )

    with zipfile.ZipFile(package) as archive:
        exported_report = json.loads(archive.read("report.json"))
        exported_manifest = json.loads(archive.read("evidence-manifest.json"))
        package_manifest = json.loads(archive.read("manifest.json"))

    exported_transform = exported_report["evidence"][0]["transformations"][0]
    assert exported_transform["execution_attestation"] == transformation["execution_attestation"]
    assert exported_transform["runner_image_digest"] == transformation["runner_image_digest"]
    assert exported_transform["write_intent_id"] == intent_id

    edge = next(
        item for item in exported_report["provenance_index"]["edges"]
        if item["relation"] == "transformed_into"
    )
    assert edge["execution_attestation"] == transformation["execution_attestation"]
    assert edge["runner_image_digest"] == transformation["runner_image_digest"]
    assert edge["write_intent_id"] == intent_id
    assert exported_manifest["provenance_index"] == report["provenance_index"]["summary"]
    assert package_manifest["package_version"] == "1.1"

