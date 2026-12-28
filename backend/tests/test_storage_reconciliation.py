from datetime import datetime, timezone
import hashlib

from app.security.storage_reconciliation import (
    _verify_expected_contents,
    compare_object_inventory,
    verify_content_digest,
)
from app.storage.evidence import (
    EvidenceObjectVersion,
    FilesystemEvidenceStorage,
    S3EvidenceStorage,
)


def test_inventory_diff_reports_missing_orphaned_and_delete_markers():
    moment = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)
    expected = {
        ("installation-a/case-1/original.bin", "v1"),
        ("installation-a/case-1/missing.bin", "v2"),
    }
    observed = [
        EvidenceObjectVersion(
            key="installation-a/case-1/original.bin",
            version_id="v1",
            size_bytes=100,
            last_modified=moment,
        ),
        EvidenceObjectVersion(
            key="installation-a/case-1/orphan.bin",
            version_id="v9",
            size_bytes=50,
            last_modified=moment,
        ),
        EvidenceObjectVersion(
            key="installation-a/case-1/original.bin",
            version_id="delete-marker-1",
            size_bytes=0,
            last_modified=moment,
            is_delete_marker=True,
        ),
    ]

    result = compare_object_inventory(expected, observed)

    assert result["expected_count"] == 2
    assert result["observed_version_count"] == 2
    assert result["missing"] == [{
        "key": "installation-a/case-1/missing.bin",
        "version_id": "v2",
    }]
    assert result["orphaned"] == [{
        "key": "installation-a/case-1/orphan.bin",
        "version_id": "v9",
        "size_bytes": 50,
        "last_modified": moment.isoformat(),
    }]
    assert len(result["delete_markers"]) == 1


def test_filesystem_inventory_is_scoped_to_requested_installation(tmp_path):
    root = tmp_path / "evidence"
    storage = FilesystemEvidenceStorage(root)
    (root / "installation-a" / "case-1").mkdir(parents=True)
    (root / "installation-a" / "case-1" / "file.bin").write_bytes(b"one")
    (root / "installation-b").mkdir(parents=True)
    (root / "installation-b" / "other.bin").write_bytes(b"two")

    result = list(storage.iter_object_versions("installation-a/"))

    assert len(result) == 1
    assert result[0].key == "installation-a/case-1/file.bin"
    assert result[0].version_id is None
    assert result[0].size_bytes == 3


class PaginatedVersionS3:
    def get_bucket_versioning(self, **kwargs):
        return {"Status": "Enabled"}

    def list_object_versions(self, **kwargs):
        if "KeyMarker" not in kwargs:
            return {
                "Versions": [{
                    "Key": "installation-a/case-1/file-a.bin",
                    "VersionId": "v-a",
                    "Size": 10,
                    "LastModified": datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc),
                }],
                "DeleteMarkers": [{
                    "Key": "installation-a/case-1/file-deleted.bin",
                    "VersionId": "dm-1",
                    "LastModified": datetime(2026, 12, 3, 10, 1, tzinfo=timezone.utc),
                }],
                "IsTruncated": True,
                "NextKeyMarker": "installation-a/case-1/file-b.bin",
                "NextVersionIdMarker": "v-b",
            }
        return {
            "Versions": [{
                "Key": "installation-a/case-1/file-b.bin",
                "VersionId": "v-b",
                "Size": 20,
                "LastModified": datetime(2026, 12, 3, 10, 2, tzinfo=timezone.utc),
            }],
            "DeleteMarkers": [],
            "IsTruncated": False,
        }


def test_s3_inventory_reads_all_version_pages_and_delete_markers():
    storage = S3EvidenceStorage(
        PaginatedVersionS3(),
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
    )

    result = list(storage.iter_object_versions("installation-a/"))

    assert [(item.key, item.version_id) for item in result] == [
        ("installation-a/case-1/file-a.bin", "v-a"),
        ("installation-a/case-1/file-deleted.bin", "dm-1"),
        ("installation-a/case-1/file-b.bin", "v-b"),
    ]
    assert [item.is_delete_marker for item in result] == [False, True, False]


def test_streaming_digest_verification_matches_without_joining_chunks():
    payload = b"MOSAIC evidence bytes" * 1024
    expected = hashlib.sha256(payload).hexdigest()
    result = verify_content_digest(
        (payload[index:index + 37] for index in range(0, len(payload), 37)),
        expected,
    )
    assert result["status"] == "match"
    assert result["size_bytes"] == len(payload)
    assert result["actual_hash"] == expected


def test_streaming_digest_verification_detects_tampering():
    expected = hashlib.sha256(b"original").hexdigest()
    result = verify_content_digest([b"modificato"], expected)
    assert result["status"] == "mismatch"
    assert result["actual_hash"] != expected


def test_streaming_digest_verification_fails_closed_for_unsupported_or_invalid_hash():
    assert verify_content_digest([b"data"], "00", "md5")["status"] == "unsupported_algorithm"
    assert verify_content_digest([b"data"], "00", "sha256")["status"] == "invalid_expected_digest"



class ChunkStorage:
    def __init__(self, objects):
        self.objects = objects

    def iter_chunks(self, key, version_id=None):
        yield from self.objects[(key, version_id)]


def test_reconciliation_verifies_digest_and_size_for_referenced_objects():
    payload = b"immutable original evidence"
    key = "installation-a/case-1/original.bin"
    expected = [{
        "evidence_file_id": "file-1",
        "key": key,
        "version_id": "v1",
        "content_hash": hashlib.sha256(payload).hexdigest(),
        "hash_algorithm": "sha256",
        "size_bytes": len(payload),
    }]
    observed = [EvidenceObjectVersion(
        key=key, version_id="v1", size_bytes=len(payload), last_modified=None,
    )]

    result = _verify_expected_contents(ChunkStorage({(key, "v1"): [payload]}), expected, observed)

    assert result[0]["status"] == "match"
    assert result[0]["actual_size_bytes"] == len(payload)


def test_reconciliation_flags_tampered_content_and_size_mismatch():
    key = "installation-a/case-1/original.bin"
    expected = [{
        "evidence_file_id": "file-2",
        "key": key,
        "version_id": "v2",
        "content_hash": hashlib.sha256(b"original").hexdigest(),
        "hash_algorithm": "sha256",
        "size_bytes": 8,
    }]
    observed = [EvidenceObjectVersion(
        key=key, version_id="v2", size_bytes=9, last_modified=None,
    )]

    result = _verify_expected_contents(ChunkStorage({(key, "v2"): [b"tampered!"]}), expected, observed)

    assert result[0]["status"] == "size_mismatch"
    assert result[0]["actual_hash"] != expected[0]["content_hash"]


def test_reconciliation_does_not_read_objects_missing_from_inventory():
    key = "installation-a/case-1/missing.bin"
    expected = [{
        "evidence_file_id": "file-3",
        "key": key,
        "version_id": "v3",
        "content_hash": hashlib.sha256(b"missing").hexdigest(),
        "hash_algorithm": "sha256",
        "size_bytes": 7,
    }]

    result = _verify_expected_contents(ChunkStorage({}), expected, [])

    assert result == []



def test_read_only_filesystem_provider_does_not_create_missing_root(tmp_path):
    missing_root = tmp_path / "not-created"
    try:
        FilesystemEvidenceStorage(missing_root, read_only=True)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Il provider read-only deve rifiutare una root assente.")
    assert not missing_root.exists()


def test_reconciliation_preserves_invalid_digest_status():
    key = "installation-a/case-1/file.bin"
    expected = [{
        "evidence_file_id": "file-invalid",
        "key": key,
        "version_id": None,
        "content_hash": "not-a-valid-digest",
        "hash_algorithm": "sha256",
        "size_bytes": 4,
    }]
    observed = [EvidenceObjectVersion(
        key=key, version_id=None, size_bytes=4, last_modified=None,
    )]
    result = _verify_expected_contents(ChunkStorage({(key, None): [b"data"]}), expected, observed)
    assert result[0]["status"] == "invalid_expected_digest"



def test_orphan_inspection_calculates_sha256_and_size_without_expected_digest():
    from app.security.storage_reconciliation import _inspect_orphaned_contents

    payload = b"unreferenced object bytes"
    key = "installation-a/case-1/orphan.bin"
    storage = ChunkStorage({(key, "v9"): [payload[:7], payload[7:]]})
    orphaned = [{
        "key": key,
        "version_id": "v9",
        "size_bytes": len(payload),
        "last_modified": None,
    }]

    result = _inspect_orphaned_contents(storage, orphaned)

    assert result == [{
        "key": key,
        "version_id": "v9",
        "status": "readable",
        "algorithm": "sha256",
        "expected_hash": None,
        "actual_hash": hashlib.sha256(payload).hexdigest(),
        "listed_size_bytes": len(payload),
        "actual_size_bytes": len(payload),
        "bytes_inspected": len(payload),
        "last_modified": None,
    }]


def test_orphan_inspection_flags_size_mismatch_without_claiming_hash_match():
    from app.security.storage_reconciliation import _inspect_orphaned_contents

    key = "installation-a/case-1/orphan.bin"
    storage = ChunkStorage({(key, None): [b"actual bytes"]})
    result = _inspect_orphaned_contents(storage, [{
        "key": key,
        "version_id": None,
        "size_bytes": 99,
        "last_modified": None,
    }])

    assert result[0]["status"] == "size_mismatch"
    assert result[0]["expected_hash"] is None
    assert result[0]["actual_hash"] == hashlib.sha256(b"actual bytes").hexdigest()
    assert result[0]["listed_size_bytes"] == 99
    assert result[0]["actual_size_bytes"] == len(b"actual bytes")


def test_orphan_inspection_enforces_per_object_and_total_byte_budgets():
    from app.security.storage_reconciliation import _inspect_orphaned_contents

    key_a = "installation-a/case-1/large-a.bin"
    key_b = "installation-a/case-1/large-b.bin"

    class CountingStorage:
        def __init__(self):
            self.reads = []

        def iter_chunks(self, key, version_id=None):
            self.reads.append((key, version_id))
            yield b"123456"
            yield b"7890"

    storage = CountingStorage()
    result = _inspect_orphaned_contents(
        storage,
        [
            {"key": key_a, "version_id": "v1", "size_bytes": 10, "last_modified": None},
            {"key": key_b, "version_id": "v2", "size_bytes": 10, "last_modified": None},
        ],
        max_object_bytes=20,
        max_total_bytes=12,
    )

    assert result[0]["status"] == "readable"
    assert result[0]["bytes_inspected"] == 10
    assert result[1]["status"] == "inspection_budget_exceeded"
    assert result[1]["bytes_inspected"] == 0
    assert storage.reads == [(key_a, "v1")]

    too_large_storage = CountingStorage()
    too_large = _inspect_orphaned_contents(
        too_large_storage,
        [{"key": key_a, "version_id": "v1", "size_bytes": 21, "last_modified": None}],
        max_object_bytes=20,
        max_total_bytes=100,
    )
    assert too_large[0]["status"] == "inspection_limit_exceeded"
    assert too_large[0]["actual_hash"] is None
    assert too_large_storage.reads == []


def test_orphan_inspection_stops_if_actual_stream_exceeds_object_limit():
    from app.security.storage_reconciliation import _inspect_orphaned_contents

    class OversizedStream:
        def __init__(self):
            self.yielded = 0

        def iter_chunks(self, key, version_id=None):
            self.yielded += 1
            yield b"123456"
            self.yielded += 1
            yield b"789012"

    storage = OversizedStream()
    result = _inspect_orphaned_contents(
        storage,
        [{"key": "installation-a/case-1/object.bin", "version_id": "v1", "size_bytes": 1, "last_modified": None}],
        max_object_bytes=8,
        max_total_bytes=100,
    )
    assert result[0]["status"] == "inspection_limit_exceeded"
    assert result[0]["actual_hash"] is None
    assert result[0]["bytes_inspected"] == 6
    assert storage.yielded == 2


def test_orphan_inspection_reports_read_errors_without_mutating_storage():
    from app.security.storage_reconciliation import _inspect_orphaned_contents

    class BrokenStorage:
        def iter_chunks(self, key, version_id=None):
            raise OSError("provider unavailable")
            yield b""

    result = _inspect_orphaned_contents(BrokenStorage(), [{
        "key": "installation-a/case-1/orphan.bin",
        "version_id": "v9",
        "size_bytes": 12,
        "last_modified": None,
    }])

    assert result[0]["status"] == "error"
    assert result[0]["error_type"] == "OSError"
    assert result[0]["actual_hash"] is None



def test_reconcile_installation_inspects_orphans_only_when_explicitly_requested(monkeypatch):
    from app.security import storage_reconciliation as reconciliation

    payload = b"orphaned but readable"
    orphan = EvidenceObjectVersion(
        key="installation-a/case-1/orphan.bin",
        version_id=None,
        size_bytes=len(payload),
        last_modified=None,
    )

    class ReadOnlyStorage:
        def __init__(self):
            self.read_calls = 0

        def iter_object_versions(self, prefix):
            assert prefix == "00000000-0000-0000-0000-000000000001/"
            return iter([orphan]) if prefix else iter([])

        def iter_chunks(self, key, version_id=None):
            self.read_calls += 1
            yield payload

    storage = ReadOnlyStorage()

    class EmptyS3Storage:
        def iter_object_versions(self, prefix):
            return iter([])

        def iter_chunks(self, key, version_id=None):
            raise AssertionError("S3 vuoto non deve leggere contenuti")

    monkeypatch.setattr(
        reconciliation,
        "_expected_records_by_provider",
        lambda installation_id: {"filesystem": [], "s3": []},
    )
    monkeypatch.setattr(
        reconciliation,
        "create_evidence_storage",
        lambda backend, read_only=False: storage if backend == "filesystem" else EmptyS3Storage(),
    )
    monkeypatch.setenv("MOSAIC_S3_BUCKET", "test-bucket")

    default_report = reconciliation.reconcile_installation(
        __import__("uuid").UUID("00000000-0000-0000-0000-000000000001")
    )
    assert storage.read_calls == 0
    filesystem_default = next(
        item for item in default_report["providers"] if item["backend"] == "filesystem"
    )
    assert filesystem_default["orphan_content_inspection"] == "not_requested"
    assert filesystem_default["orphan_content_checks"] == []

    inspected_report = reconciliation.reconcile_installation(
        __import__("uuid").UUID("00000000-0000-0000-0000-000000000001"),
        inspect_orphans=True,
    )
    assert storage.read_calls == 1
    filesystem_inspected = next(
        item for item in inspected_report["providers"] if item["backend"] == "filesystem"
    )
    assert filesystem_inspected["orphan_content_inspection"] == "completed"
    assert filesystem_inspected["orphan_content_checks"][0]["actual_hash"] == hashlib.sha256(payload).hexdigest()



def test_write_intent_correlates_orphan_only_after_digest_and_size_inspection():
    from app.security.storage_reconciliation import correlate_orphaned_write_intents

    payload = b"durable intent output"
    digest = hashlib.sha256(payload).hexdigest()
    key = "installation-a/case-1/normalized.bin"
    intent = {
        "intent_id": "intent-1",
        "output_file_id": "output-1",
        "key": key,
        "expected_sha256": digest,
        "expected_size_bytes": len(payload),
    }
    orphan = {"key": key, "version_id": "v9", "size_bytes": len(payload)}
    inspection = {
        "key": key,
        "version_id": "v9",
        "status": "readable",
        "actual_hash": digest,
        "actual_size_bytes": len(payload),
    }
    result = correlate_orphaned_write_intents(
        [orphan],
        [intent],
        [inspection],
        [EvidenceObjectVersion(key, "v9", len(payload), None)],
    )

    assert result["orphan_write_intent_matches"][0]["status"] == "content_matches_intent"
    assert result["orphan_write_intent_matches"][0]["automatic_recovery"] is False
    assert result["unmatched_write_intents"] == []


def test_write_intent_does_not_match_when_provider_inventory_size_is_inconsistent():
    from app.security.storage_reconciliation import correlate_orphaned_write_intents

    payload = b"expected normalized output"
    digest = hashlib.sha256(payload).hexdigest()
    key = "installation-a/case-1/normalized.bin"
    intent = {
        "intent_id": "intent-inventory-mismatch",
        "output_file_id": "output-inventory-mismatch",
        "key": key,
        "expected_sha256": digest,
        "expected_size_bytes": len(payload),
    }
    # I byte letti corrispondono all'intento, ma la dimensione pubblicata
    # dall'inventario provider non corrisponde a quella effettiva.
    orphan = {"key": key, "version_id": "v10", "size_bytes": len(payload) + 1}
    inspection = {
        "key": key,
        "version_id": "v10",
        "status": "size_mismatch",
        "actual_hash": digest,
        "actual_size_bytes": len(payload),
    }

    result = correlate_orphaned_write_intents(
        [orphan],
        [intent],
        [inspection],
        [EvidenceObjectVersion(key, "v10", len(payload) + 1, None)],
    )

    assert result["orphan_write_intent_matches"][0]["status"] == "inventory_metadata_mismatch"
    assert result["orphan_write_intent_matches"][0]["automatic_recovery"] is False


def test_write_intent_flags_digest_mismatch_and_unobserved_object_without_mutation():
    from app.security.storage_reconciliation import correlate_orphaned_write_intents

    key = "installation-a/case-1/normalized.bin"
    intent = {
        "intent_id": "intent-2",
        "output_file_id": "output-2",
        "key": key,
        "expected_sha256": hashlib.sha256(b"expected").hexdigest(),
        "expected_size_bytes": 8,
    }
    orphan = {"key": key, "version_id": None, "size_bytes": 8}
    inspection = {
        "key": key,
        "version_id": None,
        "status": "readable",
        "actual_hash": hashlib.sha256(b"tampered").hexdigest(),
        "actual_size_bytes": 8,
    }
    mismatch = correlate_orphaned_write_intents(
        [orphan], [intent], [inspection],
        [EvidenceObjectVersion(key, None, 8, None)],
    )
    assert mismatch["orphan_write_intent_matches"][0]["status"] == "digest_mismatch"

    absent = correlate_orphaned_write_intents([], [intent], [], [])
    assert absent["unmatched_write_intents"][0]["status"] == "object_not_observed"
    assert absent["unmatched_write_intents"][0]["automatic_recovery"] is False


def test_write_intent_does_not_choose_between_multiple_orphan_s3_versions():
    from app.security.storage_reconciliation import correlate_orphaned_write_intents

    payload = b"same bytes uploaded as two S3 versions"
    digest = hashlib.sha256(payload).hexdigest()
    key = "installation-a/case-1/normalized.bin"
    intent = {
        "intent_id": "intent-multiple-versions",
        "output_file_id": "output-multiple-versions",
        "key": key,
        "expected_sha256": digest,
        "expected_size_bytes": len(payload),
    }
    orphaned = [
        {"key": key, "version_id": "version-a", "size_bytes": len(payload)},
        {"key": key, "version_id": "version-b", "size_bytes": len(payload)},
    ]
    inspections = [
        {
            "key": key,
            "version_id": version_id,
            "status": "readable",
            "actual_hash": digest,
            "actual_size_bytes": len(payload),
        }
        for version_id in ("version-a", "version-b")
    ]
    observed = [
        EvidenceObjectVersion(key, version_id, len(payload), None)
        for version_id in ("version-a", "version-b")
    ]

    result = correlate_orphaned_write_intents(orphaned, [intent], inspections, observed)

    matches = result["orphan_write_intent_matches"]
    assert [item["version_id"] for item in matches] == ["version-a", "version-b"]
    assert all(
        item["status"] == "multiple_versions_require_explicit_selection"
        and item["automatic_recovery"] is False
        for item in matches
    )
    assert result["unmatched_write_intents"] == []


def test_write_intent_correlation_preserves_inspection_limit_statuses():
    from app.security.storage_reconciliation import correlate_orphaned_write_intents

    key = "installation-a/case-1/normalized.bin"
    intent = {
        "intent_id": "intent-limited",
        "output_file_id": "output-limited",
        "key": key,
        "expected_sha256": hashlib.sha256(b"expected").hexdigest(),
        "expected_size_bytes": 8,
    }
    observed = [EvidenceObjectVersion(key, "v-limit", 8, None)]
    for inspection_status in ("inspection_limit_exceeded", "inspection_budget_exceeded"):
        result = correlate_orphaned_write_intents(
            [{"key": key, "version_id": "v-limit", "size_bytes": 8}],
            [intent],
            [{
                "key": key,
                "version_id": "v-limit",
                "status": inspection_status,
                "actual_hash": None,
                "actual_size_bytes": None,
            }],
            observed,
        )
        match = result["orphan_write_intent_matches"][0]
        assert match["status"] == inspection_status
        assert match["automatic_recovery"] is False


def test_reconcile_shares_orphan_inspection_budget_across_storage_providers(monkeypatch):
    from uuid import UUID
    from app.security import storage_reconciliation as reconciliation

    installation_id = UUID("00000000-0000-0000-0000-000000000001")

    class TwoProviderStorage:
        def __init__(self):
            self.reads = []

        def iter_object_versions(self, prefix):
            return iter([
                EvidenceObjectVersion(
                    key=f"{prefix}orphan.bin",
                    version_id=None,
                    size_bytes=10,
                    last_modified=None,
                )
            ])

        def iter_chunks(self, key, version_id=None):
            self.reads.append((key, version_id))
            yield b"123456"
            yield b"7890"

    storage = TwoProviderStorage()
    monkeypatch.setattr(
        reconciliation,
        "_expected_records_by_provider",
        lambda installation_id: {"filesystem": [], "s3": []},
    )
    monkeypatch.setattr(
        reconciliation,
        "_write_intents_by_provider",
        lambda installation_id: {"filesystem": [], "s3": []},
    )
    monkeypatch.setattr(
        reconciliation,
        "create_evidence_storage",
        lambda backend, read_only=False: storage,
    )
    monkeypatch.setattr(reconciliation, "MAX_ORPHAN_INSPECTION_TOTAL_BYTES", 12)
    monkeypatch.setenv("MOSAIC_S3_BUCKET", "test-bucket")

    report = reconciliation.reconcile_installation(
        installation_id,
        inspect_orphans=True,
    )
    filesystem = next(item for item in report["providers"] if item["backend"] == "filesystem")
    s3 = next(item for item in report["providers"] if item["backend"] == "s3")

    assert filesystem["orphan_content_checks"][0]["status"] == "readable"
    assert filesystem["orphan_content_checks"][0]["bytes_inspected"] == 10
    assert s3["orphan_content_checks"][0]["status"] == "inspection_budget_exceeded"
    assert s3["orphan_content_checks"][0]["bytes_inspected"] == 0
    assert storage.reads == [("00000000-0000-0000-0000-000000000001/orphan.bin", None)]


def test_inventory_flags_duplicate_provider_versions_and_metadata_conflicts():
    moment = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    key = "installation-a/case-1/evidence.bin"
    observed = [
        EvidenceObjectVersion(key, "version-1", 10, moment),
        EvidenceObjectVersion(key, "version-1", 11, moment),
    ]

    result = compare_object_inventory({(key, "version-1")}, observed)

    assert result["observed_version_count"] == 2
    assert result["duplicate_observations"] == [{
        "key": key,
        "version_id": "version-1",
        "observation_count": 2,
        "metadata_conflict": True,
    }]


def test_inventory_duplicate_observation_with_same_metadata_is_still_reported():
    moment = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    key = "installation-a/case-1/evidence.bin"
    item = EvidenceObjectVersion(key, "version-1", 10, moment)

    result = compare_object_inventory({(key, "version-1")}, [item, item])

    assert result["duplicate_observations"][0]["metadata_conflict"] is False
    assert result["duplicate_observations"][0]["observation_count"] == 2



def test_referenced_content_verification_skips_objects_above_per_object_limit():
    from app.security.storage_reconciliation import _verify_expected_contents

    key = "installation-a/case-1/large.bin"
    class NoReadStorage:
        def iter_chunks(self, *_args):
            raise AssertionError("Il contenuto oltre il limite non deve essere letto")
            yield b""

    result = _verify_expected_contents(
        NoReadStorage(),
        [{
            "evidence_file_id": "large-file", "key": key, "version_id": "v1",
            "content_hash": hashlib.sha256(b"x").hexdigest(),
            "hash_algorithm": "sha256", "size_bytes": 11,
        }],
        [EvidenceObjectVersion(key, "v1", 11, None)],
        max_object_bytes=10,
        max_total_bytes=100,
    )

    assert result[0]["status"] == "verification_limit_exceeded"
    assert result[0]["bytes_inspected"] == 0


def test_referenced_content_verification_enforces_total_streaming_budget():
    from app.security.storage_reconciliation import _verify_expected_contents

    payload = b"123456"
    key_a = "installation-a/case-1/a.bin"
    key_b = "installation-a/case-1/b.bin"
    class CountingStorage:
        def __init__(self):
            self.reads = []
        def iter_chunks(self, key, version_id=None):
            self.reads.append((key, version_id))
            yield payload

    storage = CountingStorage()
    records = [{
        "evidence_file_id": name, "key": key, "version_id": "v1",
        "content_hash": hashlib.sha256(payload).hexdigest(),
        "hash_algorithm": "sha256", "size_bytes": len(payload),
    } for name, key in [("a", key_a), ("b", key_b)]]
    observed = [
        EvidenceObjectVersion(key_a, "v1", len(payload), None),
        EvidenceObjectVersion(key_b, "v1", len(payload), None),
    ]

    result = _verify_expected_contents(
        storage, records, observed, max_object_bytes=10, max_total_bytes=8,
    )

    assert result[0]["status"] == "match"
    assert result[1]["status"] == "verification_budget_exceeded"
    assert storage.reads == [(key_a, "v1")]


def test_streaming_digest_stops_before_hashing_chunk_over_limit():
    result = verify_content_digest([b"1234", b"5678"], hashlib.sha256(b"12345678").hexdigest(), max_bytes=5)

    assert result["status"] == "verification_limit_exceeded"
    assert result["bytes_inspected"] == 4
    assert "actual_hash" not in result



def test_s3_inventory_rejects_keys_outside_requested_installation_prefix():
    class EscapingPrefixS3:
        def get_bucket_versioning(self, **kwargs):
            return {"Status": "Enabled"}

        def list_object_versions(self, **kwargs):
            return {
                "Versions": [{
                    "Key": "installation-b/case-1/secret.bin",
                    "VersionId": "v1",
                    "Size": 10,
                    "LastModified": datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc),
                }],
                "DeleteMarkers": [],
                "IsTruncated": False,
            }

    storage = S3EvidenceStorage(
        EscapingPrefixS3(),
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
    )

    try:
        list(storage.iter_object_versions("installation-a/"))
    except RuntimeError as exc:
        assert "fuori dal prefisso" in str(exc)
    else:
        raise AssertionError("L'inventario non deve accettare chiavi fuori installazione.")


def test_s3_inventory_rejects_null_version_ids():
    class NullVersionS3:
        def get_bucket_versioning(self, **kwargs):
            return {"Status": "Enabled"}

        def list_object_versions(self, **kwargs):
            return {
                "Versions": [{
                    "Key": "installation-a/case-1/legacy.bin",
                    "VersionId": "null",
                    "Size": 10,
                    "LastModified": datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc),
                }],
                "DeleteMarkers": [],
                "IsTruncated": False,
            }

    storage = S3EvidenceStorage(
        NullVersionS3(),
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
    )

    try:
        list(storage.iter_object_versions("installation-a/"))
    except RuntimeError as exc:
        assert "VersionId null" in str(exc)
    else:
        raise AssertionError("Una versione null non deve essere trattata come versione immutabile.")



def test_referenced_content_budget_is_shared_across_filesystem_and_s3(monkeypatch):
    from uuid import UUID
    from app.security import storage_reconciliation as reconciliation

    installation_id = UUID("00000000-0000-0000-0000-000000000001")
    payload = b"1234567890"
    digest = hashlib.sha256(payload).hexdigest()
    records = {
        backend: [{
            "evidence_file_id": f"{backend}-file",
            "key": f"{installation_id}/evidence.bin",
            "version_id": "v1" if backend == "s3" else None,
            "content_hash": digest,
            "hash_algorithm": "sha256",
            "size_bytes": len(payload),
        }]
        for backend in ("filesystem", "s3")
    }

    class TwoProviderStorage:
        def __init__(self):
            self.reads = []

        def iter_object_versions(self, prefix):
            backend = "s3" if self.current_backend == "s3" else "filesystem"
            record = records[backend][0]
            return iter([EvidenceObjectVersion(
                record["key"], record["version_id"], len(payload), None,
            )])

        def iter_chunks(self, key, version_id=None):
            self.reads.append((self.current_backend, key, version_id))
            yield payload

    storage = TwoProviderStorage()
    monkeypatch.setattr(reconciliation, "_expected_records_by_provider", lambda _id: records)
    monkeypatch.setattr(reconciliation, "_write_intents_by_provider", lambda _id: {"filesystem": [], "s3": []})
    monkeypatch.setattr(reconciliation, "MAX_REFERENCED_CONTENT_TOTAL_BYTES", 15)

    def create_storage(backend, read_only=False):
        storage.current_backend = backend
        return storage

    monkeypatch.setattr(reconciliation, "create_evidence_storage", create_storage)
    monkeypatch.setenv("MOSAIC_S3_BUCKET", "test-bucket")

    report = reconciliation.reconcile_installation(installation_id)
    filesystem = next(item for item in report["providers"] if item["backend"] == "filesystem")
    s3 = next(item for item in report["providers"] if item["backend"] == "s3")

    assert filesystem["content_checks"][0]["status"] == "match"
    assert s3["content_checks"][0]["status"] == "verification_budget_exceeded"
    assert storage.reads == [("filesystem", f"{installation_id}/evidence.bin", None)]


def test_filesystem_inventory_rejects_file_symlinks(tmp_path):
    root = tmp_path / "evidence"
    storage = FilesystemEvidenceStorage(root)
    case_dir = root / "installation-a" / "case-1"
    case_dir.mkdir(parents=True)
    target = tmp_path / "outside.bin"
    target.write_bytes(b"outside")
    link = case_dir / "linked.bin"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        return

    try:
        list(storage.iter_object_versions("installation-a/"))
    except RuntimeError as exc:
        assert "symlink" in str(exc)
    else:
        raise AssertionError("L'inventario deve rifiutare i file symlink.")


def test_filesystem_read_rejects_symlinked_parent_directories(tmp_path):
    root = tmp_path / "evidence"
    storage = FilesystemEvidenceStorage(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.bin").write_bytes(b"secret")
    installation_dir = root / "installation-a"
    try:
        installation_dir.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        return

    try:
        list(storage.iter_chunks("installation-a/secret.bin"))
    except RuntimeError as exc:
        assert "symlink" in str(exc)
    else:
        raise AssertionError("La lettura deve rifiutare directory symlink.")



def test_filesystem_inventory_rejects_symlinked_installation_prefix(tmp_path):
    root = tmp_path / "evidence"
    storage = FilesystemEvidenceStorage(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.bin").write_bytes(b"secret")
    try:
        (root / "installation-a").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        return

    try:
        list(storage.iter_object_versions("installation-a/"))
    except RuntimeError as exc:
        assert "symlink" in str(exc)
    else:
        raise AssertionError("L'inventario non deve seguire un prefisso symlink.")
