from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import tempfile

import pytest
from botocore.exceptions import ClientError

from app.storage.evidence import (
    FilesystemEvidenceStorage,
    S3EvidenceStorage,
)


class FakeBody:
    def __init__(self, value: bytes):
        self.value = value
        self.closed = False

    def iter_chunks(self, chunk_size: int = 1024):
        for offset in range(0, len(self.value), chunk_size):
            yield self.value[offset:offset + chunk_size]

    def close(self):
        self.closed = True


class FakeS3:
    def __init__(self, versioning_status="Enabled"):
        self.versioning_status = versioning_status
        self.objects = {}
        self.calls = []
        self.version_counter = 0

    def get_bucket_versioning(self, **kwargs):
        self.calls.append(("get_bucket_versioning", kwargs))
        return {"Status": self.versioning_status} if self.versioning_status else {}

    def put_object(self, **kwargs):
        self.calls.append(("put_object", {k: v for k, v in kwargs.items() if k != "Body"}))
        self.version_counter += 1
        version_id = f"version-{self.version_counter}"
        body = kwargs["Body"].read()
        self.objects[(kwargs["Key"], version_id)] = body
        self.objects[(kwargs["Key"], None)] = body
        return {"VersionId": version_id}

    def head_object(self, **kwargs):
        self.calls.append(("head_object", kwargs))
        key = (kwargs["Key"], kwargs.get("VersionId"))
        if key not in self.objects:
            raise ClientError(
                {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
                "HeadObject",
            )
        return {}

    def get_object(self, **kwargs):
        self.calls.append(("get_object", kwargs))
        key = (kwargs["Key"], kwargs.get("VersionId"))
        if key not in self.objects:
            raise ClientError(
                {"Error": {"Code": "NoSuchKey"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
                "GetObject",
            )
        return {"Body": FakeBody(self.objects[key])}

    def delete_object(self, **kwargs):
        self.calls.append(("delete_object", kwargs))
        key = (kwargs["Key"], kwargs.get("VersionId"))
        self.objects.pop(key, None)


def test_filesystem_storage_moves_atomically_and_reads_in_chunks(tmp_path):
    source = tmp_path / "upload.tmp"
    source.write_bytes(b"evidence-bytes-123")
    storage = FilesystemEvidenceStorage(tmp_path / "evidence-store")

    stored = storage.store_file(
        source,
        "installation/investigation/file.bin",
        content_type="application/octet-stream",
        sha256_hex=sha256(b"evidence-bytes-123").hexdigest(),
    )

    assert stored.version_id is None
    assert source.exists() is False
    assert storage.exists("installation/investigation/file.bin")
    assert b"".join(storage.iter_chunks("installation/investigation/file.bin", chunk_bytes=4)) == b"evidence-bytes-123"


@pytest.mark.parametrize(
    "key",
    ["../secret.txt", "/absolute/key", "a//b", "a/./b", "a\\b"],
)
def test_filesystem_storage_never_overwrites_an_existing_object(tmp_path):
    storage = FilesystemEvidenceStorage(tmp_path / "evidence-store")
    key = "installation/investigation/file.bin"
    target = tmp_path / "evidence-store" / key
    target.parent.mkdir(parents=True)
    target.write_bytes(b"previous immutable content")

    source = tmp_path / "retry.tmp"
    source.write_bytes(b"new retry content")

    with pytest.raises(FileExistsError):
        storage.store_file(
            source,
            key,
            content_type="application/octet-stream",
            sha256_hex=sha256(b"new retry content").hexdigest(),
        )

    assert target.read_bytes() == b"previous immutable content"
    assert source.read_bytes() == b"new retry content"
    assert list(target.parent.glob(".file.bin.*.partial")) == []


def test_storage_rejects_unsafe_object_keys(tmp_path, key):
    storage = FilesystemEvidenceStorage(tmp_path / "evidence")
    with pytest.raises(ValueError, match="Storage key"):
        storage.exists(key)


def test_s3_storage_requires_bucket_versioning_by_default():
    client = FakeS3(versioning_status="Suspended")
    with pytest.raises(RuntimeError, match="versioning Enabled"):
        S3EvidenceStorage(
            client,
            bucket="mosaic-evidence",
            server_side_encryption="AES256",
        )


def test_s3_storage_uses_version_id_sse_kms_and_returns_exact_version(tmp_path):
    client = FakeS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="aws:kms",
        kms_key_id="alias/mosaic-evidence",
    )
    source = tmp_path / "original.bin"
    source.write_bytes(b"versioned-original")
    content_hash = sha256(b"versioned-original").hexdigest()

    stored = storage.store_file(
        source,
        "installation/investigation/file.bin",
        content_type="application/octet-stream",
        sha256_hex=content_hash,
    )

    assert stored.version_id == "version-1"
    assert source.exists() is False
    put = next(call[1] for call in client.calls if call[0] == "put_object")
    assert put["ServerSideEncryption"] == "aws:kms"
    assert put["SSEKMSKeyId"] == "alias/mosaic-evidence"
    assert put["Metadata"] == {"sha256": content_hash}
    assert storage.exists("installation/investigation/file.bin", stored.version_id)
    body = b"".join(
        storage.iter_chunks(
            "installation/investigation/file.bin",
            stored.version_id,
            chunk_bytes=5,
        )
    )
    assert body == b"versioned-original"

    assert storage.exists("installation/investigation/file.bin", stored.version_id) is True



def test_s3_storage_reads_the_exact_requested_version_not_the_latest(tmp_path):
    client = FakeS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
    )
    key = "installation/investigation/versioned.bin"

    first_source = tmp_path / "first.bin"
    first_source.write_bytes(b"first immutable version")
    first = storage.store_file(
        first_source,
        key,
        content_type="application/octet-stream",
        sha256_hex=sha256(b"first immutable version").hexdigest(),
    )

    second_source = tmp_path / "second.bin"
    second_source.write_bytes(b"second latest version")
    second = storage.store_file(
        second_source,
        key,
        content_type="application/octet-stream",
        sha256_hex=sha256(b"second latest version").hexdigest(),
    )

    assert first.version_id != second.version_id
    assert b"".join(storage.iter_chunks(key, first.version_id)) == b"first immutable version"
    assert b"".join(storage.iter_chunks(key, second.version_id)) == b"second latest version"

    versioned_reads = [
        call[1]
        for call in client.calls
        if call[0] in {"head_object", "get_object"}
    ]
    assert versioned_reads
    assert all(call.get("VersionId") in {first.version_id, second.version_id} for call in versioned_reads)
    assert any(call.get("VersionId") == first.version_id for call in versioned_reads)
    assert any(call.get("VersionId") == second.version_id for call in versioned_reads)

@pytest.mark.parametrize("invalid_version_id", ["", "   ", "null", " NULL "])
def test_s3_storage_rejects_ambiguous_exact_version_reads(invalid_version_id):
    client = FakeS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
    )
    with pytest.raises(ValueError, match="VersionId"):
        storage.exists("installation/investigation/file.bin", invalid_version_id)
    with pytest.raises(ValueError, match="VersionId"):
        b"".join(storage.iter_chunks("installation/investigation/file.bin", invalid_version_id))
    assert not any(call[0] in {"head_object", "get_object"} for call in client.calls)


def test_s3_storage_rejects_kms_configuration_without_key_id():
    with pytest.raises(ValueError, match="KMS_KEY_ID"):
        S3EvidenceStorage(
            FakeS3(),
            bucket="mosaic-evidence",
            server_side_encryption="aws:kms",
        )


def test_s3_storage_can_be_explicitly_configured_without_bucket_versioning(tmp_path):
    client = FakeS3(versioning_status="Suspended")
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=False,
    )
    source = tmp_path / "original.bin"
    source.write_bytes(b"unversioned-dev")
    stored = storage.store_file(
        source,
        "installation/investigation/file.bin",
        content_type=None,
        sha256_hex=sha256(b"unversioned-dev").hexdigest(),
    )
    assert stored.version_id == "version-1"


@pytest.mark.parametrize("invalid_version_id", [None, "", "   ", "null", " NULL "])
def test_s3_storage_rejects_missing_or_blank_version_id_without_cleanup(tmp_path, invalid_version_id):
    class InvalidVersionS3(FakeS3):
        def put_object(self, **kwargs):
            super().put_object(**kwargs)
            return {"VersionId": invalid_version_id}

    client = InvalidVersionS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=True,
    )
    source = tmp_path / "untracked.bin"
    source.write_bytes(b"retain staging for safe recovery")
    with pytest.raises(RuntimeError, match="VersionId"):
        storage.store_file(
            source,
            "installation/investigation/file.bin",
            content_type="application/octet-stream",
            sha256_hex=sha256(source.read_bytes()).hexdigest(),
        )
    assert source.exists() is True
    assert not any(call[0] == "delete_object" for call in client.calls)


def test_s3_upload_remains_version_addressable_if_staging_cleanup_fails(tmp_path, monkeypatch):
    client = FakeS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=True,
    )
    source = tmp_path / "staging.bin"
    payload = b"uploaded but staging cleanup failed"
    source.write_bytes(payload)
    original_unlink = Path.unlink

    def fail_source_unlink(path, *args, **kwargs):
        if path == source:
            raise OSError("simulated staging cleanup failure")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_source_unlink)
    with pytest.raises(OSError, match="staging cleanup failure"):
        storage.store_file(
            source,
            "installation/investigation/recoverable.bin",
            content_type="application/octet-stream",
            sha256_hex=sha256(payload).hexdigest(),
        )

    assert source.read_bytes() == payload
    assert b"".join(storage.iter_chunks("installation/investigation/recoverable.bin", "version-1")) == payload
    assert not any(call[0] == "delete_object" for call in client.calls)


def test_storage_factory_builds_s3_adapter_from_environment(monkeypatch):
    from app.storage import evidence as storage_module

    fake_client = FakeS3()
    monkeypatch.setenv("MOSAIC_EVIDENCE_STORAGE_BACKEND", "s3")
    monkeypatch.setenv("MOSAIC_S3_BUCKET", "mosaic-evidence")
    monkeypatch.setenv("MOSAIC_S3_REGION", "eu-west-1")
    monkeypatch.setenv("MOSAIC_S3_ENDPOINT_URL", "http://minio:9000")
    monkeypatch.setenv("MOSAIC_S3_SSE", "AES256")
    monkeypatch.setenv("MOSAIC_ENVIRONMENT", "development")
    monkeypatch.setattr(storage_module.boto3, "client", lambda service, **kwargs: fake_client)

    created = storage_module.create_evidence_storage()
    assert isinstance(created, S3EvidenceStorage)
    assert created.bucket == "mosaic-evidence"


def test_storage_factory_rejects_plain_http_s3_endpoint_outside_dev(monkeypatch):
    from app.storage import evidence as storage_module

    monkeypatch.setenv("MOSAIC_EVIDENCE_STORAGE_BACKEND", "s3")
    monkeypatch.setenv("MOSAIC_S3_BUCKET", "mosaic-evidence")
    monkeypatch.setenv("MOSAIC_S3_ENDPOINT_URL", "http://object-store:9000")
    monkeypatch.setenv("MOSAIC_ENVIRONMENT", "production")

    with pytest.raises(RuntimeError, match="HTTPS"):
        storage_module.create_evidence_storage()


def test_storage_factory_rejects_unknown_backend(monkeypatch):
    from app.storage import evidence as storage_module

    monkeypatch.setenv("MOSAIC_EVIDENCE_STORAGE_BACKEND", "ftp")
    with pytest.raises(RuntimeError, match="non supportato"):
        storage_module.create_evidence_storage()


def test_storage_factory_disallows_unversioned_s3_outside_dev(monkeypatch):
    from app.storage import evidence as storage_module

    monkeypatch.setenv("MOSAIC_EVIDENCE_STORAGE_BACKEND", "s3")
    monkeypatch.setenv("MOSAIC_S3_BUCKET", "mosaic-evidence")
    monkeypatch.setenv("MOSAIC_S3_REQUIRE_VERSIONING", "false")
    monkeypatch.setenv("MOSAIC_ENVIRONMENT", "production")

    with pytest.raises(RuntimeError, match="non può essere disabilitato"):
        storage_module.create_evidence_storage()


def test_s3_storage_rejects_null_version_id_and_attempts_cleanup(tmp_path):
    class NullVersionS3(FakeS3):
        def put_object(self, **kwargs):
            super().put_object(**kwargs)
            return {"VersionId": "null"}

    client = NullVersionS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=True,
    )
    source = tmp_path / "untracked.bin"
    source.write_bytes(b"must-not-become-an-unversioned-evidence")
    with pytest.raises(RuntimeError, match="VersionId"):
        storage.store_file(
            source,
            "installation/investigation/file.bin",
            content_type="application/octet-stream",
            sha256_hex=sha256(source.read_bytes()).hexdigest(),
        )
    assert source.exists() is True
    assert not any(call[0] == "delete_object" for call in client.calls)


def test_empty_compose_aws_credentials_are_removed_for_workload_identity(monkeypatch):
    from app.storage.evidence import _normalize_aws_environment_credentials

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "")
    monkeypatch.setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/mosaic-evidence")
    _normalize_aws_environment_credentials()

    assert "AWS_ACCESS_KEY_ID" not in __import__("os").environ
    assert "AWS_SECRET_ACCESS_KEY" not in __import__("os").environ
    assert "AWS_SESSION_TOKEN" not in __import__("os").environ
    assert __import__("os").environ["AWS_ROLE_ARN"].endswith("mosaic-evidence")


def test_partial_static_aws_credentials_fail_closed(monkeypatch):
    from app.storage.evidence import _normalize_aws_environment_credentials

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "access")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "")
    with pytest.raises(RuntimeError, match="configurati insieme"):
        _normalize_aws_environment_credentials()

def test_s3_object_version_inventory_follows_both_pagination_markers():
    class PaginatedS3(FakeS3):
        def __init__(self):
            super().__init__()
            self.pages = [
                {
                    "Versions": [{
                        "Key": "tenant/evidence/a.bin",
                        "VersionId": "v1",
                        "Size": 10,
                        "LastModified": None,
                    }],
                    "DeleteMarkers": [],
                    "IsTruncated": True,
                    "NextKeyMarker": "tenant/evidence/a.bin",
                    "NextVersionIdMarker": "v1",
                },
                {
                    "Versions": [{
                        "Key": "tenant/evidence/a.bin",
                        "VersionId": "v2",
                        "Size": 12,
                        "LastModified": None,
                    }],
                    "DeleteMarkers": [{
                        "Key": "tenant/evidence/b.bin",
                        "VersionId": "delete-v1",
                        "LastModified": None,
                    }],
                    "IsTruncated": False,
                },
            ]

        def list_object_versions(self, **kwargs):
            self.calls.append(("list_object_versions", kwargs))
            return self.pages.pop(0)

    client = PaginatedS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=True,
    )

    versions = list(storage.iter_object_versions("tenant/evidence"))
    assert [(item.key, item.version_id, item.is_delete_marker) for item in versions] == [
        ("tenant/evidence/a.bin", "v1", False),
        ("tenant/evidence/a.bin", "v2", False),
        ("tenant/evidence/b.bin", "delete-v1", True),
    ]
    requests = [args for name, args in client.calls if name == "list_object_versions"]
    assert requests[0]["Prefix"] == "tenant/evidence/"
    assert requests[0]["MaxKeys"] == 1000
    assert "KeyMarker" not in requests[0]
    assert requests[1]["KeyMarker"] == "tenant/evidence/a.bin"
    assert requests[1]["VersionIdMarker"] == "v1"


def test_s3_object_version_inventory_fails_closed_without_next_page_markers():
    class BrokenPaginationS3(FakeS3):
        def list_object_versions(self, **kwargs):
            return {"Versions": [], "DeleteMarkers": [], "IsTruncated": True}

    storage = S3EvidenceStorage(
        BrokenPaginationS3(),
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=True,
    )
    with pytest.raises(RuntimeError, match="marker per la pagina successiva"):
        list(storage.iter_object_versions("tenant/evidence"))

def test_s3_object_version_inventory_rejects_repeated_pagination_markers():
    class RepeatingMarkerS3(FakeS3):
        def __init__(self):
            super().__init__()
            self.page_calls = 0

        def list_object_versions(self, **kwargs):
            self.page_calls += 1
            return {
                "Versions": [],
                "DeleteMarkers": [],
                "IsTruncated": True,
                "NextKeyMarker": "tenant/evidence/file.bin",
                "NextVersionIdMarker": "version-1",
            }

    client = RepeatingMarkerS3()
    storage = S3EvidenceStorage(
        client,
        bucket="mosaic-evidence",
        server_side_encryption="AES256",
        require_versioning=True,
    )

    with pytest.raises(RuntimeError, match="marker di paginazione ripetuti"):
        list(storage.iter_object_versions("tenant/evidence"))

    assert client.page_calls == 2

