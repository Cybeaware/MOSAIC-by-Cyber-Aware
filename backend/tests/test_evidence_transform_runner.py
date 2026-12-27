from __future__ import annotations

from hashlib import sha256

import pytest

from app.evidence_transform_runner import (
    MAX_TRANSFORM_INPUT_BYTES,
    TEXT_NORMALIZE_TOOL,
    canonical_configuration_sha256,
    run_evidence_transform,
)


def test_utf8_normalization_is_deterministic_and_records_hashes():
    source = b"\xef\xbb\xbffirst\r\nsecond\rthird"
    configuration = {"newline": "lf", "strip_utf8_bom": True}

    first = run_evidence_transform(TEXT_NORMALIZE_TOOL, source, configuration)
    second = run_evidence_transform(TEXT_NORMALIZE_TOOL, source, configuration)

    assert first.output_bytes == b"first\nsecond\nthird"
    assert first.source_sha256 == sha256(source).hexdigest()
    assert first.output_sha256 == sha256(first.output_bytes).hexdigest()
    assert first.configuration_sha256 == canonical_configuration_sha256(configuration)
    assert first == second
    assert first.execution_attestation == "builtin_allowlisted_in_process_not_sandboxed"


def test_transform_rejects_unknown_tool_and_non_bytes_input():
    with pytest.raises(ValueError, match="NOT_ALLOWLISTED"):
        run_evidence_transform("shell.exec", b"data", {})
    with pytest.raises(ValueError, match="MUST_BE_BYTES"):
        run_evidence_transform(TEXT_NORMALIZE_TOOL, "not-bytes", {})


def test_transform_rejects_invalid_utf8_and_invalid_configuration():
    with pytest.raises(ValueError, match="NOT_VALID_UTF8"):
        run_evidence_transform(
            TEXT_NORMALIZE_TOOL,
            b"\xff",
            {"newline": "lf", "strip_utf8_bom": True},
        )
    with pytest.raises(ValueError, match="FIELDS_INVALID"):
        run_evidence_transform(TEXT_NORMALIZE_TOOL, b"text", {"newline": "lf"})


def test_transform_rejects_oversized_input_before_processing():
    source = b"x" * (MAX_TRANSFORM_INPUT_BYTES + 1)
    with pytest.raises(ValueError, match="INPUT_TOO_LARGE"):
        run_evidence_transform(
            TEXT_NORMALIZE_TOOL,
            source,
            {"newline": "lf", "strip_utf8_bom": True},
        )


def test_configuration_hash_is_order_independent_and_rejects_nan():
    assert canonical_configuration_sha256({"b": 2, "a": 1}) == canonical_configuration_sha256({"a": 1, "b": 2})
    with pytest.raises(ValueError, match="CONFIGURATION_INVALID"):
        canonical_configuration_sha256({"score": float("nan")})
