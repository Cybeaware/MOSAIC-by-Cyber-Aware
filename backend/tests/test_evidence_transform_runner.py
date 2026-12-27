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


def test_isolated_transform_runs_in_spawned_process_and_rechecks_digests():
    from app.evidence_transform_runner import run_evidence_transform_isolated

    source = b"one\\r\\ntwo\\r"
    result = run_evidence_transform_isolated(
        TEXT_NORMALIZE_TOOL,
        source,
        {"newline": "lf", "strip_utf8_bom": True},
        timeout_seconds=5,
    )
    assert result.output_bytes == b"one\\ntwo\\n"
    assert result.source_sha256 == sha256(source).hexdigest()
    assert result.output_sha256 == sha256(result.output_bytes).hexdigest()
    assert result.execution_attestation == "builtin_allowlisted_spawn_process_not_os_sandbox"


def test_isolated_transform_rejects_unknown_tool_before_starting_process():
    from app.evidence_transform_runner import run_evidence_transform_isolated

    with pytest.raises(ValueError, match="NOT_ALLOWLISTED"):
        run_evidence_transform_isolated(
            "arbitrary.command",
            b"input",
            {"newline": "lf", "strip_utf8_bom": True},
        )


def test_isolated_transform_enforces_timeout_and_terminates_child():
    from app.evidence_transform_runner import run_evidence_transform_isolated

    with pytest.raises(TimeoutError, match="EVIDENCE_TRANSFORM_TIMEOUT"):
        run_evidence_transform_isolated(
            TEXT_NORMALIZE_TOOL,
            b"short input",
            {"newline": "lf", "strip_utf8_bom": True},
            timeout_seconds=0.000001,
        )


def test_isolated_transform_rejects_invalid_timeout():
    from app.evidence_transform_runner import run_evidence_transform_isolated

    with pytest.raises(ValueError, match="TIMEOUT_INVALID"):
        run_evidence_transform_isolated(
            TEXT_NORMALIZE_TOOL,
            b"input",
            {"newline": "lf", "strip_utf8_bom": True},
            timeout_seconds=0,
        )
