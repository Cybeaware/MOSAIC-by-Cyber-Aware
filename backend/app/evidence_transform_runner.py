"""Allowlisted, deterministic byte transformations for evidence files.

This module deliberately executes only small, reviewed standard-library
operations. It does not execute external tools, shell commands, plugins, or
user-supplied code. It is not an OS/container sandbox.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any

MAX_TRANSFORM_INPUT_BYTES = 25 * 1024 * 1024
MAX_TRANSFORM_OUTPUT_BYTES = 25 * 1024 * 1024

TEXT_NORMALIZE_TOOL = "mosaic.text_utf8_normalize"
TEXT_NORMALIZE_VERSION = "1.0.0"


@dataclass(frozen=True)
class EvidenceTransformResult:
    output_bytes: bytes
    source_sha256: str
    output_sha256: str
    configuration_sha256: str
    tool_name: str
    tool_version: str
    execution_attestation: str


def canonical_configuration_sha256(configuration: dict[str, Any]) -> str:
    """Hash a stable JSON representation; reject values JSON cannot represent."""
    if not isinstance(configuration, dict):
        raise ValueError("TRANSFORM_CONFIGURATION_MUST_BE_OBJECT")
    try:
        encoded = json.dumps(
            configuration,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValueError("TRANSFORM_CONFIGURATION_INVALID") from exc
    return sha256(encoded).hexdigest()


def _normalize_utf8(source: bytes, configuration: dict[str, Any]) -> bytes:
    if set(configuration) != {"newline", "strip_utf8_bom"}:
        raise ValueError("TRANSFORM_CONFIGURATION_FIELDS_INVALID")
    if configuration["newline"] != "lf":
        raise ValueError("TRANSFORM_NEWLINE_MODE_UNSUPPORTED")
    if not isinstance(configuration["strip_utf8_bom"], bool):
        raise ValueError("TRANSFORM_BOM_OPTION_INVALID")

    try:
        text = source.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("TRANSFORM_INPUT_NOT_VALID_UTF8") from exc

    if configuration["strip_utf8_bom"] and text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def run_evidence_transform(
    tool_name: str,
    source: bytes,
    configuration: dict[str, Any],
) -> EvidenceTransformResult:
    """Run one fixed transformation over bytes already read by a trusted caller.

    The caller remains responsible for authorization, streaming storage reads,
    process isolation, timeouts, staging, and persistence. No paths or commands
    are accepted by this interface.
    """
    if not isinstance(tool_name, str) or tool_name != TEXT_NORMALIZE_TOOL:
        raise ValueError("EVIDENCE_TRANSFORM_NOT_ALLOWLISTED")
    if not isinstance(source, bytes):
        raise ValueError("TRANSFORM_SOURCE_MUST_BE_BYTES")
    if len(source) > MAX_TRANSFORM_INPUT_BYTES:
        raise ValueError("TRANSFORM_INPUT_TOO_LARGE")
    if not isinstance(configuration, dict):
        raise ValueError("TRANSFORM_CONFIGURATION_MUST_BE_OBJECT")

    config_digest = canonical_configuration_sha256(configuration)
    output = _normalize_utf8(source, configuration)
    if len(output) > MAX_TRANSFORM_OUTPUT_BYTES:
        raise ValueError("TRANSFORM_OUTPUT_TOO_LARGE")

    return EvidenceTransformResult(
        output_bytes=output,
        source_sha256=sha256(source).hexdigest(),
        output_sha256=sha256(output).hexdigest(),
        configuration_sha256=config_digest,
        tool_name=TEXT_NORMALIZE_TOOL,
        tool_version=TEXT_NORMALIZE_VERSION,
        execution_attestation="builtin_allowlisted_in_process_not_sandboxed",
    )
