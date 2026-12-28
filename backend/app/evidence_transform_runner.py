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
MAX_TRANSFORM_CONFIGURATION_BYTES = 64 * 1024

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
    if len(encoded) > MAX_TRANSFORM_CONFIGURATION_BYTES:
        raise ValueError("TRANSFORM_CONFIGURATION_TOO_LARGE")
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


# The isolated entry point uses spawn rather than fork so it does not inherit
# open database connections or the API process' mutable Python state.
import multiprocessing
import time

MAX_TRANSFORM_RUNTIME_SECONDS = 10.0


def _isolated_transform_child(connection) -> None:
    try:
        request = connection.recv()
        if not isinstance(request, dict) or set(request) != {"tool_name", "source", "configuration"}:
            connection.send({"ok": False, "error": "TRANSFORM_REQUEST_INVALID"})
            return
        result = run_evidence_transform(
            request["tool_name"],
            request["source"],
            request["configuration"],
        )
        connection.send({
            "ok": True,
            "output_bytes": result.output_bytes,
            "source_sha256": result.source_sha256,
            "output_sha256": result.output_sha256,
            "configuration_sha256": result.configuration_sha256,
            "tool_name": result.tool_name,
            "tool_version": result.tool_version,
            "execution_attestation": "builtin_allowlisted_spawn_process_not_os_sandbox",
        })
    except ValueError as exc:
        # Only stable validation codes are returned; never serialize tracebacks
        # or arbitrary exception messages to the API process.
        connection.send({"ok": False, "error": str(exc)[:120]})
    except BaseException:
        try:
            connection.send({"ok": False, "error": "TRANSFORM_CHILD_FAILED"})
        except Exception:
            pass
    finally:
        connection.close()


def run_evidence_transform_isolated(
    tool_name: str,
    source: bytes,
    configuration: dict[str, Any],
    *,
    timeout_seconds: float = MAX_TRANSFORM_RUNTIME_SECONDS,
) -> EvidenceTransformResult:
    """Execute the fixed allowlisted transform in a spawned child process.

    This provides process separation and a hard wall-clock timeout, not a
    security sandbox: the child still runs with the service OS identity and
    inherits its environment/network permissions. Deployments requiring hostile
    plugin isolation must use a separately hardened container runtime.
    """
    if not isinstance(source, bytes):
        raise ValueError("TRANSFORM_SOURCE_MUST_BE_BYTES")
    if len(source) > MAX_TRANSFORM_INPUT_BYTES:
        raise ValueError("TRANSFORM_INPUT_TOO_LARGE")
    if not isinstance(configuration, dict):
        raise ValueError("TRANSFORM_CONFIGURATION_MUST_BE_OBJECT")
    if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool):
        raise ValueError("TRANSFORM_TIMEOUT_INVALID")
    if timeout_seconds <= 0 or timeout_seconds > 60:
        raise ValueError("TRANSFORM_TIMEOUT_INVALID")
    if tool_name != TEXT_NORMALIZE_TOOL:
        raise ValueError("EVIDENCE_TRANSFORM_NOT_ALLOWLISTED")

    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe(duplex=True)
    process = context.Process(
        target=_isolated_transform_child,
        args=(child,),
        name="mosaic-evidence-transform",
        daemon=True,
    )
    started = time.monotonic()
    try:
        process.start()
        child.close()
        parent.send({
            "tool_name": tool_name,
            "source": source,
            "configuration": configuration,
        })
        remaining = max(0.0, timeout_seconds - (time.monotonic() - started))
        if not parent.poll(remaining):
            raise TimeoutError("EVIDENCE_TRANSFORM_TIMEOUT")
        response = parent.recv()
        process.join(timeout=0.25)
        if process.is_alive():
            process.terminate()
            process.join(timeout=1.0)
        if process.is_alive() and hasattr(process, "kill"):
            process.kill()
            process.join(timeout=1.0)
        if not isinstance(response, dict) or response.get("ok") is not True:
            error = response.get("error", "TRANSFORM_CHILD_FAILED") if isinstance(response, dict) else "TRANSFORM_CHILD_FAILED"
            raise ValueError(error)
        output = response.get("output_bytes")
        if not isinstance(output, bytes) or len(output) > MAX_TRANSFORM_OUTPUT_BYTES:
            raise ValueError("TRANSFORM_OUTPUT_INVALID")
        if response.get("source_sha256") != sha256(source).hexdigest():
            raise ValueError("TRANSFORM_SOURCE_DIGEST_MISMATCH")
        if response.get("output_sha256") != sha256(output).hexdigest():
            raise ValueError("TRANSFORM_OUTPUT_DIGEST_MISMATCH")
        if response.get("configuration_sha256") != canonical_configuration_sha256(configuration):
            raise ValueError("TRANSFORM_CONFIGURATION_DIGEST_MISMATCH")
        return EvidenceTransformResult(
            output_bytes=output,
            source_sha256=response["source_sha256"],
            output_sha256=response["output_sha256"],
            configuration_sha256=response["configuration_sha256"],
            tool_name=response["tool_name"],
            tool_version=response["tool_version"],
            execution_attestation=response["execution_attestation"],
        )
    except TimeoutError:
        if process.is_alive():
            process.terminate()
            process.join(timeout=1.0)
        if process.is_alive() and hasattr(process, "kill"):
            process.kill()
            process.join(timeout=1.0)
        raise
    finally:
        parent.close()
        if child:
            try:
                child.close()
            except Exception:
                pass
        if process.pid is not None and process.is_alive():
            process.terminate()
            process.join(timeout=1.0)
