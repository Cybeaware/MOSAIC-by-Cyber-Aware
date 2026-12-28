"""Docker-isolated executor for the fixed evidence transformation allowlist.

The Docker CLI is invoked with an argument vector (never a shell), pinned image
digest, no network, read-only root filesystem, dropped capabilities, non-root
identity, and bounded resources. This adapter is opt-in and Linux-only.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
import sys
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any

from app.evidence_transform_runner import (
    MAX_TRANSFORM_INPUT_BYTES,
    MAX_TRANSFORM_OUTPUT_BYTES,
    TEXT_NORMALIZE_TOOL,
    EvidenceTransformResult,
    canonical_configuration_sha256,
)

MAX_DOCKER_RUNTIME_SECONDS = 30
MAX_RESPONSE_BYTES = 16 * 1024


def _pinned_image(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,240}@sha256:[a-f0-9]{64}", value
    ):
        raise ValueError("TRANSFORM_CONTAINER_IMAGE_MUST_BE_DIGEST_PINNED")
    return value


def run_evidence_transform_in_container(
    tool_name: str,
    source: bytes,
    configuration: dict[str, Any],
    *,
    image: str,
    timeout_seconds: int = MAX_DOCKER_RUNTIME_SECONDS,
) -> EvidenceTransformResult:
    """Run only the built-in transform inside a constrained Docker container.

    Requires a Linux host with a trusted Docker daemon and a prebuilt image
    pinned by sha256 digest. The Docker daemon itself remains a privileged
    infrastructure dependency and must not be exposed to untrusted users.
    """
    if sys.platform != "linux":
        raise RuntimeError("TRANSFORM_CONTAINER_REQUIRES_LINUX_HOST")
    if tool_name != TEXT_NORMALIZE_TOOL:
        raise ValueError("EVIDENCE_TRANSFORM_NOT_ALLOWLISTED")
    if not isinstance(source, bytes):
        raise ValueError("TRANSFORM_SOURCE_MUST_BE_BYTES")
    if len(source) > MAX_TRANSFORM_INPUT_BYTES:
        raise ValueError("TRANSFORM_INPUT_TOO_LARGE")
    if not isinstance(configuration, dict):
        raise ValueError("TRANSFORM_CONFIGURATION_MUST_BE_OBJECT")
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= MAX_DOCKER_RUNTIME_SECONDS:
        raise ValueError("TRANSFORM_TIMEOUT_INVALID")
    image = _pinned_image(image)
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("TRANSFORM_DOCKER_CLI_UNAVAILABLE")

    config_digest = canonical_configuration_sha256(configuration)
    with tempfile.TemporaryDirectory(prefix="mosaic-transform-") as root_text:
        root = Path(root_text)
        os.chmod(root, 0o711)
        input_dir = root / "input"
        output_dir = root / "output"
        input_dir.mkdir(mode=0o755)
        output_dir.mkdir(mode=0o777)
        os.chmod(output_dir, 0o777)
        (input_dir / "source.bin").write_bytes(source)
        (input_dir / "request.json").write_text(
            json.dumps(
                {"tool_name": tool_name, "configuration": configuration},
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        os.chmod(input_dir / "source.bin", 0o444)
        os.chmod(input_dir / "request.json", 0o444)

        command = [
            docker, "run", "--rm", "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=32",
            "--memory=128m",
            "--memory-swap=128m",
            "--ulimit=nofile=64:64",
            "--ulimit=fsize=26214400:26214400",
            "--cpus=0.50",
            "--user=65532:65532",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--mount", f"type=bind,src={input_dir},dst=/input,readonly",
            "--mount", f"type=bind,src={output_dir},dst=/output",
            image,
        ]
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
                shell=False,
                close_fds=True,
                env={"PATH": os.path.dirname(docker), "LANG": "C.UTF-8"},
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("EVIDENCE_TRANSFORM_CONTAINER_TIMEOUT") from exc
        if completed.returncode != 0:
            raise RuntimeError("EVIDENCE_TRANSFORM_CONTAINER_FAILED")
        if len(completed.stdout) > MAX_RESPONSE_BYTES:
            raise RuntimeError("EVIDENCE_TRANSFORM_CONTAINER_RESPONSE_TOO_LARGE")
        try:
            response = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("EVIDENCE_TRANSFORM_CONTAINER_RESPONSE_INVALID") from exc
        if not isinstance(response, dict) or set(response) != {
            "ok", "source_sha256", "output_sha256", "configuration_sha256",
            "tool_name", "tool_version", "execution_attestation",
        } or response.get("ok") is not True:
            raise RuntimeError("EVIDENCE_TRANSFORM_CONTAINER_RESPONSE_INVALID")

        output_path = output_dir / "output.bin"
        if not output_path.is_file():
            raise RuntimeError("EVIDENCE_TRANSFORM_CONTAINER_OUTPUT_MISSING")
        output = output_path.read_bytes()
        if len(output) > MAX_TRANSFORM_OUTPUT_BYTES:
            raise ValueError("TRANSFORM_OUTPUT_TOO_LARGE")
        expected_source = sha256(source).hexdigest()
        expected_output = sha256(output).hexdigest()
        if response["source_sha256"] != expected_source:
            raise ValueError("TRANSFORM_SOURCE_DIGEST_MISMATCH")
        if response["output_sha256"] != expected_output:
            raise ValueError("TRANSFORM_OUTPUT_DIGEST_MISMATCH")
        if response["configuration_sha256"] != config_digest:
            raise ValueError("TRANSFORM_CONFIGURATION_DIGEST_MISMATCH")
        if response["tool_name"] != TEXT_NORMALIZE_TOOL:
            raise ValueError("TRANSFORM_TOOL_IDENTITY_MISMATCH")
        if response["execution_attestation"] != "docker_allowlisted_no_network_readonly_root":
            raise ValueError("TRANSFORM_EXECUTION_ATTESTATION_INVALID")

        return EvidenceTransformResult(
            output_bytes=output,
            source_sha256=expected_source,
            output_sha256=expected_output,
            configuration_sha256=config_digest,
            tool_name=TEXT_NORMALIZE_TOOL,
            tool_version=str(response["tool_version"]),
            execution_attestation="docker_allowlisted_no_network_readonly_root",
        )
