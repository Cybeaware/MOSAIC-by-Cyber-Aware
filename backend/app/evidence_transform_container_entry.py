"""Container entry point for one fixed evidence transform."""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import sys

from app.evidence_transform_runner import (
    MAX_TRANSFORM_INPUT_BYTES,
    MAX_TRANSFORM_OUTPUT_BYTES,
    TEXT_NORMALIZE_TOOL,
    canonical_configuration_sha256,
    run_evidence_transform,
)

MAX_REQUEST_BYTES = 128 * 1024


def main() -> int:
    try:
        request_path = Path("/input/request.json")
        source_path = Path("/input/source.bin")
        output_path = Path("/output/output.bin")
        raw = request_path.read_bytes()
        if len(raw) > MAX_REQUEST_BYTES:
            return 2
        request = json.loads(raw.decode("utf-8"))
        if not isinstance(request, dict) or set(request) != {"tool_name", "configuration"}:
            return 2
        if request["tool_name"] != TEXT_NORMALIZE_TOOL:
            return 3
        source = source_path.read_bytes()
        if len(source) > MAX_TRANSFORM_INPUT_BYTES:
            return 4
        result = run_evidence_transform(
            request["tool_name"], source, request["configuration"]
        )
        if len(result.output_bytes) > MAX_TRANSFORM_OUTPUT_BYTES:
            return 5
        with output_path.open("xb") as target:
            target.write(result.output_bytes)
        response = {
            "ok": True,
            "source_sha256": sha256(source).hexdigest(),
            "output_sha256": sha256(result.output_bytes).hexdigest(),
            "configuration_sha256": canonical_configuration_sha256(request["configuration"]),
            "tool_name": result.tool_name,
            "tool_version": result.tool_version,
            "execution_attestation": "docker_allowlisted_no_network_readonly_root",
        }
        sys.stdout.write(json.dumps(response, separators=(",", ":"), allow_nan=False))
        return 0
    except BaseException:
        # Never disclose paths, tracebacks, or source content to the host log.
        return 10


if __name__ == "__main__":
    raise SystemExit(main())
