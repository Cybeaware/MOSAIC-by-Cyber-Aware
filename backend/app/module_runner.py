"""Entry point minimale per l'esecuzione di moduli in container."""
from __future__ import annotations

import json
import sys

from app.modules.builtin import run_builtin

MAX_INPUT_BYTES = 1_048_576
MAX_OUTPUT_BYTES = 1_048_576


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        return 2
    try:
        request = json.loads(raw)
        if not isinstance(request, dict) or set(request) != {"module_key", "input_parameters"}:
            return 2
        if not isinstance(request["module_key"], str) or not isinstance(request["input_parameters"], dict):
            return 2
        result = run_builtin(request["module_key"], request["input_parameters"])
        if not isinstance(result, dict):
            return 3
        encoded = json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_OUTPUT_BYTES:
            return 4
        sys.stdout.buffer.write(encoded)
        return 0
    except Exception:
        return 5


if __name__ == "__main__":
    raise SystemExit(main())
