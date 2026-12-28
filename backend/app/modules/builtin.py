"""Allowlist dei moduli locali eseguibili dal runner isolato."""
from __future__ import annotations

from hashlib import sha256

from app.modules.indicator_normalize import MANIFEST as INDICATOR_MANIFEST
from app.modules.indicator_normalize import normalize_indicator
from app.modules.url_inspect import MANIFEST as URL_MANIFEST
from app.modules.url_inspect import inspect_url
from app.modules.schema_validation import validate_payload


def _validated_call(parameters: dict, manifest: dict, handler) -> dict:
    """Valida input e output del modulo contro lo schema statico del codice."""
    validate_payload(manifest["parameters_schema"], parameters)
    result = handler(parameters)
    if not isinstance(result, dict):
        raise ValueError("MODULE_OUTPUT_NOT_OBJECT")
    validate_payload(manifest["output_schema"], result)
    return result


def run_builtin(module_key: str, parameters: dict) -> dict:
    """Esegue esclusivamente funzioni Python integrate e non di rete."""
    if not isinstance(parameters, dict):
        raise ValueError("INVALID_INPUT")

    if module_key == "fixture.text_metrics":
        text = parameters.get("text")
        if set(parameters) != {"text"} or not isinstance(text, str) or len(text) > 50000:
            raise ValueError("INVALID_INPUT")
        return {
            "character_count": len(text),
            "word_count": len(text.split()),
            "line_count": len(text.splitlines()) if text else 0,
            "sha256": sha256(text.encode("utf-8")).hexdigest(),
        }

    if module_key == "fixture.url_inspect":
        return _validated_call(parameters, URL_MANIFEST, inspect_url)

    if module_key == "fixture.indicator_normalize":
        return _validated_call(parameters, INDICATOR_MANIFEST, normalize_indicator)

    raise ValueError("MODULE_NOT_ALLOWLISTED")
