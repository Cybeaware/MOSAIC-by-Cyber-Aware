"""Allowlist dei moduli locali eseguibili dal runner isolato."""
from __future__ import annotations

from hashlib import sha256

from app.modules.indicator_normalize import normalize_indicator
from app.modules.url_inspect import inspect_url


def run_builtin(module_key: str, parameters: dict) -> dict:
    """Esegue esclusivamente funzioni Python integrate e non di rete."""
    if not isinstance(parameters, dict):
        raise ValueError("INVALID_INPUT")

    if module_key == "fixture.text_metrics":
        text = parameters.get("text")
        if not isinstance(text, str) or len(text) > 50000:
            raise ValueError("INVALID_INPUT")
        return {
            "character_count": len(text),
            "word_count": len(text.split()),
            "line_count": len(text.splitlines()) if text else 0,
            "sha256": sha256(text.encode("utf-8")).hexdigest(),
        }

    if module_key == "fixture.url_inspect":
        return inspect_url(parameters)

    if module_key == "fixture.indicator_normalize":
        return normalize_indicator(parameters)

    raise ValueError("MODULE_NOT_ALLOWLISTED")
