"""Validazione JSON Schema locale con limiti contro ref remoti e input eccessivi."""
from __future__ import annotations

import json
from typing import Any

from jsonschema import Draft202012Validator, ValidationError, SchemaError


MAX_SCHEMA_BYTES = 32 * 1024
MAX_SCHEMA_DEPTH = 24


def _walk(value: Any, depth: int = 0) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        raise ValueError("JSON Schema troppo profondo.")
    if isinstance(value, dict):
        if "$ref" in value or "$dynamicRef" in value:
            raise ValueError("I riferimenti esterni/interni $ref non sono ammessi nei manifest MOSAIC.")
        for item in value.values():
            _walk(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _walk(item, depth + 1)


def check_schema(schema: dict, label: str = "schema") -> None:
    if not isinstance(schema, dict):
        raise ValueError(f"{label} deve essere un oggetto JSON.")
    canonical = json.dumps(schema, separators=(",", ":"), ensure_ascii=False)
    if len(canonical.encode("utf-8")) > MAX_SCHEMA_BYTES:
        raise ValueError(f"{label} supera il limite di 32 KB.")
    _walk(schema)
    Draft202012Validator.check_schema(schema)


def validate_payload(schema: dict, payload: dict) -> None:
    check_schema(schema)
    Draft202012Validator(schema).validate(payload)
