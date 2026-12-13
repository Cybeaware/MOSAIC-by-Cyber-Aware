"""Normalizzazione locale di indicatori OSINT forniti dall'operatore."""
from __future__ import annotations

from hashlib import sha256
import ipaddress
import re
from urllib.parse import urlsplit

from app.modules.url_inspect import inspect_url


MANIFEST = {
    "module_key": "fixture.indicator_normalize",
    "version": "1.0.0",
    "category": "osint_indicator_normalization",
    "description": "Normalizza IP, domini, email, URL e username forniti dall'operatore; non esegue DNS, HTTP o ricerche esterne.",
    "sources": [{
        "source_key": "operator_supplied_indicator",
        "source_type": "local_fixture",
        "terms_reference": "Input fornito localmente dall'operatore; nessuna fonte esterna consultata.",
        "access_method": "local_fixture",
    }],
    "required_permissions": ["analysis.execute"],
    "required_capabilities": ["python3"],
    "parameters_schema": {
        "type": "object",
        "properties": {
            "indicator_type": {"type": "string", "enum": ["ip", "domain", "email", "url", "username"]},
            "value": {"type": "string", "minLength": 1, "maxLength": 4096},
        },
        "required": ["indicator_type", "value"],
        "additionalProperties": False,
    },
    "output_schema": {
        "type": "object",
        "properties": {
            "indicator_type": {"type": "string"},
            "original_value_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
            "normalized_value": {"type": "string"},
            "display_value": {"type": "string"},
            "metadata": {"type": "object"},
        },
        "required": ["indicator_type", "original_value_sha256", "normalized_value", "display_value", "metadata"],
        "additionalProperties": False,
    },
    "max_classification": "internal",
    "compatible_worker_versions": ["1.0"],
    "minimum_cpu": 1,
    "minimum_memory_mb": 64,
    "timeout_seconds": 10,
    "network_policy": "none",
    "network_allowlist": [],
    "license_expression": "Internal-Demo-Only",
    "license_reference": "repository://MOSAIC/demo-module",
    "terms_reference": "Input locale dell'operatore; nessuna richiesta verso fonti esterne.",
    "requires_auth_bypass": False,
    "requires_unauthorized_access": False,
    "includes_persistence": False,
    "includes_malware": False,
    "includes_exfiltration": False,
}

_CONTROL = re.compile(r"[\x00-\x20\x7f]")
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_USERNAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def normalize_indicator(parameters: dict) -> dict:
    if not isinstance(parameters, dict):
        raise ValueError("INVALID_INPUT")
    kind = parameters.get("indicator_type")
    raw = parameters.get("value")
    if kind not in {"ip", "domain", "email", "url", "username"}:
        raise ValueError("UNSUPPORTED_INDICATOR_TYPE")
    if not isinstance(raw, str) or not raw or len(raw) > 4096:
        raise ValueError("INVALID_INDICATOR_VALUE")
    if raw != raw.strip() or _CONTROL.search(raw):
        raise ValueError("INVALID_INDICATOR_FORMAT")

    metadata: dict = {}
    if kind == "ip":
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ValueError("INVALID_IP_ADDRESS") from exc
        normalized = address.compressed.lower()
        metadata = {"ip_version": address.version, "is_private": address.is_private, "is_global": address.is_global}
    elif kind == "domain":
        candidate = raw.rstrip(".")
        if not candidate or "/" in candidate or ":" in candidate or "@" in candidate or "*" in candidate:
            raise ValueError("INVALID_DOMAIN")
        try:
            normalized = candidate.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("INVALID_DOMAIN") from exc
        if len(normalized) > 253:
            raise ValueError("INVALID_DOMAIN")
        labels = normalized.split(".")
        if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
            raise ValueError("INVALID_DOMAIN")
        metadata = {"label_count": len(labels), "top_level_label": labels[-1]}
    elif kind == "email":
        if raw.count("@") != 1:
            raise ValueError("INVALID_EMAIL")
        local, domain = raw.rsplit("@", 1)
        if not local or len(local) > 64 or any(ch.isspace() for ch in local) or any(ch in local for ch in '<>()[]\\",;:'):
            raise ValueError("INVALID_EMAIL")
        try:
            domain_ascii = domain.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("INVALID_EMAIL") from exc
        labels = domain_ascii.split(".")
        if len(domain_ascii) > 253 or len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
            raise ValueError("INVALID_EMAIL")
        normalized = f"{local.casefold()}@{domain_ascii}"
        metadata = {"domain": domain_ascii}
    elif kind == "url":
        result = inspect_url({"url": raw})
        parsed = urlsplit(raw)
        host = result["hostname"]
        port = f":{result['port']}" if result["port"] is not None else ""
        normalized = f"{result['scheme']}://{host}{port}{parsed.path or '/'}"
        if parsed.query:
            # I valori dei parametri non vengono copiati nell'output.
            normalized += "?[redacted]"
        metadata = {
            "scheme": result["scheme"],
            "hostname": host,
            "port": result["port"],
            "query_parameter_count": result["query_parameter_count"],
            "has_fragment": result["has_fragment"],
            "url_sha256": result["sha256"],
        }
    else:
        candidate = raw[1:] if raw.startswith("@") else raw
        if not _USERNAME.fullmatch(candidate):
            raise ValueError("INVALID_USERNAME")
        normalized = candidate.casefold()
        metadata = {"has_at_prefix": raw.startswith("@")}

    return {
        "indicator_type": kind,
        "original_value_sha256": sha256(raw.encode("utf-8")).hexdigest(),
        "normalized_value": normalized,
        "display_value": normalized,
        "metadata": metadata,
    }
