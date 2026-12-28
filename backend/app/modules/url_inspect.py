"""Analisi locale e non-rete di URL forniti dall'operatore."""
from __future__ import annotations

from hashlib import sha256
import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit


MANIFEST = {
    "module_key": "fixture.url_inspect",
    "version": "1.0.0",
    "category": "url_analysis",
    "description": "Analizza sintatticamente un URL fornito dall'operatore senza DNS, HTTP o altre connessioni di rete.",
    "sources": [{
        "source_key": "operator_supplied_url",
        "source_type": "local_fixture",
        "terms_reference": "Input fornito localmente dall'operatore; nessuna fonte esterna consultata.",
        "access_method": "local_fixture",
    }],
    "required_permissions": ["analysis.execute"],
    "required_capabilities": ["python3"],
    "parameters_schema": {
        "type": "object",
        "properties": {"url": {"type": "string", "minLength": 8, "maxLength": 4096}},
        "required": ["url"],
        "additionalProperties": False,
    },
    "output_schema": {
        "type": "object",
        "properties": {
            "scheme": {"type": "string", "enum": ["http", "https"]},
            "hostname": {"type": "string"},
            "port": {"type": ["integer", "null"], "minimum": 1, "maximum": 65535},
            "is_ip_literal": {"type": "boolean"},
            "path_segments": {"type": "array", "items": {"type": "string"}},
            "query_parameter_names": {"type": "array", "items": {"type": "string"}},
            "query_parameter_count": {"type": "integer", "minimum": 0},
            "has_fragment": {"type": "boolean"},
            "sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
        },
        "required": [
            "scheme", "hostname", "port", "is_ip_literal", "path_segments",
            "query_parameter_names", "query_parameter_count", "has_fragment", "sha256"
        ],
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

_CONTROL_CHARS = re.compile(r"[\x00-\x20\x7f]")


def inspect_url(parameters: dict) -> dict:
    """Restituisce metadati sintattici; non risolve host e non apre socket."""
    raw = parameters.get("url") if isinstance(parameters, dict) else None
    if not isinstance(raw, str) or not 8 <= len(raw) <= 4096:
        raise ValueError("INVALID_URL_INPUT")
    if raw != raw.strip() or _CONTROL_CHARS.search(raw) or "\\" in raw:
        raise ValueError("INVALID_URL_FORMAT")

    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("UNSUPPORTED_URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL_CREDENTIALS_NOT_ALLOWED")
        port = parsed.port
        hostname_raw = parsed.hostname.rstrip(".")
        if not hostname_raw:
            raise ValueError("INVALID_HOSTNAME")
        try:
            ipaddress.ip_address(hostname_raw)
            is_ip_literal = True
            hostname = hostname_raw.lower()
        except ValueError:
            is_ip_literal = False
            hostname = hostname_raw.encode("idna").decode("ascii").lower()
        if len(hostname) > 253:
            raise ValueError("INVALID_HOSTNAME")
        segments = [segment for segment in parsed.path.split("/") if segment]
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=100)
        names = sorted({key for key, _ in query_pairs})
    except (UnicodeError, ValueError) as exc:
        if str(exc).startswith(("INVALID_", "UNSUPPORTED_", "URL_")):
            raise
        raise ValueError("INVALID_URL_FORMAT") from exc

    return {
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "is_ip_literal": is_ip_literal,
        "path_segments": segments,
        "query_parameter_names": names,
        "query_parameter_count": len(query_pairs),
        "has_fragment": bool(parsed.fragment),
        "sha256": sha256(raw.encode("utf-8")).hexdigest(),
    }
