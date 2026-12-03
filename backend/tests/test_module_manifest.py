import pytest
from pydantic import ValidationError

from app.modules.manifest import ModuleManifest


def valid_manifest(**overrides):
    data = {
        "module_key": "public.directory.lookup",
        "version": "1.0.0",
        "category": "public_records",
        "description": "Consulta una fixture sintetica controllata.",
        "sources": [{
            "source_key": "synthetic_directory",
            "source_type": "public",
            "terms_reference": "fixtures/terms.md",
            "access_method": "local_fixture",
        }],
        "required_permissions": ["investigation.read", "analysis.execute"],
        "required_capabilities": ["python"],
        "parameters_schema": {"type": "object"},
        "output_schema": {"type": "object"},
        "max_classification": "internal",
        "compatible_worker_versions": ["1.0.0"],
        "minimum_cpu": 1,
        "minimum_memory_mb": 256,
        "timeout_seconds": 30,
        "network_policy": "none",
        "network_allowlist": [],
        "license_expression": "MIT",
        "license_reference": "LICENSE",
        "terms_reference": "docs/terms.md",
    }
    data.update(overrides)
    return data


def test_manifest_accepts_safe_fixture_module():
    manifest = ModuleManifest.model_validate(valid_manifest())
    assert manifest.module_key == "public.directory.lookup"


@pytest.mark.parametrize("forbidden", [
    "requires_auth_bypass",
    "requires_unauthorized_access",
    "includes_persistence",
    "includes_malware",
    "includes_exfiltration",
])
def test_manifest_rejects_forbidden_execution_capabilities(forbidden):
    with pytest.raises(ValidationError):
        ModuleManifest.model_validate(valid_manifest(**{forbidden: True}))


def test_manifest_requires_explicit_egress_allowlist():
    with pytest.raises(ValidationError):
        ModuleManifest.model_validate(valid_manifest(network_policy="allowlist"))


def test_manifest_rejects_duplicate_source_keys():
    data = valid_manifest()
    data["sources"].append(dict(data["sources"][0]))
    with pytest.raises(ValidationError):
        ModuleManifest.model_validate(data)
