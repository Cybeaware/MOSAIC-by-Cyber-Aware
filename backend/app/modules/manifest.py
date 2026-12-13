"""Schema tipizzato per manifest moduli MOSAIC."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ModuleSource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_key: str = Field(min_length=1, max_length=120)
    source_type: Literal["public", "consented", "owned", "local_fixture"]
    terms_reference: str = Field(min_length=1, max_length=512)
    access_method: Literal["public_api", "public_page", "authorized_export", "local_fixture"]


class ModuleManifest(BaseModel):
    """Metadati dichiarati e validati prima della registrazione/esecuzione."""

    model_config = ConfigDict(extra="forbid")

    module_key: str = Field(min_length=3, max_length=120, pattern=r"^[a-z0-9][a-z0-9._-]+$")
    version: str = Field(min_length=1, max_length=80)
    category: str = Field(min_length=1, max_length=80)
    description: str = Field(min_length=1, max_length=2000)
    sources: list[ModuleSource] = Field(min_length=1)
    required_permissions: list[str] = Field(default_factory=list)
    required_capabilities: list[str] = Field(default_factory=list)
    parameters_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any]
    max_classification: Literal["public", "internal", "confidential", "highly_confidential"]
    compatible_worker_versions: list[str] = Field(min_length=1)
    allowed_regions: list[str] = Field(default_factory=list)
    isolation_required: bool = False
    minimum_cpu: int = Field(default=1, ge=0)
    minimum_memory_mb: int = Field(default=256, ge=0)
    timeout_seconds: int = Field(gt=0)
    network_policy: Literal["none", "allowlist"] = "none"
    network_allowlist: list[str] = Field(default_factory=list)
    license_expression: str = Field(min_length=1, max_length=255)
    license_reference: str = Field(min_length=1, max_length=512)
    terms_reference: str = Field(min_length=1, max_length=512)
    requires_auth_bypass: bool = False
    requires_unauthorized_access: bool = False
    includes_persistence: bool = False
    includes_malware: bool = False
    includes_exfiltration: bool = False

    @field_validator("sources")
    @classmethod
    def unique_sources(cls, value: list[ModuleSource]) -> list[ModuleSource]:
        keys = [source.source_key for source in value]
        if len(keys) != len(set(keys)):
            raise ValueError("Le fonti del manifest devono avere source_key univoci.")
        return value

    @field_validator("allowed_regions")
    @classmethod
    def unique_allowed_regions(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value) or len(value) != len(set(value)):
            raise ValueError("allowed_regions deve contenere regioni non vuote e univoche.")
        return value

    @field_validator("network_allowlist")
    @classmethod
    def require_allowlist_for_egress(cls, value: list[str], info):
        # La coerenza incrociata viene verificata in model_validator.
        return value

    @model_validator(mode="after")
    def enforce_safe_execution_boundary(self):
        forbidden = (
            self.requires_auth_bypass
            or self.requires_unauthorized_access
            or self.includes_persistence
            or self.includes_malware
            or self.includes_exfiltration
        )
        if forbidden:
            raise ValueError("Il manifest richiede capacità fuori dal perimetro OSINT consentito.")
        if self.network_policy == "allowlist" and not self.network_allowlist:
            raise ValueError("Un modulo con egress allowlist deve dichiarare almeno un host autorizzato.")
        if self.network_policy == "none" and self.network_allowlist:
            raise ValueError("network_allowlist non è ammessa con network_policy='none'.")
        return self
