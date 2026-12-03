from datetime import datetime, timedelta, timezone
from uuid import uuid4
from types import SimpleNamespace

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.v1.retention import (
    RetentionPolicyInput, DeletionRegistryInput, _resolve_effective_retention,
)
from app.postgres_main import app


def test_retention_and_legal_hold_routes_are_registered_and_require_authentication():
    paths = app.openapi()["paths"]
    assert "/api/v1/retention/policies" in paths
    assert "/api/v1/retention/legal-holds" in paths
    assert "/api/v1/retention/legal-holds/{hold_id}/release" in paths
    assert "/api/v1/retention/deletion-registry" in paths
    client = TestClient(app)
    headers = {"X-MOSAIC-Installation-ID": str(uuid4())}
    assert client.get("/api/v1/retention/policies", headers=headers).status_code == 401
    assert client.get("/api/v1/retention/legal-holds", headers=headers).status_code == 401
    assert client.get("/api/v1/retention/deletion-registry", headers=headers).status_code == 401


def test_retention_policy_rejects_unknown_categories_and_unbounded_values():
    try:
        RetentionPolicyInput(
            scope_type="installation", data_category="everything",
            retention_days=30, reason="Motivazione di test",
        )
    except ValidationError:
        pass
    else:
        raise AssertionError("Categoria retention non valida accettata.")
    try:
        RetentionPolicyInput(
            scope_type="installation", data_category="evidence_original",
            retention_days=36501, reason="Motivazione di test",
        )
    except ValidationError:
        pass
    else:
        raise AssertionError("Periodo di retention fuori limite accettato.")


def test_deletion_registry_requires_timezone_aware_timestamp():
    try:
        DeletionRegistryInput(
            target_type="evidence", target_id=uuid4(),
            due_at=datetime.now() + timedelta(days=1),
            reason="Richiesta di conservazione",
        )
    except ValidationError:
        pass
    else:
        raise AssertionError("Timestamp senza fuso orario accettato.")


def test_effective_retention_uses_longest_applicable_period():
    rows = [
        SimpleNamespace(retention_days=30),
        SimpleNamespace(retention_days=365),
        SimpleNamespace(retention_days=90),
    ]
    assert _resolve_effective_retention(rows) == {
        "retention_days": 365, "indefinite": False, "has_policy": True,
    }


def test_effective_retention_indefinite_policy_overrides_finite_periods():
    rows = [SimpleNamespace(retention_days=30), SimpleNamespace(retention_days=None)]
    assert _resolve_effective_retention(rows) == {
        "retention_days": None, "indefinite": True, "has_policy": True,
    }


def test_effective_retention_distinguishes_no_policy_from_indefinite_policy():
    assert _resolve_effective_retention([]) == {
        "retention_days": None, "indefinite": False, "has_policy": False,
    }
    assert _resolve_effective_retention([SimpleNamespace(retention_days=None)]) == {
        "retention_days": None, "indefinite": True, "has_policy": True,
    }
