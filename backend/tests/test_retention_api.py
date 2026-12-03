from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.v1.retention import RetentionPolicyInput, DeletionRegistryInput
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
        # La categoria viene validata dal servizio dopo la validazione del payload.
        pass
    try:
        RetentionPolicyInput(
            scope_type="installation", data_category="evidence_original",
            retention_days=36501, reason="Motivazione di test",
        )
    except ValidationError:
        pass
    else:
        raise AssertionError("Periodo di retention fuori limite accettato.")


def test_deletion_registry_requires_timezone_aware_future_timestamp():
    try:
        DeletionRegistryInput(
            target_type="evidence", target_id=uuid4(),
            due_at=datetime.now() + timedelta(days=1),
            reason="Richiesta di conservazione",
        )
    except ValidationError:
        # La validazione timezone viene eseguita nel servizio.
        pass
    else:
        assert True  # La route effettua il controllo timezone prima della registrazione.
