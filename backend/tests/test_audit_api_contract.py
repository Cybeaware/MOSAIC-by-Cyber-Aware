from uuid import uuid4

from fastapi.testclient import TestClient

from app.postgres_main import app
from app.security.authorization import PolicyDecision, Principal, ResourceContext, evaluate


def test_audit_integrity_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/audit/security/integrity" in paths
    assert "/api/v1/audit/public-key" in paths
    assert "/api/v1/audit/checkpoints" in paths
    assert "/api/v1/audit/checkpoints/{checkpoint_id}/verify" in paths
    assert "/api/v1/audit/public-key" in paths
    assert "/api/v1/investigations/{investigation_id}/audit/integrity" in paths
    assert "/api/v1/investigations/{investigation_id}/audit/events" in paths
    assert "/api/v1/investigations/{investigation_id}/evidence/{evidence_id}/custody/integrity" in paths


def test_security_audit_integrity_requires_authentication():
    response = TestClient(app).get(
        "/api/v1/audit/security/integrity",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401


def test_checkpoint_creation_requires_authentication():
    response = TestClient(app).post(
        "/api/v1/audit/checkpoints",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401


def test_only_owner_and_admin_roles_receive_audit_read_permission():
    installation_id = uuid4()
    organization_id = uuid4()
    resource = ResourceContext(
        installation_id=installation_id,
        organization_id=organization_id,
        resource_type="investigation",
        resource_id=uuid4(),
        classification_level="internal",
    )

    def principal(role):
        return Principal(
            user_id=uuid4(),
            installation_id=installation_id,
            organization_ids=frozenset({organization_id}),
            investigation_roles=frozenset({role}),
            active=True,
            mfa_verified=True,
            clearance="internal",
        )

    assert evaluate(principal("owner"), resource, "audit.read").decision == PolicyDecision.ALLOW
    assert evaluate(principal("admin"), resource, "audit.read").decision == PolicyDecision.ALLOW
    assert evaluate(principal("operator"), resource, "audit.read").decision == PolicyDecision.DENY
    assert evaluate(principal("viewer"), resource, "audit.read").decision == PolicyDecision.DENY


def test_investigation_activity_timeline_requires_authentication():
    response = TestClient(app).get(
        f"/api/v1/investigations/{uuid4()}/audit/events",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401
