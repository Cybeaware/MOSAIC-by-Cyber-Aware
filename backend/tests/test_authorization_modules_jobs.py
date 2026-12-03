from datetime import datetime, timezone
from uuid import uuid4

from app.security.authorization import (
    PolicyDecision,
    Principal,
    ResourceContext,
    evaluate,
)


def test_operator_can_execute_analysis_but_viewer_cannot():
    installation_id = uuid4()
    organization_id = uuid4()
    principal = Principal(
        user_id=uuid4(),
        installation_id=installation_id,
        organization_ids=frozenset({organization_id}),
        investigation_roles=frozenset({"operator"}),
        active=True,
        mfa_verified=False,
    )
    resource = ResourceContext(
        installation_id=installation_id,
        organization_id=organization_id,
        resource_type="investigation",
        resource_id=uuid4(),
        classification_level="internal",
    )
    assert evaluate(principal, resource, "analysis.execute").decision == PolicyDecision.ALLOW
    viewer = Principal(
        user_id=uuid4(),
        installation_id=installation_id,
        organization_ids=frozenset({organization_id}),
        investigation_roles=frozenset({"viewer"}),
        active=True,
        mfa_verified=False,
    )
    assert evaluate(viewer, resource, "analysis.execute").decision == PolicyDecision.DENY


def test_owner_worker_management_requires_mfa():
    installation_id = uuid4()
    organization_id = uuid4()
    principal = Principal(
        user_id=uuid4(),
        installation_id=installation_id,
        organization_ids=frozenset({organization_id}),
        investigation_roles=frozenset({"owner"}),
        active=True,
        mfa_verified=False,
    )
    resource = ResourceContext(
        installation_id=installation_id,
        organization_id=organization_id,
        resource_type="investigation",
        resource_id=uuid4(),
        classification_level="internal",
    )
    assert evaluate(principal, resource, "worker.manage").decision == PolicyDecision.DENY
    with_mfa = Principal(
        user_id=principal.user_id,
        installation_id=installation_id,
        organization_ids=frozenset({organization_id}),
        investigation_roles=frozenset({"owner"}),
        active=True,
        mfa_verified=True,
    )
    assert evaluate(with_mfa, resource, "worker.manage").decision == PolicyDecision.ALLOW


def test_only_owner_can_verify_knowledge_graph_relationships():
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
        )

    assert evaluate(principal("owner"), resource, "graph.verify").decision == PolicyDecision.ALLOW
    assert evaluate(principal("admin"), resource, "graph.verify").decision == PolicyDecision.DENY
    assert evaluate(principal("operator"), resource, "graph.verify").decision == PolicyDecision.DENY
