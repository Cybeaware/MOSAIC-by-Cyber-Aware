from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.security.authorization import (
    PolicyDecision,
    Principal,
    ResourceContext,
    evaluate,
)


def fixtures(role="operator", mfa=False):
    installation = uuid4()
    organization = uuid4()
    user = uuid4()
    principal = Principal(
        user_id=user,
        installation_id=installation,
        organization_ids=frozenset({organization}),
        investigation_roles=frozenset({role}),
        active=True,
        mfa_verified=mfa,
    )
    resource = ResourceContext(
        installation_id=installation,
        organization_id=organization,
        resource_type="investigation",
        resource_id=uuid4(),
        classification_level="internal",
        owner_user_id=user,
    )
    return principal, resource


def test_operator_can_annotate_but_not_export():
    principal, resource = fixtures("operator")
    assert evaluate(principal, resource, "evidence.annotate").decision is PolicyDecision.ALLOW
    assert evaluate(principal, resource, "report.export").decision is PolicyDecision.DENY


def test_viewer_is_read_only():
    principal, resource = fixtures("viewer")
    assert evaluate(principal, resource, "evidence.read").decision is PolicyDecision.ALLOW
    assert evaluate(principal, resource, "evidence.upload").decision is PolicyDecision.DENY


def test_admin_requires_mfa_and_cannot_transfer_ownership():
    principal, resource = fixtures("admin", mfa=False)
    assert evaluate(principal, resource, "investigation.read").decision is PolicyDecision.DENY
    principal, resource = fixtures("admin", mfa=True)
    assert evaluate(principal, resource, "investigation.transfer_owner").decision is PolicyDecision.DENY


def test_owner_can_transfer_ownership_only_with_mfa():
    principal, resource = fixtures("owner", mfa=True)
    assert evaluate(principal, resource, "investigation.transfer_owner").decision is PolicyDecision.ALLOW


def test_unknown_context_or_cross_installation_denies():
    principal, resource = fixtures()
    assert evaluate(None, resource, "investigation.read").decision is PolicyDecision.INDETERMINATE
    other = ResourceContext(**{**resource.__dict__, "installation_id": uuid4()})
    assert evaluate(principal, other, "investigation.read").decision is PolicyDecision.DENY


def test_expired_session_denies():
    principal, resource = fixtures()
    expired = Principal(**{**principal.__dict__, "session_expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)})
    assert evaluate(expired, resource, "investigation.read").decision is PolicyDecision.DENY
