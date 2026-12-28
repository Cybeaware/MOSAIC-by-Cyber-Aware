from datetime import datetime, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from uuid import uuid4

from app.security.integrity import (
    security_audit_body,
    security_audit_ensure_ascii,
    verify_hash_chain,
)


def _event(previous_hash, details):
    event_id = uuid4()
    occurred_at = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    body = {
        "event_id": str(event_id),
        "previous_hash": previous_hash,
        "details": details,
        "occurred_at": occurred_at.isoformat(),
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = sha256((previous_hash or "").encode("ascii") + encoded).hexdigest()
    return SimpleNamespace(
        id=event_id,
        previous_hash=previous_hash,
        details=details,
        occurred_at=occurred_at,
        event_hash=digest,
    )


def test_hash_chain_verification_is_order_independent_and_detects_tampering():
    first = _event(None, {"message": "first"})
    second = _event(first.event_hash, {"message": "second"})
    valid = verify_hash_chain([second, first], lambda item: {
        "event_id": str(item.id),
        "previous_hash": item.previous_hash,
        "details": item.details,
        "occurred_at": item.occurred_at.isoformat(),
    })
    assert valid.is_valid is True
    assert valid.event_count == 2
    assert valid.verified_count == 2
    assert valid.first_event_id == str(first.id)
    assert valid.last_event_id == str(second.id)

    tampered_second = SimpleNamespace(
        id=second.id,
        previous_hash=second.previous_hash,
        details={"message": "tampered"},
        occurred_at=second.occurred_at,
        event_hash=second.event_hash,
    )
    tampered = verify_hash_chain([first, tampered_second], lambda item: {
        "event_id": str(item.id),
        "previous_hash": item.previous_hash,
        "details": item.details,
        "occurred_at": item.occurred_at.isoformat(),
    })
    assert tampered.is_valid is False
    assert any(item.code == "event_hash_mismatch" for item in tampered.findings)


def test_hash_chain_verification_detects_forks_and_disconnected_events():
    root = _event(None, {"message": "root"})
    first_child = _event(root.event_hash, {"message": "child-a"})
    second_child = _event(root.event_hash, {"message": "child-b"})
    fork = verify_hash_chain([root, first_child, second_child], lambda item: {
        "event_id": str(item.id),
        "previous_hash": item.previous_hash,
        "details": item.details,
        "occurred_at": item.occurred_at.isoformat(),
    })
    assert fork.is_valid is False
    assert any(item.code == "chain_fork" for item in fork.findings)


def test_security_audit_verifier_handles_auth_worker_and_membership_encodings():
    installation_id = uuid4()
    occurred_at = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)

    def event_base(previous_hash, *, source, resource_type, policy_version, actor_type="user"):
        return SimpleNamespace(
            id=uuid4(),
            installation_id=installation_id,
            actor_type=actor_type,
            actor_reference="tester",
            action="audit.test",
            resource_type=resource_type,
            resource_id=uuid4() if resource_type else None,
            result="success",
            reason="Motivazione test",
            source=source,
            policy_version=policy_version,
            occurred_at=occurred_at,
            previous_hash=previous_hash,
            details={"nota": "caffè"},
            event_hash="",
        )

    events = [
        event_base(None, source="api", resource_type=None, policy_version=None),
        event_base("", source="api", resource_type="evidence_file", policy_version="resource-access-1"),
        event_base("", source="api", resource_type="worker", policy_version="worker-registry-1"),
        event_base("", source="api", resource_type="organization_membership", policy_version="membership-clearance-1"),
        event_base("", source="worker-api", resource_type="job", policy_version="worker-jobs-1", actor_type="worker"),
    ]
    previous_hash = None
    for item in events:
        item.previous_hash = previous_hash
        body = security_audit_body(item)
        encoded = json.dumps(
            body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=security_audit_ensure_ascii(item),
        ).encode("utf-8")
        item.event_hash = sha256(
            (previous_hash or "").encode("ascii") + encoded
        ).hexdigest()
        previous_hash = item.event_hash

    result = verify_hash_chain(
        list(reversed(events)),
        security_audit_body,
        ensure_ascii=security_audit_ensure_ascii,
    )
    assert result.is_valid is True
    assert result.event_count == 5
    assert result.verified_count == 5
