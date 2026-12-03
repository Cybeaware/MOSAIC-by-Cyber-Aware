"""Test PostgreSQL del ciclo checkpoint Merkle + Ed25519."""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4, UUID

import pytest
from fastapi import HTTPException
from sqlalchemy import text
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.api.v1.audit import create_audit_checkpoint, verify_audit_checkpoint
from app.api.v1.dependencies import CurrentActor
from app.db.session import SessionLocal
from app.models import (
    Installation,
    Membership,
    Organization,
    SecurityAuditEvent,
    User,
)


@pytest.mark.skipif(
    not os.environ.get("MOSAIC_DATABASE_URL"),
    reason="Richiede PostgreSQL migrato (abilitato nella CI).",
)
def test_postgres_checkpoint_is_signed_immutable_and_verifiable(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setenv(
        "MOSAIC_AUDIT_SIGNING_KEY",
        base64.urlsafe_b64encode(private_raw).decode("ascii").rstrip("="),
    )
    monkeypatch.setenv(
        "MOSAIC_AUDIT_VERIFY_KEY",
        base64.urlsafe_b64encode(public_raw).decode("ascii").rstrip("="),
    )

    installation_id = uuid4()
    organization_id = uuid4()
    owner_user_id = uuid4()
    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, false)"),
            {"scope": str(installation_id)},
        )
        installation = Installation(
            id=installation_id,
            name="Audit checkpoint integration",
            deployment_profile="self_hosted",
            status="active",
        )
        organization = Organization(
            id=organization_id,
            installation_id=installation_id,
            name="Audit Checkpoint Org",
            slug=f"audit-checkpoint-{str(organization_id)[:8]}",
            status="active",
        )
        owner = User(
            id=owner_user_id,
            identity_installation_id=installation_id,
            display_name="Checkpoint Owner",
            status="active",
        )
        membership = Membership(
            organization_id=organization_id,
            installation_id=installation_id,
            user_id=owner_user_id,
            identity_installation_id=installation_id,
            role_code="owner",
            status="active",
            clearance_level="internal",
        )
        db.add(installation)
        db.flush()
        db.add_all([organization, owner])
        db.flush()
        db.add(membership)
        db.flush()

        event_id = uuid4()
        event_body = {
            "event_id": str(event_id),
            "installation_id": str(installation_id),
            "actor_type": "user",
            "actor_reference": str(owner_user_id),
            "action": "test.checkpoint.seed",
            "result": "success",
            "reason": "Synthetic integration event",
            "source": "api",
            "occurred_at": now.isoformat(),
            "previous_hash": None,
        }
        event_hash = sha256(
            json.dumps(
                event_body,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        db.add(SecurityAuditEvent(
            id=event_id,
            installation_id=installation_id,
            actor_type="user",
            actor_reference=str(owner_user_id),
            action="test.checkpoint.seed",
            result="success",
            reason="Synthetic integration event",
            source="api",
            resource_type=None,
            resource_id=None,
            correlation_id=None,
            policy_version=None,
            occurred_at=now,
            previous_hash=None,
            event_hash=event_hash,
            details={},
        ))
        db.commit()

        actor = CurrentActor(
            user_id=owner_user_id,
            installation_id=installation_id,
            session_id=uuid4(),
            mfa_verified=True,
            memberships=(membership,),
        )
        created = create_audit_checkpoint(actor, db)
        assert created["sequence_number"] == 1
        assert created["event_count"] == 1
        assert created["merkle_root"]
        assert created["checkpoint_hash"]
        assert created["signature_base64url"]
        assert created["external_anchor_status"] == "not_anchored"

        verified = verify_audit_checkpoint(UUID(created["id"]), actor, db)
        assert verified["is_valid"] is True
        assert verified["coverage_valid"] is True
        assert verified["previous_checkpoint_valid"] is True
        assert verified["merkle_root_valid"] is True
        assert verified["checkpoint_hash_valid"] is True
        assert verified["signature_valid"] is True

        with pytest.raises(HTTPException) as no_new_events:
            create_audit_checkpoint(actor, db)
        assert no_new_events.value.status_code == 409
