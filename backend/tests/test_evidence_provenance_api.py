from datetime import datetime, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from uuid import uuid4

from fastapi.testclient import TestClient
from app.postgres_main import app
from app.api.v1.evidence import _custody_chain_integrity


def _event(evidence_id, event_id, previous_hash, event_type, occurred_at):
    body = {
        "event_id": str(event_id),
        "evidence_id": str(evidence_id),
        "actor_reference": "synthetic-actor",
        "event_type": event_type,
        "details": {"source": "synthetic"},
        "occurred_at": occurred_at.isoformat(),
        "previous_hash": previous_hash,
    }
    digest = sha256(
        (previous_hash or "").encode("ascii")
        + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return SimpleNamespace(
        id=event_id, actor_reference="synthetic-actor", event_type=event_type,
        details={"source": "synthetic"}, occurred_at=occurred_at,
        previous_hash=previous_hash, event_hash=digest,
    )


def test_custody_chain_integrity_accepts_valid_linked_events():
    evidence_id = uuid4()
    first = _event(evidence_id, uuid4(), None, "evidence_acquired", datetime.now(timezone.utc))
    second = _event(evidence_id, uuid4(), first.event_hash, "integrity_verified", datetime.now(timezone.utc))
    assert _custody_chain_integrity([first, second], evidence_id) is True


def test_custody_chain_integrity_rejects_modified_event_and_broken_link():
    evidence_id = uuid4()
    first = _event(evidence_id, uuid4(), None, "evidence_acquired", datetime.now(timezone.utc))
    second = _event(evidence_id, uuid4(), "0" * 64, "integrity_verified", datetime.now(timezone.utc))
    assert _custody_chain_integrity([first, second], evidence_id) is False
    first.details["source"] = "tampered"
    assert _custody_chain_integrity([first], evidence_id) is False


def test_evidence_provenance_route_is_registered_and_requires_authentication():
    paths = app.openapi()["paths"]
    assert "/api/v1/evidence/{evidence_id}/provenance" in paths
    response = TestClient(app).get(
        f"/api/v1/evidence/{uuid4()}/provenance",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
    )
    assert response.status_code == 401
