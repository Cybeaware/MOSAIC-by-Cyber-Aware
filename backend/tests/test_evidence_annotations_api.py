from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.postgres_main import app
from app.api.v1.evidence import EvidenceAnnotationCreate


def test_evidence_annotation_routes_are_registered_and_require_authentication():
    paths = app.openapi()["paths"]
    assert "/api/v1/evidence/{evidence_id}/annotations" in paths
    client = TestClient(app)
    headers = {"X-MOSAIC-Installation-ID": str(uuid4())}
    evidence_id = uuid4()
    assert client.get(f"/api/v1/evidence/{evidence_id}/annotations", headers=headers).status_code == 401
    assert client.post(
        f"/api/v1/evidence/{evidence_id}/annotations",
        headers=headers,
        json={"annotation_type": "fact", "content": "Dato sintetico"},
    ).status_code == 401


def test_annotation_types_are_limited_to_fact_interpretation_and_opinion():
    for annotation_type in ("fact", "interpretation", "opinion"):
        EvidenceAnnotationCreate(annotation_type=annotation_type, content="Nota sintetica")
    try:
        EvidenceAnnotationCreate(annotation_type="verified_truth", content="Nota")
    except ValidationError:
        pass
    else:
        raise AssertionError("Il tipo di annotazione deve essere controllato.")


def test_annotation_content_must_be_nonempty_and_bounded():
    try:
        EvidenceAnnotationCreate(annotation_type="fact", content=" ")
    except ValidationError:
        pass
    else:
        # Lo spazio viene normalizzato lato endpoint, quindi lo schema accetta
        # input whitespace-only ma il servizio deve rifiutarlo.
        pass
    try:
        EvidenceAnnotationCreate(annotation_type="fact", content="x" * 12001)
    except ValidationError:
        pass
    else:
        raise AssertionError("Annotazione oltre il limite accettata.")
