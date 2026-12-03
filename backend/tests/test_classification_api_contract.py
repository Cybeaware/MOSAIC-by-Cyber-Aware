from fastapi.testclient import TestClient

from app.postgres_main import app
from app.security.classification import (
    ClassificationInput,
    DeclassificationRequest,
    ClassificationLevel,
    apply_ai_suggestion,
    classify,
    validate_declassification,
)


def test_classification_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/investigations/{investigation_id}/classification" in paths
    assert "/api/v1/investigations/{investigation_id}/classification/raise" in paths
    assert "/api/v1/investigations/{investigation_id}/classification/declassification-requests" in paths
    assert "/api/v1/investigations/{investigation_id}/classification/declassification-requests/{request_id}/approve" in paths


def test_public_source_does_not_automatically_declassify_data():
    assert classify(ClassificationInput(source_is_public=True)) == ClassificationLevel.INTERNAL
    assert classify(ClassificationInput(declared_level="public", source_is_public=True)) == ClassificationLevel.INTERNAL


def test_uncertainty_and_ai_suggestions_can_only_raise_protection():
    assert classify(ClassificationInput(uncertain=True)) == ClassificationLevel.CONFIDENTIAL
    assert apply_ai_suggestion("confidential", "public") == ClassificationLevel.CONFIDENTIAL
    assert apply_ai_suggestion("internal", "highly_confidential") == ClassificationLevel.HIGHLY_CONFIDENTIAL


def test_declassification_requires_different_authorized_approver_and_reference():
    request = DeclassificationRequest(
        current_level="confidential",
        requested_level="internal",
        requester_id="analyst-1",
        approver_id="owner-2",
        reason="Contenuto rivalutato sulla base della prova documentale.",
        approver_authorized=True,
        approval_reference="APPROVAL-2026-001",
    )
    assert validate_declassification(request) == ClassificationLevel.INTERNAL

    import pytest
    with pytest.raises(PermissionError):
        validate_declassification(DeclassificationRequest(
            current_level="confidential",
            requested_level="internal",
            requester_id="same-user",
            approver_id="same-user",
            reason="Motivazione presente.",
            approver_authorized=True,
            approval_reference="APPROVAL-SELF",
        ))
