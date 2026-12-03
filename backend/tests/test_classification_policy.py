import pytest

from app.security.classification import (
    ClassificationInput,
    ClassificationLevel,
    DeclassificationRequest,
    apply_ai_suggestion,
    classify,
    validate_declassification,
)


def test_default_classification_is_internal():
    assert classify(ClassificationInput()) is ClassificationLevel.INTERNAL


def test_public_source_does_not_make_content_public():
    result = classify(ClassificationInput(declared_level="public", source_is_public=True))
    assert result is ClassificationLevel.INTERNAL


def test_uncertainty_promotes_to_confidential():
    assert classify(ClassificationInput(uncertain=True)) is ClassificationLevel.CONFIDENTIAL


def test_ai_suggestion_cannot_lower_classification():
    assert apply_ai_suggestion("confidential", "public") is ClassificationLevel.CONFIDENTIAL


def test_declassification_requires_independent_authorized_approval():
    valid = DeclassificationRequest(
        current_level="confidential",
        requested_level="internal",
        requester_id="a",
        approver_id="b",
        reason="Review authorized public release.",
        approver_authorized=True,
        approval_reference="approval-001",
    )
    assert validate_declassification(valid) is ClassificationLevel.INTERNAL
    with pytest.raises(PermissionError):
        validate_declassification(DeclassificationRequest(**{**valid.__dict__, "approver_id": "a"}))
