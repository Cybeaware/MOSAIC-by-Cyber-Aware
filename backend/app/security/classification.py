"""Motore deterministico di classificazione MOSAIC.

Le proposte AI possono aumentare la protezione, mai ridurla o concedere permessi.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Iterable


class ClassificationLevel(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    HIGHLY_CONFIDENTIAL = 3


_LEVEL_NAMES = {
    "public": ClassificationLevel.PUBLIC,
    "internal": ClassificationLevel.INTERNAL,
    "confidential": ClassificationLevel.CONFIDENTIAL,
    "highly_confidential": ClassificationLevel.HIGHLY_CONFIDENTIAL,
}


def parse_level(value: str | ClassificationLevel) -> ClassificationLevel:
    if isinstance(value, ClassificationLevel):
        return value
    try:
        return _LEVEL_NAMES[value.strip().lower()]
    except (AttributeError, KeyError) as exc:
        raise ValueError("Livello di classificazione non valido.") from exc


def level_name(value: ClassificationLevel) -> str:
    return value.name.lower()


def most_restrictive(*values: str | ClassificationLevel) -> ClassificationLevel:
    if not values:
        return ClassificationLevel.INTERNAL
    return max(parse_level(value) for value in values)


@dataclass(frozen=True)
class ClassificationInput:
    declared_level: str | None = None
    source_is_public: bool = False
    public_release_approved: bool = False
    uncertain: bool = False
    inherited_levels: tuple[str, ...] = ()


def classify(inputs: ClassificationInput) -> ClassificationLevel:
    """Applica default, incertezza, ereditarietà e regola sul dato da fonte pubblica."""
    candidates: list[ClassificationLevel] = []
    if inputs.declared_level:
        candidates.append(parse_level(inputs.declared_level))
    else:
        candidates.append(ClassificationLevel.INTERNAL)
    candidates.extend(parse_level(item) for item in inputs.inherited_levels)

    # Una fonte pubblicamente accessibile non rende pubblico il dato.
    if inputs.declared_level == "public" and not inputs.public_release_approved:
        candidates.append(ClassificationLevel.INTERNAL)

    if inputs.uncertain:
        candidates.append(ClassificationLevel.CONFIDENTIAL)

    level = max(candidates)
    if level == ClassificationLevel.PUBLIC and not inputs.public_release_approved:
        return ClassificationLevel.INTERNAL
    return level


def apply_ai_suggestion(
    current_level: str | ClassificationLevel,
    suggested_level: str | ClassificationLevel,
) -> ClassificationLevel:
    """Un suggerimento AI può solo mantenere o innalzare la protezione."""
    return most_restrictive(current_level, suggested_level)


@dataclass(frozen=True)
class DeclassificationRequest:
    current_level: str
    requested_level: str
    requester_id: str
    approver_id: str
    reason: str
    approver_authorized: bool
    approval_reference: str


def validate_declassification(request: DeclassificationRequest) -> ClassificationLevel:
    current = parse_level(request.current_level)
    target = parse_level(request.requested_level)
    if target >= current:
        raise ValueError("La richiesta non costituisce una declassificazione.")
    if not request.reason.strip() or not request.approval_reference.strip():
        raise ValueError("Motivazione e riferimento di approvazione sono obbligatori.")
    if request.requester_id == request.approver_id:
        raise PermissionError("Il richiedente non può auto-approvare la declassificazione.")
    if not request.approver_authorized:
        raise PermissionError("L'approvatore non possiede l'autorità richiesta.")
    return target
