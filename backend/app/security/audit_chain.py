"""Utility condivise per serializzare le catene append-only."""
from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.organizations import Installation


def lock_installation_audit_chain(db: Session, installation_id: UUID) -> None:
    """Blocca la riga padre per serializzare la creazione di eventi audit.

    Il lock è transazionale e richiede un installation context RLS già impostato.
    """
    locked_id = db.scalar(
        select(Installation.id)
        .where(Installation.id == installation_id)
        .with_for_update()
    )
    if locked_id is None:
        raise RuntimeError("Installazione non disponibile per la scrittura audit.")
