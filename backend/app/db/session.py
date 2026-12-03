"""Connessione PostgreSQL e contesto tenant per transazione."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings


engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_recycle=1800,
    echo=settings.sql_echo,
    future=True,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@contextmanager
def tenant_session(installation_id: UUID) -> Iterator[Session]:
    """Apre una transazione e imposta il contesto RLS in modo transaction-local.

    Il valore deve provenire da identità/autorizzazione verificate lato server,
    mai direttamente da un header o body non validato del client.
    """
    with SessionLocal.begin() as session:
        session.execute(
            text("SELECT set_config('mosaic.installation_id', :installation_id, true)"),
            {"installation_id": str(installation_id)},
        )
        yield session
