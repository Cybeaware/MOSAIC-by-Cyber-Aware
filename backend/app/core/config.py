"""Configurazione runtime MOSAIC.

I valori sensibili arrivano dall'ambiente/secret manager; nessun segreto è
incluso nel codice. Il prototipo SQLite resta disponibile solo tramite il
vecchio entrypoint fino al completamento della migrazione applicativa.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    environment: str
    sql_echo: bool

    @classmethod
    def from_environment(cls) -> "Settings":
        database_url = os.environ.get("MOSAIC_DATABASE_URL", "").strip()
        if not database_url:
            raise RuntimeError(
                "MOSAIC_DATABASE_URL non configurata. Impostare la connessione "
                "PostgreSQL tramite ambiente o secret manager."
            )
        return cls(
            database_url=database_url,
            environment=os.environ.get("MOSAIC_ENVIRONMENT", "development"),
            sql_echo=os.environ.get("MOSAIC_SQL_ECHO", "false").lower() == "true",
        )


settings = Settings.from_environment()
