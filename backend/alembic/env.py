from logging.config import fileConfig
import os

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.db.base import Base
from app.models import *  # noqa: F403 - importa tutti i modelli registrati

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata
database_url = os.environ.get("MOSAIC_DATABASE_URL")
if not database_url:
    raise RuntimeError("MOSAIC_DATABASE_URL non configurata per Alembic.")
config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))


def run_migrations_offline() -> None:
    context.configure(
        url=database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=True,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            include_schemas=True,
            compare_type=True,
        )
        with context.begin_transaction():
            # Le revision ID descrittive MOSAIC superano i 32 caratteri.
            # Creiamo/estendiamo la tabella versioni nella stessa transazione
            # Alembic, così le migrazioni non vengono accidentalmente rollbackate
            # quando la connessione viene chiusa.
            connection.exec_driver_sql(
                """
                CREATE TABLE IF NOT EXISTS public.alembic_version (
                    version_num VARCHAR(64) NOT NULL,
                    CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
                )
                """
            )
            connection.exec_driver_sql(
                "ALTER TABLE public.alembic_version "
                "ALTER COLUMN version_num TYPE VARCHAR(64)"
            )
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
