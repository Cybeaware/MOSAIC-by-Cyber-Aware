-- Eseguire come amministratore DB dopo le migrazioni.
-- Crea un'identità separata e read-only per la reportistica di riconciliazione.
-- psql "$MOSAIC_ADMIN_DATABASE_URL" \
--   -v mosaic_database=mosaic \
--   -v mosaic_reconciler_password="$MOSAIC_RECONCILER_PASSWORD" \
--   -f backend/sql/provision-reconciliation-role.sql
\set ON_ERROR_STOP on

SELECT
  'CREATE ROLE mosaic_reconciler LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS'
WHERE NOT EXISTS (
  SELECT 1 FROM pg_roles WHERE rolname = 'mosaic_reconciler'
);
\gexec

ALTER ROLE mosaic_reconciler
  WITH LOGIN
  PASSWORD :'mosaic_reconciler_password'
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOINHERIT
  NOREPLICATION
  NOBYPASSRLS;

ALTER ROLE mosaic_reconciler SET row_security = on;

GRANT CONNECT ON DATABASE :"mosaic_database" TO mosaic_reconciler;
GRANT USAGE ON SCHEMA evidence TO mosaic_reconciler;
GRANT SELECT ON ALL TABLES IN SCHEMA evidence TO mosaic_reconciler;
ALTER DEFAULT PRIVILEGES IN SCHEMA evidence GRANT SELECT ON TABLES TO mosaic_reconciler;

-- Ripetere questo script dopo le migrazioni per concedere SELECT sulle nuove
-- tabelle evidence. Nessun permesso INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES.

-- I privilegi sono volutamente di sola lettura: nessun INSERT/UPDATE/DELETE.
-- Ripetere dopo ogni migrazione che aggiunge tabelle allo schema evidence.
