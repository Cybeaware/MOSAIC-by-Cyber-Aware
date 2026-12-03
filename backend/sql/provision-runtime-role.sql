-- Eseguire come amministratore DB/ruolo owner, dopo le migrazioni.
-- Esempio:
-- psql "$MOSAIC_ADMIN_DATABASE_URL" \
--   -v mosaic_database=mosaic \
--   -v mosaic_runtime_password="$MOSAIC_RUNTIME_PASSWORD" \
--   -f backend/sql/provision-runtime-role.sql
--
-- La password deve provenire da secret manager/ambiente, non dal repository.
\set ON_ERROR_STOP on

DO $
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mosaic_runtime') THEN
    CREATE ROLE mosaic_runtime
      LOGIN
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOINHERIT
      NOREPLICATION
      NOBYPASSRLS;
  END IF;
END
$;

ALTER ROLE mosaic_runtime
  WITH LOGIN
  PASSWORD :'mosaic_runtime_password'
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOINHERIT
  NOREPLICATION
  NOBYPASSRLS;

GRANT CONNECT ON DATABASE :"mosaic_database" TO mosaic_runtime;

GRANT USAGE ON SCHEMA
  identity,
  organizations,
  investigations,
  osint,
  evidence,
  graph,
  security,
  classification,
  audit,
  reporting,
  commercial,
  operations
TO mosaic_runtime;

-- L'applicazione non riceve DELETE o ownership. Gli eventi append-only sono
-- protetti anche da trigger DB, oltre ai privilegi SQL del ruolo runtime.
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA identity TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA organizations TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA investigations TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA osint TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA evidence TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA graph TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA security TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA classification TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA audit TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA reporting TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA commercial TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA operations TO mosaic_runtime;

-- I nuovi oggetti creati dal ruolo di migrazione ricevono privilegi limitati.
ALTER DEFAULT PRIVILEGES IN SCHEMA identity GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA organizations GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA investigations GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA osint GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA evidence GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA graph GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA security GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA classification GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA audit GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA reporting GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA commercial GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA operations GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;

ALTER ROLE mosaic_runtime SET row_security = on;
