-- Eseguire come amministratore DB/ruolo owner, sostituendo la password
-- tramite variabile psql. Non salvare la password in questo file.
-- Esempio:
--   psql "$MOSAIC_ADMIN_DATABASE_URL" -v mosaic_runtime_password="$MOSAIC_RUNTIME_PASSWORD" -f backend/sql/provision-runtime-role.sql

\set ON_ERROR_STOP on

CREATE ROLE mosaic_runtime
  LOGIN
  PASSWORD :'mosaic_runtime_password'
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOINHERIT
  NOREPLICATION
  NOBYPASSRLS;

GRANT CONNECT ON DATABASE mosaic TO mosaic_runtime;
GRANT USAGE ON SCHEMA identity, organizations, security, investigations, evidence, graph, audit, classification, operations, osint TO mosaic_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA osint TO mosaic_runtime;
GRANT SELECT ON organizations.installations TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA identity TO mosaic_runtime;
REVOKE UPDATE, DELETE ON identity.user_recovery_events FROM mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA organizations TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA security TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA investigations TO mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA evidence TO mosaic_runtime;
REVOKE UPDATE, DELETE ON evidence.custody_events FROM mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA graph TO mosaic_runtime;
REVOKE UPDATE, DELETE ON graph.entity_resolution_events FROM mosaic_runtime;
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA audit TO mosaic_runtime;
REVOKE UPDATE, DELETE ON ALL TABLES IN SCHEMA audit FROM mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA operations TO mosaic_runtime;
REVOKE UPDATE, DELETE ON operations.operational_logs FROM mosaic_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA classification TO mosaic_runtime;
REVOKE UPDATE, DELETE ON classification.classification_events FROM mosaic_runtime;

ALTER DEFAULT PRIVILEGES IN SCHEMA identity
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA organizations
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA security
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA investigations
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA evidence
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA graph
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA audit
  GRANT SELECT, INSERT ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA operations
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA osint
  GRANT SELECT ON TABLES TO mosaic_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA classification
  GRANT SELECT, INSERT, UPDATE ON TABLES TO mosaic_runtime;

ALTER ROLE mosaic_runtime SET row_security = on;
