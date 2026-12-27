"""Verifica del ruolo dedicato alla riconciliazione read-only."""
from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError


RECONCILER_URL = os.environ.get("MOSAIC_RECONCILER_DATABASE_URL")
ADMIN_URL = os.environ.get("MOSAIC_DATABASE_URL")


@pytest.mark.skipif(
    not RECONCILER_URL or not ADMIN_URL,
    reason="Richiede PostgreSQL e ruolo reconciliation provisionato dalla CI.",
)
def test_reconciliation_role_is_read_only_and_cannot_bypass_rls():
    admin = create_engine(ADMIN_URL, future=True)
    reconciler = create_engine(RECONCILER_URL, future=True)
    try:
        with reconciler.begin() as connection:
            role = connection.execute(text("""
                SELECT r.rolsuper, r.rolbypassrls,
                       has_schema_privilege(current_user, 'evidence', 'USAGE') AS schema_usage,
                       has_table_privilege(current_user, 'evidence.evidence_files', 'SELECT') AS can_select,
                       has_table_privilege(current_user, 'evidence.evidence_files', 'INSERT') AS can_insert,
                       has_table_privilege(current_user, 'evidence.evidence_files', 'UPDATE') AS can_update,
                       has_table_privilege(current_user, 'evidence.evidence_files', 'DELETE') AS can_delete,
                       has_table_privilege(current_user, 'evidence.storage_write_intents', 'SELECT') AS can_select_write_intents,
                       has_table_privilege(current_user, 'evidence.storage_write_intents', 'INSERT') AS can_insert_write_intents,
                       has_table_privilege(current_user, 'evidence.storage_write_intents', 'UPDATE') AS can_update_write_intents,
                       has_table_privilege(current_user, 'evidence.storage_write_intents', 'DELETE') AS can_delete_write_intents
                FROM pg_roles AS r
                WHERE r.rolname = current_user
            """)).one()
            assert role.rolsuper is False
            assert role.rolbypassrls is False
            assert role.schema_usage is True
            assert role.can_select is True
            assert role.can_insert is False
            assert role.can_update is False
            assert role.can_delete is False
            assert role.can_select_write_intents is True
            assert role.can_insert_write_intents is False
            assert role.can_update_write_intents is False
            assert role.can_delete_write_intents is False
            rls = connection.execute(text("""
                SELECT c.relrowsecurity, c.relforcerowsecurity,
                       EXISTS (
                           SELECT 1 FROM pg_policies p
                           WHERE p.schemaname = 'evidence'
                             AND p.tablename = 'storage_write_intents'
                             AND p.policyname = 'rls_storage_write_intents_installation_scope'
                       ) AS has_installation_policy
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'evidence'
                  AND c.relname = 'storage_write_intents'
            """)).one()
            assert rls.relrowsecurity is True
            assert rls.relforcerowsecurity is True
            assert rls.has_installation_policy is True

            # Senza mosaic.installation_id la policy non espone righe.
            assert connection.execute(
                text("SELECT count(*) FROM evidence.evidence_files")
            ).scalar_one() == 0
            assert connection.execute(
                text("SELECT count(*) FROM evidence.storage_write_intents")
            ).scalar_one() == 0

        with pytest.raises(DBAPIError):
            with reconciler.begin() as connection:
                connection.execute(
                    text("UPDATE evidence.evidence_files SET storage_key='forbidden' WHERE false")
                )

        with pytest.raises(DBAPIError):
            with reconciler.begin() as connection:
                connection.execute(
                    text("UPDATE evidence.storage_write_intents SET notes='forbidden' WHERE false")
                )

        with admin.begin() as connection:
            grants = connection.execute(text("""
                SELECT
                    has_table_privilege('mosaic_reconciler', 'evidence.evidence_files', 'SELECT'),
                    has_table_privilege('mosaic_reconciler', 'evidence.evidence_files', 'INSERT'),
                    has_table_privilege('mosaic_reconciler', 'evidence.evidence_files', 'UPDATE'),
                    has_table_privilege('mosaic_reconciler', 'evidence.evidence_files', 'DELETE'),
                    has_table_privilege('mosaic_reconciler', 'evidence.storage_write_intents', 'SELECT'),
                    has_table_privilege('mosaic_reconciler', 'evidence.storage_write_intents', 'INSERT'),
                    has_table_privilege('mosaic_reconciler', 'evidence.storage_write_intents', 'UPDATE'),
                    has_table_privilege('mosaic_reconciler', 'evidence.storage_write_intents', 'DELETE')
            """)).one()
            assert grants == (
                True, False, False, False,
                True, False, False, False,
            )
    finally:
        reconciler.dispose()
        admin.dispose()
