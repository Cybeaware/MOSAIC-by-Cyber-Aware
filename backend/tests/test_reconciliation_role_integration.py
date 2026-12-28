"""Verifica del ruolo dedicato alla riconciliazione read-only."""
from __future__ import annotations

import os
from uuid import uuid4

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
    tenant_ids = [uuid4(), uuid4()]
    organization_ids = [uuid4(), uuid4()]
    user_ids = [uuid4(), uuid4()]
    investigation_ids = [uuid4(), uuid4()]
    evidence_ids = [uuid4(), uuid4()]
    acquisition_ids = [uuid4(), uuid4()]
    file_ids = [uuid4(), uuid4()]
    intent_ids = [uuid4(), uuid4()]
    output_ids = [uuid4(), uuid4()]
    try:
        # Seed di due tenant reali nel DB CI: il ruolo reconciler deve vedere
        # esclusivamente il tenant impostato nel contesto transaction-local.
        with admin.begin() as connection:
            for index in range(2):
                connection.execute(text("""
                    INSERT INTO organizations.installations
                        (id, name, deployment_profile, status, created_at, updated_at)
                    VALUES (:id, :name, 'self_hosted', 'active', now(), now())
                """), {"id": tenant_ids[index], "name": f"Reconciler RLS {index}"})
                connection.execute(text("""
                    INSERT INTO organizations.organizations
                        (id, installation_id, name, slug, status, created_at, updated_at)
                    VALUES (:org, :installation, :name, :slug, 'active', now(), now())
                """), {
                    "org": organization_ids[index],
                    "installation": tenant_ids[index],
                    "name": f"Reconciler Org {index}",
                    "slug": f"reconciler-{str(organization_ids[index])[:8]}",
                })
                connection.execute(text("""
                    INSERT INTO identity.users
                        (id, identity_installation_id, display_name, status, created_at, updated_at)
                    VALUES (:user, :installation, :name, 'active', now(), now())
                """), {
                    "user": user_ids[index],
                    "installation": tenant_ids[index],
                    "name": f"Reconciler Owner {index}",
                })
                connection.execute(text("""
                    INSERT INTO organizations.memberships
                        (id, organization_id, installation_id, user_id,
                         identity_installation_id, role_code, status, created_at, updated_at)
                    VALUES (:membership, :org, :installation, :user,
                            :installation, 'owner', 'active', now(), now())
                """), {
                    "membership": uuid4(),
                    "org": organization_ids[index],
                    "installation": tenant_ids[index],
                    "user": user_ids[index],
                })
                connection.execute(text("""
                    INSERT INTO investigations.investigations
                        (id, organization_id, installation_id, owner_user_id,
                         identity_installation_id, title, description, status,
                         autonomy_mode, classification_level, version, created_at, updated_at)
                    VALUES (:investigation, :org, :installation, :user,
                            :installation, :title, '', 'open', 'manual', 'internal',
                            1, now(), now())
                """), {
                    "investigation": investigation_ids[index],
                    "org": organization_ids[index],
                    "installation": tenant_ids[index],
                    "user": user_ids[index],
                    "title": f"Reconciler isolation {index}",
                })
                connection.execute(text("""
                    INSERT INTO evidence.evidence
                        (id, investigation_id, organization_id, installation_id,
                         title, description, status, classification_level, version,
                         created_at, updated_at)
                    VALUES (:evidence, :investigation, :org, :installation,
                            :title, '', 'acquired', 'internal', 1, now(), now())
                """), {
                    "evidence": evidence_ids[index],
                    "investigation": investigation_ids[index],
                    "org": organization_ids[index],
                    "installation": tenant_ids[index],
                    "title": f"Evidence {index}",
                })
                connection.execute(text("""
                    INSERT INTO evidence.acquisitions
                        (id, evidence_id, installation_id, source_name, method,
                         acquired_at, status, parameters)
                    VALUES (:acquisition, :evidence, :installation, 'test', 'test',
                            now(), 'completed', '{}'::jsonb)
                """), {
                    "acquisition": acquisition_ids[index],
                    "evidence": evidence_ids[index],
                    "installation": tenant_ids[index],
                })
                connection.execute(text("""
                    INSERT INTO evidence.evidence_files
                        (id, evidence_id, acquisition_id, installation_id,
                         original_file_id, file_role, version, storage_key,
                         storage_backend, original_filename, media_type, size_bytes,
                         content_hash, hash_algorithm, created_at)
                    VALUES (:file, :evidence, :acquisition, :installation,
                            NULL, 'original', 1, :key, 'filesystem', 'source.txt',
                            'text/plain', 4, :digest, 'sha256', now())
                """), {
                    "file": file_ids[index],
                    "evidence": evidence_ids[index],
                    "acquisition": acquisition_ids[index],
                    "installation": tenant_ids[index],
                    "key": f"{tenant_ids[index]}/test/source.txt",
                    "digest": "0" * 64,
                })
                connection.execute(text("""
                    INSERT INTO evidence.storage_write_intents
                        (id, evidence_id, installation_id, source_file_id, output_file_id,
                         storage_backend, storage_key, expected_sha256, expected_size_bytes,
                         tool_name, tool_version, configuration_sha256,
                         execution_attestation, runner_image_digest, actor_reference,
                         notes, created_at)
                    VALUES (:intent, :evidence, :installation, :source, :output,
                            'filesystem', :key, :digest, 4,
                            'mosaic.text_utf8_normalize', '1.0.0', :digest,
                            'docker_allowlisted_no_network_readonly_root',
                            :image_digest, 'ci-test', '', now())
                """), {
                    "intent": intent_ids[index],
                    "evidence": evidence_ids[index],
                    "installation": tenant_ids[index],
                    "source": file_ids[index],
                    "output": output_ids[index],
                    "key": f"{tenant_ids[index]}/test/derived.txt",
                    "digest": "0" * 64,
                    "image_digest": "sha256:" + "0" * 64,
                })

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

            # Nessun contesto tenant: entrambe le tabelle sono fail-closed.
            assert connection.execute(
                text("SELECT count(*) FROM evidence.evidence_files")
            ).scalar_one() == 0
            assert connection.execute(
                text("SELECT count(*) FROM evidence.storage_write_intents")
            ).scalar_one() == 0

        for tenant_index in range(2):
            with reconciler.begin() as connection:
                connection.execute(
                    text("SELECT set_config('mosaic.installation_id', :scope, true)"),
                    {"scope": str(tenant_ids[tenant_index])},
                )
                visible_files = connection.execute(
                    text("SELECT id FROM evidence.evidence_files ORDER BY id")
                ).scalars().all()
                visible_intents = connection.execute(
                    text("SELECT id FROM evidence.storage_write_intents ORDER BY id")
                ).scalars().all()
                assert visible_files == [file_ids[tenant_index]]
                assert visible_intents == [intent_ids[tenant_index]]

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
        with admin.begin() as connection:
            # I record EvidenceFile e gli intenti sono append-only: il cleanup
            # usa il ruolo amministrativo CI e disabilita i trigger solo per
            # questa transazione isolata di teardown, poi PostgreSQL li ripristina.
            connection.execute(text("SET LOCAL session_replication_role = replica"))
            connection.execute(
                text("DELETE FROM evidence.storage_write_intents WHERE id = ANY(:ids)"),
                {"ids": intent_ids},
            )
            connection.execute(
                text("DELETE FROM evidence.evidence_files WHERE id = ANY(:ids)"),
                {"ids": file_ids},
            )
            connection.execute(
                text("DELETE FROM evidence.acquisitions WHERE id = ANY(:ids)"),
                {"ids": acquisition_ids},
            )
            connection.execute(
                text("DELETE FROM evidence.evidence WHERE id = ANY(:ids)"),
                {"ids": evidence_ids},
            )
            connection.execute(
                text("DELETE FROM investigations.investigations WHERE id = ANY(:ids)"),
                {"ids": investigation_ids},
            )
            connection.execute(
                text("DELETE FROM organizations.memberships WHERE user_id = ANY(:ids)"),
                {"ids": user_ids},
            )
            connection.execute(
                text("DELETE FROM identity.users WHERE id = ANY(:ids)"),
                {"ids": user_ids},
            )
            connection.execute(
                text("DELETE FROM organizations.organizations WHERE id = ANY(:ids)"),
                {"ids": organization_ids},
            )
            connection.execute(
                text("DELETE FROM organizations.installations WHERE id = ANY(:ids)"),
                {"ids": tenant_ids},
            )
        reconciler.dispose()
        admin.dispose()
