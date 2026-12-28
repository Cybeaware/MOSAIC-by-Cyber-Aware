"""PostgreSQL concurrency tests for evidence derivative adoption."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from threading import Event
from time import sleep
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text


DATABASE_URL = os.environ.get("MOSAIC_DATABASE_URL")


@pytest.mark.skipif(
    not DATABASE_URL,
    reason="Richiede PostgreSQL migrato; MOSAIC_DATABASE_URL non configurato.",
)
def test_postgres_serializes_concurrent_derivative_adoption_and_custody_event():
    """Due finalizzazioni sullo stesso intent devono produrre un solo derivato."""
    engine = create_engine(DATABASE_URL, future=True, pool_size=5)
    installation_id = uuid4()
    organization_id = uuid4()
    user_id = uuid4()
    membership_id = uuid4()
    investigation_id = uuid4()
    evidence_id = uuid4()
    acquisition_id = uuid4()
    source_file_id = uuid4()
    intent_id = uuid4()
    output_file_id = uuid4()
    now = datetime.now(timezone.utc)
    digest = "a" * 64
    image_digest = "sha256:" + "b" * 64
    locked = Event()
    release_first = Event()
    second_started = Event()

    try:
        with engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO organizations.installations
                    (id, name, deployment_profile, status, created_at, updated_at)
                VALUES (:id, 'Concurrency CI', 'self_hosted', 'active', now(), now())
            """), {"id": installation_id})
            connection.execute(text("""
                INSERT INTO organizations.organizations
                    (id, installation_id, name, slug, status, created_at, updated_at)
                VALUES (:id, :installation, 'Concurrency CI', :slug, 'active', now(), now())
            """), {"id": organization_id, "installation": installation_id,
                   "slug": f"concurrency-{str(organization_id)[:8]}"})
            connection.execute(text("""
                INSERT INTO identity.users
                    (id, identity_installation_id, display_name, status, created_at, updated_at)
                VALUES (:id, :installation, 'Concurrency CI', 'active', now(), now())
            """), {"id": user_id, "installation": installation_id})
            connection.execute(text("""
                INSERT INTO organizations.memberships
                    (id, organization_id, installation_id, user_id,
                     identity_installation_id, role_code, status, created_at, updated_at)
                VALUES (:id, :org, :installation, :user, :installation,
                        'owner', 'active', now(), now())
            """), {"id": membership_id, "org": organization_id,
                   "installation": installation_id, "user": user_id})
            connection.execute(text("""
                INSERT INTO investigations.investigations
                    (id, organization_id, installation_id, owner_user_id,
                     identity_installation_id, title, description, status,
                     autonomy_mode, classification_level, version, created_at, updated_at)
                VALUES (:id, :org, :installation, :user, :installation,
                        'Concurrency test', '', 'open', 'manual', 'internal',
                        1, now(), now())
            """), {"id": investigation_id, "org": organization_id,
                   "installation": installation_id, "user": user_id})
            connection.execute(text("""
                INSERT INTO evidence.evidence
                    (id, investigation_id, organization_id, installation_id,
                     title, description, status, classification_level, version,
                     created_at, updated_at)
                VALUES (:id, :investigation, :org, :installation,
                        'Concurrency evidence', '', 'acquired', 'internal',
                        1, now(), now())
            """), {"id": evidence_id, "investigation": investigation_id,
                   "org": organization_id, "installation": installation_id})
            connection.execute(text("""
                INSERT INTO evidence.acquisitions
                    (id, evidence_id, installation_id, source_name, method,
                     acquired_at, status, parameters)
                VALUES (:id, :evidence, :installation, 'ci', 'ci',
                        now(), 'completed', '{}'::jsonb)
            """), {"id": acquisition_id, "evidence": evidence_id,
                   "installation": installation_id})
            connection.execute(text("""
                INSERT INTO evidence.evidence_files
                    (id, evidence_id, acquisition_id, installation_id,
                     original_file_id, file_role, version, storage_key,
                     storage_backend, original_filename, media_type, size_bytes,
                     content_hash, hash_algorithm, created_at)
                VALUES (:id, :evidence, :acquisition, :installation,
                        NULL, 'original', 1, :key, 'filesystem', 'source.txt',
                        'text/plain', 4, :digest, 'sha256', now())
            """), {"id": source_file_id, "evidence": evidence_id,
                   "acquisition": acquisition_id, "installation": installation_id,
                   "key": f"{installation_id}/concurrency/source.txt", "digest": digest})
            connection.execute(text("""
                INSERT INTO evidence.storage_write_intents
                    (id, evidence_id, installation_id, source_file_id, output_file_id,
                     storage_backend, storage_key, expected_sha256, expected_size_bytes,
                     tool_name, tool_version, configuration_sha256,
                     execution_attestation, runner_image_digest, actor_reference,
                     notes, created_at)
                VALUES (:id, :evidence, :installation, :source, :output,
                        'filesystem', :key, :digest, 4,
                        'mosaic.text_utf8_normalize', '1.0.0', :digest,
                        'docker_allowlisted_no_network_readonly_root',
                        :image_digest, 'ci-concurrency', '', now())
            """), {"id": intent_id, "evidence": evidence_id,
                   "installation": installation_id, "source": source_file_id,
                   "output": output_file_id,
                   "key": f"{installation_id}/concurrency/derived.txt",
                   "digest": digest, "image_digest": image_digest})

        def adopt(*, hold_intent_lock: bool):
            if not hold_intent_lock:
                second_started.set()
            with engine.begin() as connection:
                # Stesso lock primario usato da entrambi i percorsi applicativi.
                connection.execute(text("""
                    SELECT id FROM evidence.storage_write_intents
                    WHERE id = :intent AND installation_id = :installation
                    FOR UPDATE
                """), {"intent": intent_id, "installation": installation_id}).one()
                if hold_intent_lock:
                    locked.set()
                    if not release_first.wait(timeout=10):
                        raise TimeoutError("Il test non ha rilasciato il lock primario.")
                existing_transformation = connection.execute(text("""
                    SELECT id FROM evidence.evidence_transformations
                    WHERE write_intent_id = :intent
                """), {"intent": intent_id}).scalar_one_or_none()
                existing_output = connection.execute(text("""
                    SELECT id FROM evidence.evidence_files
                    WHERE id = :output AND evidence_id = :evidence
                      AND installation_id = :installation
                """), {"output": output_file_id, "evidence": evidence_id,
                       "installation": installation_id}).scalar_one_or_none()
                if existing_transformation or existing_output:
                    if not (existing_transformation and existing_output):
                        raise AssertionError("Adozione parziale rilevata dopo il lock.")
                    return "already_adopted"

                connection.execute(text("""
                    SELECT id FROM evidence.evidence
                    WHERE id = :evidence AND installation_id = :installation
                    FOR UPDATE
                """), {"evidence": evidence_id, "installation": installation_id}).one()
                connection.execute(text("""
                    INSERT INTO evidence.evidence_files
                        (id, evidence_id, acquisition_id, installation_id,
                         original_file_id, file_role, version, storage_key,
                         storage_backend, original_filename, media_type, size_bytes,
                         content_hash, hash_algorithm, created_at)
                    VALUES (:id, :evidence, :acquisition, :installation,
                            :source, 'derivative', 1, :key, 'filesystem',
                            'derived.txt', 'text/plain', 4, :digest, 'sha256', now())
                """), {"id": output_file_id, "evidence": evidence_id,
                       "acquisition": acquisition_id, "installation": installation_id,
                       "source": source_file_id,
                       "key": f"{installation_id}/concurrency/derived.txt",
                       "digest": digest})
                transformation_id = uuid4()
                connection.execute(text("""
                    INSERT INTO evidence.evidence_transformations
                        (id, evidence_id, installation_id, input_file_id, output_file_id,
                         tool_name, tool_version, configuration_sha256,
                         execution_attestation, runner_image_digest, write_intent_id,
                         notes, actor_reference, created_at)
                    VALUES (:id, :evidence, :installation, :source, :output,
                            'mosaic.text_utf8_normalize', '1.0.0', :digest,
                            'docker_allowlisted_no_network_readonly_root', :image_digest,
                            :intent, 'concurrency test', 'ci-concurrency', now())
                """), {"id": transformation_id, "evidence": evidence_id,
                       "installation": installation_id, "source": source_file_id,
                       "output": output_file_id, "digest": digest,
                       "image_digest": image_digest, "intent": intent_id})

                event_id = uuid4()
                occurred_at = datetime.now(timezone.utc)
                details = {
                    "write_intent_id": str(intent_id),
                    "source_file_id": str(source_file_id),
                    "derivative_file_id": str(output_file_id),
                }
                event_body = {
                    "event_id": str(event_id),
                    "evidence_id": str(evidence_id),
                    "actor_reference": "ci-concurrency",
                    "event_type": "evidence_derivative_created",
                    "details": details,
                    "occurred_at": occurred_at.isoformat(),
                    "previous_hash": None,
                }
                event_hash = sha256(
                    json.dumps(event_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                connection.execute(text("""
                    INSERT INTO evidence.custody_events
                        (id, evidence_id, installation_id, actor_type, actor_reference,
                         event_type, occurred_at, details, previous_hash, event_hash)
                    VALUES (:id, :evidence, :installation, 'system', 'ci-concurrency',
                            'evidence_derivative_created', :occurred_at, CAST(:details AS jsonb),
                            NULL, :event_hash)
                """), {"id": event_id, "evidence": evidence_id,
                       "installation": installation_id, "occurred_at": occurred_at,
                       "details": json.dumps(details), "event_hash": event_hash})
                return "created"

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(adopt, hold_intent_lock=True)
            assert locked.wait(timeout=10), "Il primo worker non ha acquisito il lock."
            second = executor.submit(adopt, hold_intent_lock=False)
            assert second_started.wait(timeout=10), "Il secondo worker non è partito."
            sleep(0.15)
            release_first.set()
            outcomes = [first.result(timeout=10), second.result(timeout=10)]

        assert sorted(outcomes) == ["already_adopted", "created"]
        with engine.connect() as connection:
            assert connection.execute(text("""
                SELECT count(*) FROM evidence.evidence_files
                WHERE id = :output AND evidence_id = :evidence
            """), {"output": output_file_id, "evidence": evidence_id}).scalar_one() == 1
            assert connection.execute(text("""
                SELECT count(*) FROM evidence.evidence_transformations
                WHERE write_intent_id = :intent AND output_file_id = :output
            """), {"intent": intent_id, "output": output_file_id}).scalar_one() == 1
            assert connection.execute(text("""
                SELECT count(*) FROM evidence.custody_events
                WHERE evidence_id = :evidence
                  AND details ->> 'write_intent_id' = :intent
                  AND details ->> 'derivative_file_id' = :output
            """), {"evidence": evidence_id, "intent": str(intent_id),
                   "output": str(output_file_id)}).scalar_one() == 1
    finally:
        release_first.set()
        with engine.begin() as connection:
            connection.execute(text("SET LOCAL session_replication_role = replica"))
            connection.execute(text(
                "DELETE FROM evidence.custody_events WHERE evidence_id = :id"
            ), {"id": evidence_id})
            connection.execute(text(
                "DELETE FROM evidence.evidence_transformations WHERE evidence_id = :id"
            ), {"id": evidence_id})
            connection.execute(text(
                "DELETE FROM evidence.storage_write_intents WHERE id = :id"
            ), {"id": intent_id})
            connection.execute(text(
                "DELETE FROM evidence.evidence_files WHERE evidence_id = :id"
            ), {"id": evidence_id})
            connection.execute(text(
                "DELETE FROM evidence.acquisitions WHERE id = :id"
            ), {"id": acquisition_id})
            connection.execute(text(
                "DELETE FROM evidence.evidence WHERE id = :id"
            ), {"id": evidence_id})
            connection.execute(text(
                "DELETE FROM investigations.investigations WHERE id = :id"
            ), {"id": investigation_id})
            connection.execute(text(
                "DELETE FROM organizations.memberships WHERE id = :id"
            ), {"id": membership_id})
            connection.execute(text(
                "DELETE FROM identity.users WHERE id = :id"
            ), {"id": user_id})
            connection.execute(text(
                "DELETE FROM organizations.organizations WHERE id = :id"
            ), {"id": organization_id})
            connection.execute(text(
                "DELETE FROM organizations.installations WHERE id = :id"
            ), {"id": installation_id})
        engine.dispose()
