"""Prove d'integrazione con ruolo runtime non-owner e RLS FORCE."""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError


RUNTIME_URL = os.environ.get("MOSAIC_RUNTIME_DATABASE_URL")
ADMIN_URL = os.environ.get("MOSAIC_DATABASE_URL")


@pytest.mark.skipif(not RUNTIME_URL or not ADMIN_URL, reason="Richiede PostgreSQL e ruolo runtime provisionato dalla CI.")
def test_runtime_role_is_not_owner_and_rls_filters_installation_rows():
    admin = create_engine(ADMIN_URL, future=True)
    runtime = create_engine(RUNTIME_URL, future=True)
    installation_a = uuid4()
    installation_b = uuid4()
    organization_a = uuid4()
    organization_b = uuid4()

    try:
        with admin.begin() as connection:
            connection.execute(text("""
                INSERT INTO organizations.installations
                    (id, name, deployment_profile, status, created_at, updated_at)
                VALUES
                    (:id_a, 'RLS test A', 'self_hosted', 'active', now(), now()),
                    (:id_b, 'RLS test B', 'self_hosted', 'active', now(), now())
            """), {"id_a": installation_a, "id_b": installation_b})
            connection.execute(text("""
                INSERT INTO organizations.organizations
                    (id, installation_id, name, slug, status, created_at, updated_at)
                VALUES
                    (:org_a, :id_a, 'RLS Org A', :slug_a, 'active', now(), now()),
                    (:org_b, :id_b, 'RLS Org B', :slug_b, 'active', now(), now())
            """), {
                "org_a": organization_a,
                "id_a": installation_a,
                "slug_a": f"rls-a-{str(organization_a)[:8]}",
                "org_b": organization_b,
                "id_b": installation_b,
                "slug_b": f"rls-b-{str(organization_b)[:8]}",
            })

        with runtime.begin() as connection:
            role = connection.execute(text("""
                SELECT rolsuper, rolbypassrls
                FROM pg_roles WHERE rolname = current_user
            """)).one()
            assert role.rolsuper is False
            assert role.rolbypassrls is False

            connection.execute(
                text("SELECT set_config('mosaic.installation_id', :scope, true)"),
                {"scope": str(installation_a)},
            )
            visible = connection.execute(
                text("SELECT id FROM organizations.organizations")
            ).scalars().all()
            assert visible == [organization_a]

        with runtime.begin() as connection:
            connection.execute(
                text("SELECT set_config('mosaic.installation_id', :scope, true)"),
                {"scope": str(installation_b)},
            )
            visible = connection.execute(
                text("SELECT id FROM organizations.organizations")
            ).scalars().all()
            assert visible == [organization_b]
            updated = connection.execute(
                text("UPDATE organizations.organizations SET name='tampered' WHERE id=:foreign_id"),
                {"foreign_id": organization_a},
            )
            assert updated.rowcount == 0

        with pytest.raises(DBAPIError):
            with runtime.begin() as connection:
                connection.execute(
                    text("SELECT set_config('mosaic.installation_id', :scope, true)"),
                    {"scope": str(installation_b)},
                )
                connection.execute(text("""
                    INSERT INTO organizations.organizations
                        (id, installation_id, name, slug, status, created_at, updated_at)
                    VALUES
                        (:id, :foreign_installation, 'forbidden', :slug, 'active', now(), now())
                """), {
                    "id": uuid4(),
                    "foreign_installation": installation_a,
                    "slug": f"forbidden-{str(uuid4())[:8]}",
                })

        with pytest.raises(DBAPIError):
            with runtime.begin() as connection:
                connection.execute(text("SET ROLE postgres"))
    finally:
        with admin.begin() as connection:
            connection.execute(
                text("DELETE FROM organizations.organizations WHERE id IN (:a, :b)"),
                {"a": organization_a, "b": organization_b},
            )
            connection.execute(
                text("DELETE FROM organizations.installations WHERE id IN (:a, :b)"),
                {"a": installation_a, "b": installation_b},
            )
        runtime.dispose()
        admin.dispose()
