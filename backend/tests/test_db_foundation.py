from uuid import UUID

from app.db.base import Base, new_uuid7
from app.models import Installation, Membership, Organization, User, UserEmail


def test_primary_key_generator_returns_uuid():
    value = new_uuid7()
    assert isinstance(value, UUID)
    assert value.version == 7


def test_identity_and_organization_tables_use_expected_schemas():
    expected = {
        "identity.users",
        "identity.user_emails",
        "organizations.installations",
        "organizations.organizations",
        "organizations.memberships",
    }
    assert expected.issubset(set(Base.metadata.tables))


def test_membership_contains_installation_scoped_foreign_keys():
    table = Base.metadata.tables["organizations.memberships"]
    fk_columns = {
        tuple(element.parent.name for element in constraint.elements)
        for constraint in table.foreign_key_constraints
    }
    assert ("organization_id", "installation_id") in fk_columns
    assert ("user_id", "identity_installation_id") in fk_columns


def test_membership_rejects_cross_installation_scope():
    table = Base.metadata.tables["organizations.memberships"]
    checks = {str(constraint.sqltext) for constraint in table.constraints if hasattr(constraint, "sqltext")}
    assert "installation_id = identity_installation_id" in checks


def test_uuid_and_timestamp_conventions_are_declared():
    user = Base.metadata.tables["identity.users"]
    assert str(user.c.id.type) == "UUID"
    assert user.c.created_at.type.timezone is True
    assert user.c.updated_at.type.timezone is True
