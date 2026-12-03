from app.db.base import Base
from app.models import AuthAttemptBucket, ExternalIdentityLink, UserCredential, UserMfaMethod, UserRecoveryEvent, UserSession


def test_identity_security_tables_are_registered():
    expected = {
        "identity.user_credentials",
        "identity.user_mfa_methods",
        "identity.user_sessions",
        "identity.external_identity_links",
        "identity.user_recovery_events",
        "security.auth_attempt_buckets",
    }
    assert expected.issubset(set(Base.metadata.tables))


def test_sessions_store_token_hash_not_raw_token():
    table = Base.metadata.tables["identity.user_sessions"]
    assert "token_hash" in table.c
    assert "access_token" not in table.c


def test_mfa_secret_column_is_binary_ciphertext():
    column = Base.metadata.tables["identity.user_mfa_methods"].c.encrypted_secret
    assert column.type.python_type is bytes
