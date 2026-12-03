from app.security.passwords import dummy_password_hash, verify_password


def test_dummy_credential_is_valid_argon2id_but_never_matches_real_input():
    encoded = dummy_password_hash()
    assert encoded.startswith("$argon2id$")
    assert verify_password("not-the-dummy-password", encoded) is False


def test_dummy_password_hash_is_cached():
    assert dummy_password_hash() is dummy_password_hash()
