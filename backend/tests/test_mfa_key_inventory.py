from app.operations.mfa_key_inventory import classify_ciphertext


def test_classifies_legacy_ciphertext():
    assert classify_ciphertext(b"x" * 28) == ("legacy", None)


def test_classifies_versioned_ciphertext():
    key_id = b"mfa-2026-01"
    value = b"MFK1" + bytes([len(key_id)]) + key_id + (b"n" * 12) + (b"c" * 16)
    assert classify_ciphertext(value) == ("versioned", "mfa-2026-01")


def test_rejects_truncated_versioned_ciphertext():
    assert classify_ciphertext(b"MFK1\x04key1") == ("malformed", None)


def test_rejects_non_ascii_key_id():
    value = b"MFK1\x01\xff" + (b"n" * 12) + (b"c" * 16)
    assert classify_ciphertext(value) == ("malformed", None)


def test_rejects_empty_ciphertext():
    assert classify_ciphertext(b"") == ("malformed", None)
