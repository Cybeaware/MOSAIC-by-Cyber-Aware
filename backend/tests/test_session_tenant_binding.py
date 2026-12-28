from uuid import uuid4

from types import SimpleNamespace

from app.api.v1.dependencies import session_matches_installation


def test_session_must_match_requested_installation_scope():
    installation_a = uuid4()
    installation_b = uuid4()
    session = SimpleNamespace(identity_installation_id=installation_a)
    assert session_matches_installation(session, installation_a) is True
    assert session_matches_installation(session, installation_b) is False
    assert session_matches_installation(session, None) is False
    assert session_matches_installation(None, installation_a) is False
