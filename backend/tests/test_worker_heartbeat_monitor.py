"""Test deterministici per il monitoraggio heartbeat dei worker."""
from datetime import datetime, timedelta, timezone

import pytest

from app.api.internal_worker import LEASE_TIMEOUT, _is_heartbeat_stale


def test_missing_heartbeat_is_stale():
    now = datetime.now(timezone.utc)
    assert _is_heartbeat_stale(None, now, LEASE_TIMEOUT)


def test_recent_heartbeat_is_not_stale():
    now = datetime.now(timezone.utc)
    assert not _is_heartbeat_stale(now - timedelta(seconds=LEASE_TIMEOUT.total_seconds() - 1), now, LEASE_TIMEOUT)


def test_heartbeat_older_than_timeout_is_stale():
    now = datetime.now(timezone.utc)
    assert _is_heartbeat_stale(now - LEASE_TIMEOUT - timedelta(microseconds=1), now, LEASE_TIMEOUT)


def test_heartbeat_exactly_at_cutoff_is_not_stale():
    now = datetime.now(timezone.utc)
    assert not _is_heartbeat_stale(now - LEASE_TIMEOUT, now, LEASE_TIMEOUT)


def test_monitor_timeout_is_explicitly_configured():
    assert LEASE_TIMEOUT.total_seconds() == 120
