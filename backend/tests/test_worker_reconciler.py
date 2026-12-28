import logging
from uuid import uuid4

import pytest

from app.operations import worker_reconciler


@pytest.mark.parametrize("value", [5, 30, 120, 300])
def test_reconciler_interval_accepts_bounded_values(value):
    assert worker_reconciler.validate_interval_seconds(value) == value


@pytest.mark.parametrize("value", [0, 1, 4, 301, -1])
def test_reconciler_interval_rejects_out_of_range_values(value):
    with pytest.raises(ValueError):
        worker_reconciler.validate_interval_seconds(value)


class StopAfterWait:
    def __init__(self):
        self.stopped = False
        self.waited = []

    def is_set(self):
        return self.stopped

    def wait(self, seconds):
        self.waited.append(seconds)
        self.stopped = True
        return True


def test_reconciler_loop_runs_one_cycle_and_waits(monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="mosaic.worker_reconciler")
    installation_id = uuid4()
    calls = []
    event = StopAfterWait()

    monkeypatch.setattr(
        worker_reconciler,
        "reconcile_installation",
        lambda value: calls.append(value) or {
            "workers_marked_offline": 2,
            "jobs_recovered": 3,
            "queued_jobs_expired": 4,
            "lease_timeout_seconds": 120,
        },
    )

    worker_reconciler.run_loop(
        installation_id,
        interval_seconds=15,
        stop_event=event,
    )

    assert calls == [installation_id]
    assert event.waited == [15]
    assert "queued_jobs_expired=4" in caplog.text


def test_reconciler_loop_survives_temporary_database_error(monkeypatch):
    installation_id = uuid4()
    calls = []
    event = StopAfterWait()

    def fail_once(value):
        calls.append(value)
        raise RuntimeError("sensitive database details must not be logged")

    monkeypatch.setattr(worker_reconciler, "reconcile_installation", fail_once)

    worker_reconciler.run_loop(
        installation_id,
        interval_seconds=10,
        stop_event=event,
    )

    assert calls == [installation_id]
    assert event.waited == [10]
