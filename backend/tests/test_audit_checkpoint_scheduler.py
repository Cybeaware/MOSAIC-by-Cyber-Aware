from uuid import uuid4

import pytest

from app.security import audit_checkpoint_scheduler


@pytest.mark.parametrize("value", [10, 60, 300, 3600])
def test_checkpoint_scheduler_interval_accepts_bounds(value):
    assert audit_checkpoint_scheduler.validate_interval_seconds(value) == value


@pytest.mark.parametrize("value", [0, 9, 3601, -1])
def test_checkpoint_scheduler_interval_rejects_out_of_bounds(value):
    with pytest.raises(ValueError):
        audit_checkpoint_scheduler.validate_interval_seconds(value)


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


def test_checkpoint_scheduler_loop_runs_and_waits(monkeypatch):
    installation_id = uuid4()
    calls = []
    event = StopAfterWait()
    monkeypatch.setattr(
        audit_checkpoint_scheduler,
        "run_once",
        lambda value: calls.append(value) or {
            "status": "not_due",
            "installation_id": str(value),
        },
    )

    audit_checkpoint_scheduler.run_loop(
        installation_id,
        interval_seconds=45,
        stop_event=event,
    )

    assert calls == [installation_id]
    assert event.waited == [45]


def test_checkpoint_scheduler_loop_survives_temporary_errors(monkeypatch):
    installation_id = uuid4()
    calls = []
    event = StopAfterWait()

    def fail(value):
        calls.append(value)
        raise RuntimeError("sensitive exception text")

    monkeypatch.setattr(audit_checkpoint_scheduler, "run_once", fail)
    audit_checkpoint_scheduler.run_loop(
        installation_id,
        interval_seconds=20,
        stop_event=event,
    )

    assert calls == [installation_id]
    assert event.waited == [20]
