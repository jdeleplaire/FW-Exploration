"""Tests d'intégration de la file de tâches."""

from __future__ import annotations

import pytest
from sqlalchemy.orm import Session

from fwaudit.core.clock import FixedClock
from fwaudit.db import jobs

pytestmark = pytest.mark.integration


def test_claim_in_order_then_complete(db: Session, clock: FixedClock) -> None:
    first = jobs.enqueue(db, clock, kind="demo", params={"n": 1})
    second = jobs.enqueue(db, clock, kind="demo", params={"n": 2})
    assert jobs.claim(db, clock) is first
    assert first.state == "running"
    assert jobs.interrupted(db) == [first]
    jobs.complete(db, clock, first, {"ok": True})
    assert (first.state, first.result) == ("succeeded", {"ok": True})
    assert jobs.claim(db, clock) is second


def test_failure_is_final(db: Session, clock: FixedClock) -> None:
    job = jobs.enqueue(db, clock, kind="demo", params={})
    assert jobs.claim(db, clock) is job
    jobs.fail(db, clock, job, "erreur " * 500)
    assert job.state == "failed"
    assert len(job.error or "") == jobs.ERROR_MAX
    assert jobs.claim(db, clock) is None
