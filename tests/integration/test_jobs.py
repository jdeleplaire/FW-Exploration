"""Tests d'intégration de la file de tâches PostgreSQL."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy.orm import Session

from fwaudit.core.clock import FixedClock
from fwaudit.db import jobs

pytestmark = pytest.mark.integration


def test_claim_complete(db: Session, clock: FixedClock) -> None:
    job = jobs.enqueue(db, clock, kind="demo", params={"n": 1})
    assert jobs.claim(db, clock, worker="w1") is job
    assert job.state == "running"
    assert job.attempts == 1
    assert jobs.claim(db, clock, worker="w2") is None
    jobs.complete(db, clock, job, {"ok": True})
    assert job.state == "succeeded"
    assert job.result == {"ok": True}


def test_retry_then_definitive_failure(db: Session, clock: FixedClock) -> None:
    job = jobs.enqueue(db, clock, kind="demo", params={})
    for attempt in range(1, job.max_attempts + 1):
        claimed = jobs.claim(db, clock, worker="w1")
        assert claimed is job
        jobs.fail(db, clock, job, "erreur " * 500)
        assert len(job.error or "") <= 2000
        if attempt < job.max_attempts:
            assert job.state == "queued"
            assert jobs.claim(db, clock, worker="w1") is None  # nouvel essai différé
            clock.advance((jobs.RETRY_DELAY * attempt).total_seconds())
    assert job.state == "failed"


def test_expired_lease_is_reclaimed(db: Session, clock: FixedClock) -> None:
    job = jobs.enqueue(db, clock, kind="demo", params={})
    jobs.claim(db, clock, worker="mort", lease=timedelta(seconds=10))
    clock.advance(11)
    assert jobs.claim(db, clock, worker="w2") is job
    assert job.locked_by == "w2"
    assert job.attempts == 2
