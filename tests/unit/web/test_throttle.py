"""Tests de la limitation des tentatives de connexion par adresse."""

from datetime import UTC, datetime

import pytest

from fwaudit.core.clock import FixedClock
from fwaudit.web import throttle
from fwaudit.web.throttle import MAX_FAILURES, WINDOW, LoginThrottle


def test_address_is_blocked_then_released() -> None:
    clock = FixedClock(datetime(2026, 6, 1, tzinfo=UTC))
    limiter = LoginThrottle(clock)
    for _ in range(MAX_FAILURES):
        assert not limiter.blocked("192.0.2.1")
        limiter.failed("192.0.2.1")
    assert limiter.blocked("192.0.2.1")
    assert not limiter.blocked("192.0.2.2")
    clock.advance(WINDOW.total_seconds())
    assert not limiter.blocked("192.0.2.1")


def test_memory_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(throttle, "MAX_ADDRESSES", 2)
    limiter = LoginThrottle(FixedClock(datetime(2026, 6, 1, tzinfo=UTC)))
    for last in range(1, 5):
        limiter.failed(f"192.0.2.{last}")
    assert list(limiter._failures) == ["192.0.2.3", "192.0.2.4"]
