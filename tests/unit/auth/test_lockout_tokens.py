"""Tests du verrouillage progressif et des jetons."""

from datetime import UTC, datetime, timedelta

from fwaudit.auth import lockout, tokens


def test_lock_delay_progression_and_cap() -> None:
    assert lockout.lock_delay(0) is None
    assert lockout.lock_delay(lockout.FREE_ATTEMPTS) is None
    assert lockout.lock_delay(lockout.FREE_ATTEMPTS + 1) == timedelta(seconds=30)
    assert lockout.lock_delay(lockout.FREE_ATTEMPTS + 2) == timedelta(seconds=60)
    assert lockout.lock_delay(100) == timedelta(seconds=lockout.MAX_DELAY_SECONDS)


def test_is_locked() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert not lockout.is_locked(None, now)
    assert lockout.is_locked(now + timedelta(seconds=1), now)
    assert not lockout.is_locked(now, now)


def test_tokens() -> None:
    token = tokens.new_token()
    assert len(token) >= 43
    assert tokens.new_token() != token
    assert len(tokens.token_digest(token)) == 64
    assert tokens.tokens_match(token, token)
    assert not tokens.tokens_match(token, None)
    assert not tokens.tokens_match(token, "autre")
