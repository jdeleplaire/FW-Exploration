"""Tests TOTP : vecteurs officiels RFC 6238 (annexe B) et protection contre le rejeu."""

import base64

import pytest

from fwaudit.auth import totp

# Clés de test de la RFC 6238, annexe B (codes à 8 chiffres).
SEED_SHA1 = b"12345678901234567890"
SEED_SHA256 = b"12345678901234567890123456789012"
SEED_SHA512 = b"1234567890123456789012345678901234567890123456789012345678901234"


@pytest.mark.parametrize(
    ("unix_time", "sha1", "sha256", "sha512"),
    [
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    ],
)
def test_rfc6238_vectors(unix_time: int, sha1: str, sha256: str, sha512: str) -> None:
    step = totp.time_step(unix_time)
    assert totp.hotp(SEED_SHA1, step, digits=8) == sha1
    assert totp.hotp(SEED_SHA256, step, digits=8, digest="sha256") == sha256
    assert totp.hotp(SEED_SHA512, step, digits=8, digest="sha512") == sha512


def _code_at(secret: str, unix_time: float) -> str:
    padding = "=" * (-len(secret) % 8)
    return totp.hotp(base64.b32decode(secret + padding), totp.time_step(unix_time))


def test_verify_accepts_current_and_adjacent_steps() -> None:
    secret = totp.generate_secret()
    now = 1_700_000_000.0
    step = totp.time_step(now)
    assert totp.verify(secret, _code_at(secret, now), now, last_used_step=None) == step
    assert totp.verify(secret, _code_at(secret, now - 30), now, last_used_step=None) == step - 1
    assert totp.verify(secret, _code_at(secret, now + 30), now, last_used_step=None) == step + 1


def test_verify_rejects_out_of_window_and_garbage() -> None:
    secret = totp.generate_secret()
    now = 1_700_000_000.0
    assert totp.verify(secret, _code_at(secret, now - 90), now, last_used_step=None) is None
    assert totp.verify(secret, "abcdef", now, last_used_step=None) is None
    assert totp.verify(secret, "12345", now, last_used_step=None) is None


def test_verify_rejects_replay() -> None:
    secret = totp.generate_secret()
    now = 1_700_000_000.0
    code = _code_at(secret, now)
    step = totp.verify(secret, code, now, last_used_step=None)
    assert step is not None
    assert totp.verify(secret, code, now, last_used_step=step) is None


def test_secret_and_uri_format() -> None:
    secret = totp.generate_secret()
    assert len(secret) == 32  # 160 bits en base32 sans remplissage
    uri = totp.provisioning_uri(secret, account="alice")
    assert uri.startswith("otpauth://totp/fwaudit%3Aalice?secret=")
    assert "digits=6" in uri
    assert "period=30" in uri
