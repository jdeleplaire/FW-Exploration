"""Tests des empreintes et marqueurs de secrets (ADR-0004 §6)."""

from fwaudit.model import secrets

KEY = bytes(32)


def test_fingerprint_is_keyed_and_typed() -> None:
    first = secrets.fingerprint(KEY, "psk", "s3cr3t")
    assert len(first) == secrets.FINGERPRINT_LENGTH
    assert first == secrets.fingerprint(KEY, "psk", "s3cr3t")
    assert first != secrets.fingerprint(bytes([1] * 32), "psk", "s3cr3t")
    assert first != secrets.fingerprint(KEY, "password", "s3cr3t")


def test_marker_roundtrip() -> None:
    reference = secrets.make_secret_ref(KEY, "psk", "ike/gw", "s3cr3t")
    marker = secrets.marker(reference)
    assert marker.startswith(secrets.MARKER_PREFIX)
    assert secrets.marker_fingerprint(f"  {marker} ") == reference.fingerprint
    again = secrets.make_secret_ref(KEY, "psk", "ike/gw", marker)
    assert again == reference
    assert secrets.marker_fingerprint("FWAUDIT-SECRET-REF:short") is None
    assert secrets.marker_fingerprint("s3cr3t") is None
