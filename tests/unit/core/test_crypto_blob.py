"""Tests de la dérivation de sous-clés et du chiffrement par enveloppe (ADR-0008 §3)."""

import pytest

from fwaudit.core.crypto import SecretBox, derive_key, open_blob, seal_blob
from fwaudit.core.errors import IntegrityError

MASTER = bytes(range(32))


def test_derived_keys_are_distinct_and_stable() -> None:
    first = derive_key(MASTER, "secret-fingerprint")
    assert len(first) == 32
    assert first == derive_key(MASTER, "secret-fingerprint")
    assert first != derive_key(MASTER, "other")
    assert first != MASTER


def test_blob_roundtrip_and_binding() -> None:
    box = SecretBox(MASTER)
    data = b"<config/>" * 1000
    sealed = seal_blob(box, data, context="import:1")
    assert data not in sealed
    assert open_blob(box, sealed, context="import:1") == data
    with pytest.raises(IntegrityError):
        open_blob(box, sealed, context="import:2")
    with pytest.raises(IntegrityError):
        open_blob(SecretBox(bytes(32)), sealed, context="import:1")
    with pytest.raises(IntegrityError):
        open_blob(box, sealed[:10], context="import:1")
