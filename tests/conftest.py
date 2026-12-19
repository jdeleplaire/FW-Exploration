"""Configuration commune des tests.

Garde-fou C5 (aucun appel réseau sortant) : pendant **tous** les tests, toute connexion réseau vers
une adresse autre que la boucle locale ou un socket Unix fait échouer le test. Ainsi, une dépendance
qui tenterait de joindre l'extérieur (télémétrie, résolution DNS d'un FQDN importé…) est détectée.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterator
from typing import Any

import pytest

_original_connect = socket.socket.connect
_original_connect_ex = socket.socket.connect_ex


class OutboundConnectionError(AssertionError):
    """Tentative de connexion sortante pendant un test."""


def _check_address(address: Any) -> None:
    """Refuse toute destination qui n'est ni un socket Unix ni la boucle locale."""
    if isinstance(address, (str, bytes)):  # socket Unix
        return
    host = address[0]
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        if host == "localhost":
            return
    raise OutboundConnectionError(f"connexion sortante interdite vers {address!r}")


def _guarded_connect(self: socket.socket, address: Any) -> None:
    _check_address(address)
    _original_connect(self, address)


def _guarded_connect_ex(self: socket.socket, address: Any) -> int:
    _check_address(address)
    return _original_connect_ex(self, address)


@pytest.fixture(autouse=True, scope="session")
def _no_outbound_network() -> Iterator[None]:
    """Active le garde-fou réseau pour toute la session de tests."""
    mp = pytest.MonkeyPatch()
    mp.setattr(socket.socket, "connect", _guarded_connect)
    mp.setattr(socket.socket, "connect_ex", _guarded_connect_ex)
    yield
    mp.undo()
