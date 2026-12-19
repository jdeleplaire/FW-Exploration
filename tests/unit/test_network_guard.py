"""Vérifie que le garde-fou anti-connexion sortante des tests est actif (contrainte C5)."""

import socket

import pytest

from tests.conftest import OutboundConnectionError


def test_outbound_connection_is_blocked() -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock,
        pytest.raises(OutboundConnectionError),
    ):
        sock.connect(("192.0.2.1", 443))


def test_outbound_connect_ex_is_blocked() -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock,
        pytest.raises(OutboundConnectionError),
    ):
        sock.connect_ex(("198.51.100.7", 80))


def test_loopback_is_allowed() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.connect(server.getsockname())
