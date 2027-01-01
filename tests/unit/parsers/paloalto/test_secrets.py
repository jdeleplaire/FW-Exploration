"""Masquage des secrets : balises, formes reconnaissables et URL."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from fwaudit.core import xml
from fwaudit.parsers.paloalto.secrets import mask_secrets

KEY = bytes(range(32))


@pytest.mark.parametrize(
    "secret",
    [
        "-AQ==SyntheticEncryptedValue",
        "$5$sel$empreinte-synthetique",
        "$1$sel$empreinte-synthetique",
    ],
)
def test_secret_shapes_are_masked_under_any_tag(secret: str) -> None:
    root = xml.parse_bytes(f"<config><balise-inconnue>{secret}</balise-inconnue></config>".encode())
    assert mask_secrets(root, KEY) == 1
    assert secret not in xml.to_text(root)


def test_private_key_is_masked_under_any_tag() -> None:
    """Clé jetable, créée pendant le test : aucune clé n'est écrite dans le dépôt."""
    pem = (
        Ed25519PrivateKey.generate()
        .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        .decode()
    )
    root = xml.parse_bytes(f"<config><balise-inconnue>{pem}</balise-inconnue></config>".encode())
    assert mask_secrets(root, KEY) == 1
    assert pem.splitlines()[1] not in xml.to_text(root)


def test_url_password_is_masked_once() -> None:
    root = xml.parse_bytes(b"<config><url>https://u:synthetique@x.example.com/a:b@c</url></config>")
    assert mask_secrets(root, KEY) == 1
    text = xml.to_text(root)
    assert "synthetique" not in text and "@x.example.com/a:b@c" in text
    assert mask_secrets(root, KEY) == 0
    assert xml.to_text(root) == text


def test_ordinary_text_is_kept() -> None:
    root = xml.parse_bytes(b"<config><a>prix : 5$</a><b>https://x.example.com:8443/</b></config>")
    before = xml.to_text(root)
    assert mask_secrets(root, KEY) == 0
    assert xml.to_text(root) == before
