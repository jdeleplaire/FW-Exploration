"""Tests du hachage Argon2id et de la politique de mot de passe."""

from fwaudit.auth import passwords
from fwaudit.auth.password_policy import password_problems


def test_hash_and_verify_roundtrip() -> None:
    encoded = passwords.hash_password("une phrase de passe correcte")
    assert encoded.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert passwords.verify_password("une phrase de passe correcte", encoded)
    assert not passwords.verify_password("une autre phrase", encoded)


def test_salts_differ() -> None:
    assert passwords.hash_password("identique-123456") != passwords.hash_password(
        "identique-123456"
    )


def test_malformed_hash_is_rejected_without_exception() -> None:
    assert not passwords.verify_password("x", "pas-une-empreinte")
    assert not passwords.verify_password("x", "$argon2i$v=19$m=1,t=1,p=1$YQ$YQ")


def test_needs_rehash() -> None:
    assert not passwords.needs_rehash(passwords.hash_password("phrase de passe longue"))
    assert passwords.needs_rehash("$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g")
    assert passwords.needs_rehash("n'importe quoi")


def test_verify_dummy_runs() -> None:
    passwords.verify_dummy("quelconque")
    passwords.verify_dummy("deuxième appel, empreinte en cache")


def test_policy_accepts_long_passphrase() -> None:
    assert password_problems("cheval agrafe batterie correcte", username="alice") == []


def test_policy_rejections() -> None:
    assert password_problems("court", username="alice")
    assert password_problems("x" * 129, username="alice")
    assert password_problems("alice-est-ma-phrase", username="alice")
    assert password_problems("Password1234", username="bob")
    assert password_problems("aaaaaaaaaaaaaaa", username="bob")
