"""Tests de la redirection limitée aux chemins locaux (redirection ouverte, CWE-601)."""

from __future__ import annotations

import pytest

from fwaudit.web.render import is_local_path, redirect
from fwaudit.web.routes_admin import user_url


@pytest.mark.parametrize("url", ["/", "/admin/users/12", "/login/mfa/setup?error=1"])
def test_local_paths_are_accepted(url: str) -> None:
    """Les chemins internes de l'application sont acceptés."""
    response = redirect(url)
    assert response.status_code == 303
    assert response.headers["location"] == url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "//example.com/",
        "/\\example.com",
        "/\\\\example.com",
        "admin/users",
        "",
        "/ok\r\nSet-Cookie: x=1",
        "/a\\b",
        "javascript:alert(1)",
    ],
)
def test_foreign_targets_are_rejected(url: str) -> None:
    """Toute cible pouvant mener hors de l'application est refusée."""
    assert not is_local_path(url)
    with pytest.raises(ValueError, match="non locale"):
        redirect(url)


def test_user_url_is_local() -> None:
    """La fiche d'un compte est un chemin local construit derrière un préfixe constant."""
    assert user_url(42) == "/admin/users/42"
    assert is_local_path(user_url(42))
