"""Tests unitaires du middleware de sécurité web (en-têtes et contrôle d'origine)."""

from __future__ import annotations

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from fwaudit.web.security import SecurityHeadersMiddleware


async def _ok(request: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")


@pytest.fixture
def client() -> TestClient:
    app = Starlette(routes=[Route("/", _ok, methods=["GET", "POST"])])
    app.add_middleware(SecurityHeadersMiddleware)
    return TestClient(app)


def test_referrer_policy_keeps_origin_for_same_site_forms(client: TestClient) -> None:
    # « no-referrer » ferait envoyer « Origin: null » par les navigateurs et bloquerait tout POST.
    assert client.get("/").headers["referrer-policy"] == "same-origin"


def test_same_origin_post_is_accepted(client: TestClient) -> None:
    headers = {"Origin": "http://testserver", "Referer": "http://testserver/login"}
    assert client.post("/", headers=headers).status_code == 200


@pytest.mark.parametrize("origin", ["null", "https://attaquant.example.org"])
def test_foreign_or_opaque_origin_is_refused(client: TestClient, origin: str) -> None:
    response = client.post("/", headers={"Origin": origin})
    assert response.status_code == 403
    assert response.headers["content-type"] == "text/plain; charset=utf-8"
    assert response.text == "Origine refusée."
    assert response.headers["x-frame-options"] == "DENY"
