"""Tests de bout en bout de l'interface web et de l'API (client HTTP de test, base réelle)."""

from __future__ import annotations

import re
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.auth.admin import create_initial_admin
from fwaudit.auth.rbac import Role
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.models import Project, RoleBindingRow, User
from fwaudit.web.app import create_app
from fwaudit.web.security import CSP
from fwaudit.web.throttle import MAX_FAILURES

from .helpers import PASSWORD, current_code, make_user

pytestmark = pytest.mark.integration
NEW_PASSWORD = "une toute nouvelle phrase"  # noqa: S105 - mot de passe de test synthétique


@pytest.fixture
def client(
    session_factory: sessionmaker[Session], settings: Settings, box: SecretBox, clock: FixedClock
) -> Iterator[TestClient]:
    app = create_app(settings, session_factory, box, clock)
    with TestClient(app, follow_redirects=False) as test_client:
        yield test_client


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', html)
    assert match, "jeton CSRF absent de la page"
    return match.group(1)


def _login(client: TestClient, clock: FixedClock, username: str, password: str = PASSWORD) -> str:
    """Connexion complète par l'interface (enrôlement TOTP) ; retourne un jeton CSRF valide."""
    response = client.post("/login", data={"username": username, "password": password})
    assert response.status_code == 303
    assert response.headers["location"] == "/login/mfa/setup"
    page = client.get("/login/mfa/setup").text
    secret = re.search(r'class="secret">([A-Z2-7 ]+)<', page)
    assert secret
    code = current_code(secret.group(1).replace(" ", ""), clock)
    response = client.post("/login/mfa/setup", data={"code": code, "csrf_token": _csrf(page)})
    assert response.status_code == 303
    location = response.headers["location"]
    return _csrf(client.get(location).text)


def test_security_headers_on_every_response(client: TestClient) -> None:
    for path in ("/login", "/api/v1/health", "/static/app.css", "/inexistant"):
        headers = client.get(path).headers
        assert headers["content-security-policy"] == CSP
        assert "script-src 'self';" in headers["content-security-policy"]
        assert "unsafe" not in headers["content-security-policy"]
        assert headers["x-frame-options"] == "DENY"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["strict-transport-security"].startswith("max-age=")


def test_no_interactive_docs_and_no_script(client: TestClient) -> None:
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert "<script" not in client.get("/login").text.lower()


def test_anonymous_is_redirected_and_api_returns_401(client: TestClient) -> None:
    for path in ("/", "/admin/users", "/admin/audit", "/projects/1"):
        response = client.get(path)
        assert response.status_code == 303
        assert response.headers["location"] == "/login"
    assert client.get("/api/v1/me").status_code == 401
    assert client.get("/api/v1/health").json()["status"] == "ok"


def test_full_login_flow_and_logout(client: TestClient, db: Session, clock: FixedClock) -> None:
    make_user(db, "alice", role=Role.ADMIN)
    db.commit()
    csrf = _login(client, clock, "alice")
    home = client.get("/")
    assert home.status_code == 200
    assert "Alice" in home.text
    cookie = next(iter(client.cookies.jar))
    assert cookie.has_nonstandard_attr("HttpOnly")
    me = client.get("/api/v1/me").json()
    assert me["username"] == "alice"
    assert me["roles"] == [{"role": "admin", "project_id": None}]
    assert client.get("/login").status_code == 303  # déjà connecté
    assert client.post("/logout", data={"csrf_token": csrf}).status_code == 303
    assert client.get("/").status_code == 303


def test_bad_credentials_and_bad_totp(client: TestClient, db: Session, clock: FixedClock) -> None:
    make_user(db, "bob")
    db.commit()
    response = client.post("/login", data={"username": "bob", "password": "mauvais"})
    assert response.status_code == 401
    assert "invalide" in response.text
    _login(client, clock, "bob")
    client.cookies.clear()
    client.post("/login", data={"username": "bob", "password": PASSWORD})
    page = client.get("/login/mfa")
    assert page.status_code == 200
    response = client.post("/login/mfa", data={"code": "000000", "csrf_token": _csrf(page.text)})
    assert response.status_code == 401


def test_second_login_with_totp(client: TestClient, db: Session, clock: FixedClock) -> None:
    make_user(db, "carl")
    db.commit()
    _login(client, clock, "carl")
    user = db.scalars(select(User).where(User.username == "carl")).one()
    db.refresh(user)
    secret = SecretBox(bytes(range(32))).decrypt(
        user.totp_secret_enc or b"", context=f"totp:{user.id}"
    )
    client.cookies.clear()
    clock.advance(60)
    client.post("/login", data={"username": "carl", "password": PASSWORD})
    assert client.get("/login/mfa/setup").status_code == 303  # déjà enrôlé : redirigé
    page = client.get("/login/mfa").text
    code = current_code(secret.decode(), clock)
    response = client.post("/login/mfa", data={"code": code, "csrf_token": _csrf(page)})
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert client.get("/login/mfa").status_code == 303  # session complète


def test_failed_enrollment_regenerates_secret(client: TestClient, db: Session) -> None:
    make_user(db, "dina")
    db.commit()
    client.post("/login", data={"username": "dina", "password": PASSWORD})
    page = client.get("/login/mfa/setup").text
    response = client.post("/login/mfa/setup", data={"code": "000000", "csrf_token": _csrf(page)})
    assert response.headers["location"] == "/login/mfa/setup?error=1"
    assert client.get("/login/mfa").status_code == 303  # pas encore enrôlé
    assert client.get("/").status_code == 303  # aucun accès avant le MFA
    assert client.get("/account/password").status_code == 303
    assert "alert error" in client.get("/login/mfa/setup?error=1").text


def test_forced_password_change(client: TestClient, db: Session, clock: FixedClock) -> None:
    make_user(db, "emma", must_change=True)
    db.commit()
    csrf = _login(client, clock, "emma")
    assert client.get("/").headers["location"] == "/account/password"
    data = {"current": PASSWORD, "new": NEW_PASSWORD, "confirm": "autre", "csrf_token": csrf}
    assert client.post("/account/password", data=data).status_code == 400
    data["confirm"] = NEW_PASSWORD
    assert client.post("/account/password", data=data).headers["location"] == "/"
    assert client.get("/").status_code == 200


def test_csrf_and_origin_are_enforced(client: TestClient, db: Session, clock: FixedClock) -> None:
    make_user(db, "fred", role=Role.ADMIN)
    db.commit()
    csrf = _login(client, clock, "fred")
    data = {"name": "Projet Z", "csrf_token": "0" * 64}
    assert client.post("/projects", data=data).status_code == 403
    data["csrf_token"] = csrf
    hostile = {"Origin": "https://attaquant.example.org"}
    assert client.post("/projects", data=data, headers=hostile).status_code == 403
    assert client.post("/projects", data=data, headers={"Origin": "null"}).status_code == 403
    ok = client.post("/projects", data=data, headers={"Origin": "http://testserver"})
    assert ok.status_code == 303
    assert client.post("/projects", data={**data, "extra": "x"}).status_code == 400


def test_non_admin_gets_403_everywhere(client: TestClient, db: Session, clock: FixedClock) -> None:
    make_user(db, "gael")
    db.commit()
    csrf = _login(client, clock, "gael")
    for path in ("/admin/users", "/admin/users/1", "/admin/audit"):
        assert client.get(path).status_code == 403
    posts = {
        "/admin/users": {
            "username": "x-y",
            "display_name": "X",
            "temporary_password": NEW_PASSWORD,
        },
        "/admin/users/1/grant": {"role": "lecteur", "project_id": "1"},
        "/admin/bindings/1/revoke": {},
        "/admin/users/1/reset-password": {"temporary_password": NEW_PASSWORD},
        "/admin/users/1/unlock": {},
        "/projects": {"name": "P"},
        "/admin/audit/verify": {},
    }
    for path, data in posts.items():
        assert client.post(path, data={**data, "csrf_token": csrf}).status_code == 403


def test_admin_screens(client: TestClient, db: Session, clock: FixedClock) -> None:
    create_initial_admin(db, clock, username="admin", display_name="Admin", password=PASSWORD)
    db.commit()
    csrf = _login(client, clock, "admin")
    form = {"username": "hana", "display_name": "Hana", "temporary_password": "court"}
    assert client.post("/admin/users", data={**form, "csrf_token": csrf}).status_code == 400
    form["temporary_password"] = NEW_PASSWORD
    response = client.post("/admin/users", data={**form, "csrf_token": csrf})
    assert response.status_code == 303
    user_url = response.headers["location"]
    assert "hana" in client.get("/admin/users").text
    client.post("/projects", data={"name": "Projet H", "csrf_token": csrf})
    project = db.scalars(select(Project).where(Project.name == "Projet H")).one()
    bad = client.post("/projects", data={"name": "Projet H", "csrf_token": csrf})
    assert bad.status_code == 400
    assert "Projet H" in client.get("/").text
    grant = {"role": "auditeur", "project_id": str(project.id), "csrf_token": csrf}
    assert client.post(f"{user_url}/grant", data=grant).status_code == 303
    assert client.post(f"{user_url}/grant", data=grant).status_code == 400  # doublon
    assert client.post(f"{user_url}/grant", data={**grant, "role": "inconnu"}).status_code == 400
    page = client.get(user_url).text
    assert "Projet H" in page
    for action in ("reset-mfa", "unlock", "disable", "enable"):
        assert client.post(f"{user_url}/{action}", data={"csrf_token": csrf}).status_code == 303
    assert client.post(f"{user_url}/supprimer", data={"csrf_token": csrf}).status_code == 400
    reset = {"temporary_password": "court", "csrf_token": csrf}
    assert client.post(f"{user_url}/reset-password", data=reset).status_code == 400
    reset["temporary_password"] = NEW_PASSWORD
    assert client.post(f"{user_url}/reset-password", data=reset).status_code == 303
    binding = db.scalars(select(RoleBindingRow).where(RoleBindingRow.role == "auditeur")).one()
    revoke = client.post(f"/admin/bindings/{binding.id}/revoke", data={"csrf_token": csrf})
    assert revoke.headers["location"] == user_url
    assert client.get("/admin/users/999999").status_code == 404
    audit = client.get("/admin/audit")
    assert "admin.role.granted" in audit.text
    verified = client.post("/admin/audit/verify", data={"csrf_token": csrf})
    assert "Chaîne intègre" in verified.text
    assert client.get("/admin/audit?page=0").status_code == 400
    assert client.get("/api/v1/openapi.json").status_code == 200


def test_home_lists_searches_and_sorts_projects(
    client: TestClient, db: Session, clock: FixedClock, projects: dict[str, Project]
) -> None:
    make_user(db, "lea", role=Role.READER, project_id=projects["b"].id)
    make_user(db, "chef", role=Role.ADMIN)
    db.commit()
    _login(client, clock, "lea")
    page = client.get("/").text
    assert "Projet B" in page and "Projet A" not in page and "non calculé" in page
    assert 'action="/projects"' not in page  # création réservée à l'administrateur
    client.cookies.clear()
    csrf = _login(client, clock, "chef")
    assert client.post("/projects", data={"name": "zèbre <b>", "csrf_token": csrf}).is_redirect
    page = client.get("/").text
    assert page.index("Projet A") < page.index("Projet B") < page.index("zèbre &lt;b&gt;")
    recent = client.get("/", params={"tri": "recent"}).text
    assert recent.index("zèbre") < recent.index("Projet A")
    found = client.get("/", params={"q": "ZÈB"}).text
    assert "zèbre" in found and "Projet A" not in found
    assert "Aucun projet ne correspond" in client.get("/", params={"q": "absent"}).text
    assert client.get("/", params={"tri": "x"}).status_code == 400


def test_login_is_throttled_per_address(client: TestClient, db: Session) -> None:
    """Un même mot de passe essayé sur beaucoup de comptes est arrêté."""
    make_user(db, "iris")
    db.commit()
    for number in range(MAX_FAILURES):
        data = {"username": f"compte{number}", "password": "essai"}
        assert client.post("/login", data=data).status_code == 401
    blocked = client.post("/login", data={"username": "iris", "password": PASSWORD})
    assert blocked.status_code == 429 and "Trop de tentatives" in blocked.text
