"""Matrice des rôles et des routes : chaque route, pour chaque profil d'utilisateur.

Une route ajoutée sans ligne dans :data:`MATRIX` fait échouer les tests. Le code attendu est donné
pour une ressource du projet A ; « étranger » est auditeur du projet B seulement.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from fwaudit.auth.rbac import Role
from fwaudit.core.clock import FixedClock
from fwaudit.db.models import AuditRunRow, ConfigImportRow, Project

from .helpers import make_user
from .test_web import _login

pytestmark = pytest.mark.integration
PROFILES = ("admin", "auditeur", "lecteur", "etranger")
# Accessibles sans session complète (connexion, sonde) ou à tout utilisateur connecté.
PUBLIC = {
    ("GET", "/login"),
    ("POST", "/login"),
    ("GET", "/login/mfa"),
    ("POST", "/login/mfa"),
    ("GET", "/login/mfa/setup"),
    ("POST", "/login/mfa/setup"),
    ("GET", "/api/v1/health"),
}
ANY_USER = {
    ("GET", "/"),
    ("POST", "/logout"),
    ("GET", "/account/password"),
    ("POST", "/account/password"),
    ("GET", "/api/v1/me"),
    ("GET", "/api/v1/imports"),
    ("GET", "/api/v1/audit-packs"),
}
ADMIN_ONLY = (400, 403, 403, 403)
VIEW = (200, 200, 200, 404)
# 400 : accès accordé, requête volontairement incomplète ou import sans modèle neutre.
WRITE = (400, 400, 403, 404)
# Suppression refusée au lecteur comme à l'étranger : « introuvable ».
DELETE = (303, 303, 404, 404)
MATRIX: dict[tuple[str, str], tuple[int, int, int, int]] = {
    ("POST", "/projects"): ADMIN_ONLY,
    ("GET", "/admin/users"): (200, 403, 403, 403),
    ("POST", "/admin/users"): ADMIN_ONLY,
    ("GET", "/admin/users/{user_id}"): (200, 403, 403, 403),
    ("POST", "/admin/users/{user_id}/grant"): ADMIN_ONLY,
    ("POST", "/admin/users/{user_id}/reset-password"): ADMIN_ONLY,
    ("POST", "/admin/users/{user_id}/{action}"): ADMIN_ONLY,
    ("POST", "/admin/bindings/{binding_id}/revoke"): (404, 403, 403, 403),
    ("GET", "/admin/audit"): (200, 403, 403, 403),
    ("POST", "/admin/audit/verify"): (200, 403, 403, 403),
    ("GET", "/projects/{project_id}"): VIEW,
    ("POST", "/imports"): WRITE,
    ("GET", "/imports/{import_id}"): VIEW,
    # 400 : import refusé, sans modèle neutre ; les accès à un import analysé sont testés à part.
    ("GET", "/imports/{import_id}/security"): (400, 400, 400, 404),
    ("GET", "/imports/{import_id}/system"): (400, 400, 400, 404),
    ("GET", "/imports/{import_id}/elements/{element_id}"): (400, 400, 400, 404),
    ("POST", "/imports/{import_id}/filters"): (400, 400, 400, 404),
    ("POST", "/imports/{import_id}/filters/{filter_id}/delete"): (400, 400, 400, 404),
    ("GET", "/imports/{import_id}/nir"): WRITE,
    ("GET", "/imports/{import_id}/export"): WRITE,
    ("POST", "/imports/{import_id}/delete"): DELETE,
    ("GET", "/imports/{import_id}/analysis"): VIEW,
    ("GET", "/imports/{import_id}/levels"): VIEW,
    # Copie de travail : 400 ou 404 après contrôle du rôle, l'import étant refusé et sans copie.
    ("GET", "/imports/{import_id}/changes"): (400, 400, 400, 404),
    ("POST", "/imports/{import_id}/copy"): WRITE,
    ("POST", "/imports/{import_id}/undo"): (404, 404, 403, 404),
    ("GET", "/imports/{import_id}/elements/{element_id}/edit"): (404, 404, 403, 404),
    ("POST", "/imports/{import_id}/elements/{element_id}/edit"): (404, 404, 403, 404),
    ("GET", "/imports/{import_id}/elements/{element_id}/new"): (404, 404, 403, 404),
    ("POST", "/imports/{import_id}/elements/{element_id}/new"): (404, 404, 403, 404),
    ("POST", "/imports/{import_id}/elements/{element_id}/action"): (404, 404, 403, 404),
    ("GET", "/imports/{import_id}/commands"): (404, 404, 403, 404),
    ("GET", "/imports/{import_id}/commands/file"): (404, 404, 403, 404),
    ("POST", "/audits/{audit_id}/findings/{finding_id}/fix"): (404, 404, 403, 404),
    ("POST", "/imports/{import_id}/audits"): WRITE,
    ("GET", "/audits/{audit_id}"): VIEW,
    # Analyse en échec : le constat n'existe pas, mais le rôle est vérifié avant.
    ("GET", "/audits/{audit_id}/findings/{finding_id}"): (404, 404, 404, 404),
    ("POST", "/audits/{audit_id}/findings/{finding_id}"): (404, 404, 403, 404),
    ("GET", "/audits/{audit_id}/report"): (400, 400, 400, 404),
    ("POST", "/api/v1/imports"): WRITE,
    ("GET", "/api/v1/imports/{import_id}"): VIEW,
    ("GET", "/api/v1/imports/{import_id}/nir"): WRITE,
    ("GET", "/api/v1/imports/{import_id}/export"): WRITE,
    ("DELETE", "/api/v1/imports/{import_id}"): (204, 204, 404, 404),
    ("POST", "/api/v1/imports/{import_id}/audits"): WRITE,
    ("GET", "/api/v1/imports/{import_id}/audits"): VIEW,
    ("GET", "/api/v1/audits/{audit_id}"): VIEW,
    ("GET", "/api/v1/audits/{audit_id}/report"): (400, 400, 400, 404),
}
BODIES: dict[str, dict[str, str]] = {
    "/projects": {"name": " "},
    "/admin/users": {"username": "x", "display_name": "X", "temporary_password": "court"},
    "/admin/users/{user_id}/grant": {"role": "admin", "project_id": "{project_id}"},
    "/admin/users/{user_id}/reset-password": {"temporary_password": "court"},
    "/account/password": {"current": "x", "new": "y", "confirm": "y"},
    "/imports/{import_id}/audits": {"packs": "inconnu"},
    "/audits/{audit_id}/findings/{finding_id}": {"status": "todo"},
    "/imports/{import_id}/undo": {"revision": "0"},
    "/imports/{import_id}/elements/{element_id}/edit": {"revision": "0"},
    "/imports/{import_id}/elements/{element_id}/new": {"revision": "0"},
    "/imports/{import_id}/elements/{element_id}/action": {"revision": "0", "action": "disable"},
    "/imports/{import_id}/filters": {"view": "rules", "name": "x", "query": "q=x"},
}


@pytest.fixture
def ids(db: Session, projects: dict[str, Project]) -> dict[str, int]:
    """Ressources du projet A, et un utilisateur cible."""
    now = datetime(2026, 5, 2, tzinfo=UTC)
    row = ConfigImportRow(
        project_id=projects["a"].id,
        filename="a.xml",
        sha256="0" * 64,
        size=1,
        original=b"x",
        status="failed",
        parser="paloalto.panos",
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    audit = AuditRunRow(
        import_id=row.id, status="failed", packs={"requested": {}}, created_at=now, updated_at=now
    )
    db.add(audit)
    target = make_user(db, "cible")
    db.flush()
    return {
        "project_id": projects["a"].id,
        "import_id": row.id,
        "audit_id": audit.id,
        "user_id": target.id,
        "binding_id": 999_999,
    }


@pytest.fixture
def login(
    client: TestClient, db: Session, clock: FixedClock, projects: dict[str, Project]
) -> Callable[[str], str]:
    """Connecte un profil ; retourne son jeton CSRF."""
    roles: dict[str, tuple[Role, int | None]] = {
        "admin": (Role.ADMIN, None),
        "auditeur": (Role.AUDITOR, projects["a"].id),
        "lecteur": (Role.READER, projects["a"].id),
        "etranger": (Role.AUDITOR, projects["b"].id),
    }

    def connect(profile: str) -> str:
        role, project_id = roles[profile]
        make_user(db, profile, role=role, project_id=project_id)
        db.commit()
        return _login(client, clock, profile)

    return connect


def _routes(client: TestClient) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    stack = list(client.app.routes)  # type: ignore[attr-defined]
    while stack:
        route = stack.pop()
        if isinstance(route, APIRoute):
            found |= {(method, route.path) for method in route.methods}
        elif hasattr(route, "original_router"):
            stack.extend(route.original_router.routes)
    return found


def _call(
    client: TestClient, route: tuple[str, str], ids: dict[str, int], csrf: str, *, send_csrf: bool
) -> int:
    method, template = route
    path = template.format(
        **ids, action="inconnue", element_id="rule-" + "0" * 24, filter_id=1, finding_id=1
    )
    data = {k: v.format(**ids) for k, v in BODIES.get(template, {}).items()}
    headers: dict[str, str] = {}
    options: dict[str, object] = {}
    if template.endswith("/report"):
        options["params"] = {"format": "pdf"}
    if template.endswith("/commands/file"):
        options["params"] = {"side": "apply"}
    if method != "GET":
        token = csrf if send_csrf else "0" * 64
        headers["X-CSRF-Token"] = token
        if template.startswith("/api/") and template.endswith("/audits"):
            options["json"] = {}
        else:
            options["data"] = {**data, "csrf_token": token}
        if template in {"/imports", "/api/v1/imports"}:
            form = {"project_id": str(ids["project_id"]), "csrf_token": token}
            options["data"] = form if template == "/imports" else {"project_id": form["project_id"]}
            options["files"] = {"file": ("x.xml", b"illisible", "application/xml")}
    return client.request(method, path, headers=headers, **options).status_code  # type: ignore[arg-type]


def test_every_route_is_listed(client: TestClient) -> None:
    assert _routes(client) == PUBLIC | ANY_USER | set(MATRIX)


@pytest.mark.parametrize("route", sorted(MATRIX), ids=" ".join)
@pytest.mark.parametrize("profile", PROFILES)
def test_access(
    client: TestClient,
    login: Callable[[str], str],
    ids: dict[str, int],
    profile: str,
    route: tuple[str, str],
) -> None:
    csrf = login(profile)
    expected = MATRIX[route][PROFILES.index(profile)]
    assert _call(client, route, ids, csrf, send_csrf=True) == expected


@pytest.mark.parametrize("route", sorted(set(MATRIX) | ANY_USER), ids=" ".join)
def test_anonymous_is_refused(
    client: TestClient, ids: dict[str, int], route: tuple[str, str]
) -> None:
    if route == ("POST", "/logout"):
        pytest.skip("sans effet sans session")
    status = _call(client, route, ids, "0" * 64, send_csrf=False)
    assert status in ({401} if route[1].startswith("/api/") else {303, 403})


def test_csrf_is_required_on_every_write(
    client: TestClient, login: Callable[[str], str], ids: dict[str, int]
) -> None:
    csrf = login("admin")
    writes = [r for r in (set(MATRIX) | ANY_USER) if r[0] != "GET"]
    assert len(writes) > 10
    for route in sorted(writes):
        assert _call(client, route, ids, csrf, send_csrf=False) == 403, route
