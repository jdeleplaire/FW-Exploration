"""Pages de la copie de travail : parcours complet, sans JavaScript."""

from __future__ import annotations

import re
from html import unescape
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.auth.rbac import Role
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.db.models import ConfigImportRow, ElementRow, FindingRow, Project

from .helpers import make_user
from .test_imports import _web_login, _work

pytestmark = pytest.mark.integration
CASES = Path("tests/fixtures/synthetic/audit/audit_cases.xml").read_bytes()


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def csrf(
    client: TestClient,
    db: Session,
    clock: FixedClock,
    settings: Settings,
    projects: dict[str, Project],
) -> str:
    """Auditeur connecté, configuration n° 1 importée et analysée."""
    make_user(db, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id)
    db.commit()
    token = _web_login(client, clock, "auditeur")
    response = client.post(
        "/imports",
        data={"project_id": str(projects["a"].id), "csrf_token": token},
        files={"file": ("config.xml", CASES, "application/xml")},
    )
    assert response.status_code == 303, response.text
    _work(settings)
    return token


def rules(db: Session, import_id: int) -> list[ElementRow]:
    db.expire_all()
    return list(
        db.scalars(
            select(ElementRow)
            .where(
                ElementRow.import_id == import_id,
                ElementRow.kind == "rule",
                ElementRow.stage == "main",
            )
            .order_by(ElementRow.seq)
        )
    )


def fields(html: str, start: str = '<p id="aide">') -> dict[str, str]:
    """Valeurs d'un formulaire de règle telles qu'un navigateur les renverrait."""
    found = {
        name: unescape(text).removeprefix("\n")
        for name, text in re.findall(
            r'<textarea[^>]* name="(\w+)"[^>]*>(.*?)</textarea>', html, re.S
        )
    }
    body = html[html.index(start) :]
    for tag in re.findall(r"<input[^>]*>", body):
        name = re.search(r' name="(\w+)"', tag)
        value = re.search(r' value="([^"]*)"', tag)
        if name and ('type="checkbox"' not in tag or " checked" in tag):
            found[name[1]] = unescape(value[1]) if value else ""
    for name, options in re.findall(r'<select[^>]* name="(\w+)">(.*?)</select>', body, re.S):
        chosen = re.search(r'<option(?: value="([^"]*)")? selected>([^<]*)', options)
        # Sans choix explicite, un navigateur renvoie la première option.
        chosen = chosen or re.search(r'<option(?: value="([^"]*)")?>([^<]*)', options)
        assert chosen is not None, name
        found[name] = chosen[2] if chosen[1] is None else chosen[1]
    return found


def test_whole_journey(client: TestClient, db: Session, csrf: str, settings: Settings) -> None:
    none = client.get("/imports/1/changes").text
    assert "Aucune copie de travail" in none and 'action="/imports/1/copy"' in none
    first = rules(db, 1)[0]
    page = client.get(f"/imports/1/elements/{first.element_id}").text
    assert "Modifier dans la copie de travail" in page
    response = client.post("/imports/1/copy", data={"csrf_token": csrf, "rule": first.element_id})
    url = response.headers["location"]
    assert url == f"/imports/2/elements/{first.element_id}"
    assert client.post("/imports/1/copy", data={"csrf_token": csrf}).headers["location"] == (
        "/imports/2/changes"
    )
    assert "Voir la copie de travail" in client.get("/imports/1/changes").text
    assert "identique à l" in client.get("/imports/2/changes").text
    assert "Copie de travail" in client.get(url).text

    # Formulaire renvoyé tel quel : rien ne change.
    form = fields(client.get(f"{url}/edit").text)
    assert form["name"] == first.name and form["revision"] == "0"
    assert client.post(f"{url}/edit", data=form).status_code == 303
    assert "identique à l" in client.get("/imports/2/changes").text

    changed = {**form, "comment": "<b>Revue</b>", "sources": "192.0.2.50\r\n192.0.2.51"}
    assert client.post(f"{url}/edit", data=changed).status_code == 303
    page = client.get("/imports/2/changes").text
    assert "&lt;b&gt;Revue&lt;/b&gt;" in page and "192.0.2.50\n192.0.2.51" in page
    # Saisie refusée : elle est réaffichée avec le motif.
    late = client.post(f"{url}/edit", data=changed)
    assert late.status_code == 400 and "La copie a changé" in late.text
    bad = client.post(f"{url}/edit", data={**changed, "revision": "1", "sources": "absent"})
    assert (
        bad.status_code == 400 and "Introuvable" in bad.text and ">\nabsent</textarea>" in bad.text
    )


def _check_commands_and_undo(client: TestClient, db: Session, csrf: str, url: str) -> None:
    page = client.get("/imports/2/commands").text
    assert "À relire avant application" in page and "delete rulebase" in page
    for side in ("apply", "rollback"):
        file = client.get(f"/imports/2/commands/file?side={side}")
        assert file.status_code == 200 and "À RELIRE AVANT APPLICATION" in file.text
        assert "attachment" in file.headers["content-disposition"]

    row = db.get(ConfigImportRow, 2, populate_existing=True)
    assert row is not None
    undo = {"csrf_token": csrf, "revision": str(row.revision)}
    assert client.post("/imports/2/undo", data=undo).status_code == 303
    again = client.post("/imports/2/undo", data=undo)
    assert again.status_code == 400 and "La copie a changé" in again.text
    assert client.get(url).status_code == 200


def test_rule_operations(client: TestClient, db: Session, csrf: str, settings: Settings) -> None:
    first = rules(db, 1)[0]
    client.post("/imports/1/copy", data={"csrf_token": csrf})
    url = f"/imports/2/elements/{first.element_id}"
    form = fields(client.get(f"{url}/new").text)
    assert form["where"] == "after" and form["name"] == ""
    refused = client.post(f"{url}/new", data={**form, "where": "before"})
    assert refused.status_code == 400 and "Nom de règle" in refused.text
    made = client.post(f"{url}/new", data={**form, "name": "nouvelle", "where": "before"})
    assert made.status_code == 303
    assert [r.name for r in rules(db, 2)[:2]] == ["nouvelle", first.name]

    def act(target: str, /, **data: str) -> int:
        row = db.get(ConfigImportRow, 2, populate_existing=True)
        assert row is not None
        body = {"csrf_token": csrf, "revision": str(row.revision), **data}
        return client.post(f"{target}/action", data=body).status_code

    created = made.headers["location"]
    assert act(created, action="move", where="bottom") == 303
    assert rules(db, 2)[-1].name == "nouvelle"
    assert act(created, action="disable") == 303 and not rules(db, 2)[-1].enabled
    assert act(created, action="enable") == 303 and rules(db, 2)[-1].enabled
    assert act(created, action="move", where="after", target="absente") == 400
    assert act(url, action="delete") == 303
    assert client.get(url).status_code == 404
    assert act(url, action="delete") == 404

    _check_commands_and_undo(client, db, csrf, url)
    # Analyse de la copie, puis signalée comme dépassée après une modification.
    client.post("/imports/2/audits", data={"csrf_token": csrf, "packs": "anssi"})
    _work(settings)
    analysis = client.get("/imports/2/analysis").text
    assert "/ 100" in analysis and "a changé depuis cette analyse" not in analysis
    assert act(created, action="disable") == 303
    assert "a changé depuis cette analyse" in client.get("/imports/2/analysis").text
    assert "antérieure aux dernières" in client.get("/imports/2/changes").text

    gone = client.post("/imports/2/delete", data={"csrf_token": csrf})
    assert gone.headers["location"] == "/imports/1/changes"
    assert "Aucune copie de travail" in client.get("/imports/1/changes").text


def test_fix_from_a_finding(client: TestClient, db: Session, csrf: str, settings: Settings) -> None:
    client.post("/imports/1/audits", data={"csrf_token": csrf, "packs": ["anssi", "paloalto"]})
    _work(settings)

    def first(rule: str, status: str = "non_compliant") -> str:
        ident = db.scalar(
            select(FindingRow.id).where(FindingRow.rule_id == rule, FindingRow.status == status)
        )
        return f"/audits/1/findings/{ident}"

    url = first("PAN-BP-005")
    assert "Active le log en fin de session" in client.get(url).text
    data = {"csrf_token": csrf, "scope": "one"}
    assert client.post(f"{url}/fix", data=data).status_code == 303
    page = client.get("/imports/2/changes").text
    assert "Log en fin de session" in page and "PAN-BP-005" in page
    again = client.post(f"{url}/fix", data=data)
    assert again.status_code == 400 and "Aucune règle à corriger" in again.text
    disabled = first("ANSSI-FLT-006")
    assert client.post(f"{disabled}/fix", data={**data, "scope": "all"}).status_code == 303
    assert "supprimée" in client.get("/imports/2/changes").text
    # Pas de correctif automatique : ni bouton, ni effet.
    other = first("ANSSI-FLT-001")
    assert "Corriger cette règle" not in client.get(other).text
    refused = client.post(f"{other}/fix", data=data)
    assert refused.status_code == 400 and "Aucun correctif" in refused.text


def test_reader_sees_changes_but_cannot_edit(
    client: TestClient, db: Session, csrf: str, clock: FixedClock, projects: dict[str, Project]
) -> None:
    rule = rules(db, 1)[0].element_id
    client.post("/imports/1/copy", data={"csrf_token": csrf})
    make_user(db, "lecteur", role=Role.READER, project_id=projects["a"].id)
    db.commit()
    client.cookies.clear()
    token = _web_login(client, clock, "lecteur")
    assert client.get("/imports/2/changes").status_code == 200
    page = client.get(f"/imports/2/elements/{rule}").text
    assert "/edit" not in page and "/action" not in page
    data = {"csrf_token": token, "revision": "0"}
    base = f"/imports/2/elements/{rule}"
    for method, path, body in (
        ("POST", "/imports/1/copy", {"csrf_token": token}),
        ("POST", "/imports/2/undo", data),
        ("GET", f"{base}/edit", None),
        ("POST", f"{base}/edit", {**data, "name": "x"}),
        ("GET", f"{base}/new", None),
        ("POST", f"{base}/new", {**data, "name": "x"}),
        ("POST", f"{base}/action", {**data, "action": "disable"}),
        ("GET", "/imports/2/commands", None),
        ("GET", "/imports/2/commands/file?side=apply", None),
    ):
        assert client.request(method, path, data=body).status_code == 403, path
