"""Traitement des constats sur un seul écran : correction, suivi et passage au suivant."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwaudit.auth.rbac import Role
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.db.models import (
    ConfigImportRow,
    ElementRow,
    FindingRow,
    FindingTrackingRow,
    Project,
)

from .helpers import make_user
from .test_imports import _web_login, _work
from .test_web_editing import _wire, csrf, fields

__all__ = ["_wire", "csrf"]  # fixtures partagées
pytestmark = pytest.mark.integration


@pytest.fixture
def token(client: TestClient, csrf: str, settings: Settings) -> str:
    """Configuration n° 1 analysée (analyse n° 1)."""
    client.post("/imports/1/audits", data={"csrf_token": csrf, "packs": ["anssi", "paloalto"]})
    _work(settings)
    return csrf


def finding(db: Session, rule: str) -> FindingRow:
    """Premier constat non conforme d'un contrôle."""
    row = db.scalar(
        select(FindingRow)
        .where(FindingRow.rule_id == rule, FindingRow.status == "non_compliant")
        .order_by(FindingRow.seq)
    )
    assert row is not None
    return row


def url(row: FindingRow) -> str:
    return f"/audits/{row.run_id}/findings/{row.id}"


def form(client: TestClient, address: str) -> dict[str, str]:
    """Formulaire de traitement, tel qu'un navigateur le renverrait."""
    page = client.get(address).text
    found = re.search(r'name="filter" form="traitement" value="([^"]*)"', page)
    assert found is not None
    return {**fields(page, '<form id="traitement"'), "filter": found[1].replace("&amp;", "&")}


def tracking(db: Session, row: FindingRow) -> FindingTrackingRow | None:
    return db.scalar(
        select(FindingTrackingRow)
        .where(
            FindingTrackingRow.rule_id == row.rule_id,
            FindingTrackingRow.element_id == row.tracking_id,
        )
        .execution_options(populate_existing=True)
    )


def copies(db: Session) -> int:
    return db.scalar(select(func.count()).where(ConfigImportRow.base_id.is_not(None))) or 0


def rule_in_copy(db: Session, row: FindingRow) -> ElementRow | None:
    return db.scalar(
        select(ElementRow)
        .where(ElementRow.import_id == 2, ElementRow.element_id == row.element_id)
        .execution_options(populate_existing=True)
    )


def test_one_save_corrects_tracks_and_moves_on(client: TestClient, db: Session, token: str) -> None:
    start = re.search(
        r'href="(/audits/1/findings/\d+\?tracking=todo)"', client.get("/audits/1").text
    )
    assert start is not None and "Traiter les constats" in client.get("/audits/1").text
    assert client.get(start[1]).status_code == 200

    row = finding(db, "ANSSI-FLT-001")
    address = url(row) + "?tracking=todo"
    page = client.get(address)
    assert page.headers["hx-push-url"] == address
    assert 'aria-current="true"' in page.text and "à revoir" in page.text
    assert copies(db) == 0, "la lecture ne crée pas de copie"

    body = form(client, address)
    body |= {"sources": "192.0.2.50", "note": "resserrée", "then": "next"}
    saved = client.post(url(row), data=body)
    assert saved.status_code == 303, saved.text
    target = urlsplit(saved.headers["location"])
    follower = db.scalar(
        select(FindingRow.id).where(FindingRow.seq > row.seq).order_by(FindingRow.seq).limit(1)
    )
    assert target.path == f"/audits/1/findings/{follower}"
    assert parse_qs(target.query) == {"tracking": ["todo"], "saved": [str(row.id)]}

    changed = rule_in_copy(db, row)
    assert changed is not None and "192.0.2.50" in client.get("/imports/2/changes").text
    entry = tracking(db, row)
    assert entry is not None and (entry.status, entry.comment) == ("fixed", "resserrée")
    after = client.get(saved.headers["location"])
    assert "Enregistré :" in after.text and "saved" not in after.headers["hx-push-url"]
    listed = after.text.split("<ol>")[1].split("</ol>")[0]
    assert f"/findings/{row.id}?" not in listed, "traité : sorti de la liste « à traiter »"


def test_tracking_alone_does_not_touch_the_copy(
    client: TestClient, db: Session, token: str
) -> None:
    row = finding(db, "ANSSI-FLT-001")
    body = form(client, url(row)) | {"note": "vu", "then": "stay"}
    saved = client.post(url(row), data=body)
    assert saved.headers["location"] == f"{url(row)}?saved={row.id}"
    assert "Enregistré." in client.get(saved.headers["location"]).text
    entry = tracking(db, row)
    assert entry is not None and entry.status == "todo" and copies(db) == 0


def test_refused_input_is_kept_and_nothing_is_saved(
    client: TestClient, db: Session, token: str
) -> None:
    row = finding(db, "ANSSI-FLT-001")
    body = form(client, url(row) + "?rule=ANSSI-FLT-001") | {"sources": "absent", "note": "à voir"}
    refused = client.post(url(row), data=body)
    assert refused.status_code == 400 and refused.headers["hx-push-url"] == "false"
    for text in ("Introuvable", ">\nabsent</textarea>", ">\nà voir</textarea>", "data-refused"):
        assert text in refused.text, text
    assert "Constats : 1 " in refused.text, "la liste garde ses filtres"
    # La règle est valide mais pas l'exception : ni copie, ni suivi.
    late = body | {"sources": "192.0.2.50", "status": "exception"}
    assert "justification" in client.post(url(row), data=late).text
    assert copies(db) == 0 and tracking(db, row) is None

    assert client.post(url(row), data=body | {"sources": "192.0.2.50"}).status_code == 303
    stale = client.post(url(row), data=body | {"sources": "192.0.2.51"})
    assert stale.status_code == 400 and "La copie a changé" in stale.text
    assert client.post(url(row), data=body | {"csrf_token": "x"}).status_code == 403


def test_move_then_delete_from_the_finding(client: TestClient, db: Session, token: str) -> None:
    row = finding(db, "ANSSI-FLT-001")
    body = form(client, url(row)) | {"comment": "revue", "move": "bottom"}
    assert client.post(url(row), data=body).status_code == 303
    page = client.get("/imports/2/changes").text
    assert "déplacement" in page and "revue" in page
    assert (
        client.post(url(row), data=form(client, url(row)) | {"then": "delete"}).status_code == 303
    )
    page = client.get(url(row)).text
    assert "Règle supprimée dans la copie" in page and 'name="edited"' not in page
    gone = client.post(url(row), data=body)
    assert gone.status_code == 400 and "La copie a changé" in gone.text


def test_fix_updates_the_tracking(client: TestClient, db: Session, token: str) -> None:
    row = finding(db, "PAN-BP-005")
    body = {"csrf_token": token, "scope": "all", "filter": "rule=PAN-BP-005"}
    assert client.post(url(row), data={**body, "scope": "x"}).status_code == 400
    assert client.post(f"{url(row)}/fix", data=body).status_code == 303
    left = client.get("/audits/1?rule=PAN-BP-005&tracking=todo&status=non_compliant").text
    assert "Constats : 0 " in left
    entry = tracking(db, row)
    assert entry is not None and entry.status == "fixed"


def test_last_finding_and_other_pages(
    client: TestClient, db: Session, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("fwaudit.audit_runs.findings.PAGE_SIZE", 3)
    last = db.scalar(select(FindingRow).order_by(FindingRow.seq.desc()).limit(1))
    assert last is not None
    page = client.get(url(last)).text
    assert 'aria-current="true"' in page and "Suivant →" not in page, "page du constat affichée"
    first = client.get(url(last) + "?page=1").text
    assert 'aria-current="true"' not in first and "page 1 /" in first and "page=2" in first
    saved = client.post(url(last), data={"csrf_token": token, "status": "todo", "then": "next"})
    assert saved.headers["location"].startswith(url(last))
    assert "dernier constat de la liste" in client.get(saved.headers["location"]).text


def test_other_elements_and_reader(
    client: TestClient, db: Session, token: str, clock: FixedClock, projects: dict[str, Project]
) -> None:
    address = url(finding(db, "ANSSI-FLT-011"))
    page = client.get(address).text
    assert "Seules les règles de sécurité" in page and 'name="sources"' not in page
    body = {"csrf_token": token, "status": "in_progress", "then": "stay"}
    assert client.post(address, data=body).status_code == 303
    forged = client.post(address, data=body | {"edited": "true", "name": "x"})
    assert forged.status_code == 400

    make_user(db, "lecteur", role=Role.READER, project_id=projects["a"].id)
    db.commit()
    client.cookies.clear()
    reader = _web_login(client, clock, "lecteur")
    address = url(finding(db, "ANSSI-FLT-001"))
    page = client.get(address).text
    assert 'id="traitement"' not in page and 'name="filter"' not in page
    assert "Traiter les constats" not in client.get("/audits/1").text
    assert client.post(address, data=body | {"csrf_token": reader}).status_code == 403
