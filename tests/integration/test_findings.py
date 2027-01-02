"""Constats : suivi, exceptions, score, filtres, onglet Analyse et accueil."""

from __future__ import annotations

from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.audit_runs.findings import (
    FindingCriteria,
    TrackedFinding,
    Tracking,
    latest_scores,
    weights,
)
from fwaudit.audit_runs.findings import score as score_of
from fwaudit.audit_runs.service import AuditRunService, TrackingEntry
from fwaudit.auth.rbac import Role
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.db.models import AuditEventRow, AuditRunRow, FindingTrackingRow, Project

from .helpers import make_user
from .test_audits import World
from .test_imports import _web_login, _work

pytestmark = pytest.mark.integration
DAY = 86_400


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def world(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> World:
    return World(db, clock, box, settings, projects)


def analysed(world: World, svc: AuditRunService, import_id: int) -> AuditRunRow:
    """Lance une analyse et l'exécute."""
    run = svc.create(import_id)
    world.db.commit()
    _work(world.settings)
    world.db.refresh(run)
    assert run.status == "succeeded", run.error
    return run


def finding_of(svc: AuditRunService, run: AuditRunRow, rule: str) -> TrackedFinding:
    """Premier constat d'un contrôle."""
    return svc.findings(run).page(FindingCriteria(rule=rule)).items[0]


def current_score(world: World, svc: AuditRunService, run: AuditRunRow) -> tuple[int | None, int]:
    """Score et nombre de contrôles couverts par une exception."""
    assert run.controls is not None
    found = score_of(run.controls, svc.exceptions(run), weights(world.settings))
    return found.value, found.exceptions


def exception(until: date) -> TrackingEntry:
    return TrackingEntry(Tracking.EXCEPTION, "vu", "Banc de test isolé", until)


def test_tracking_survives_a_new_analysis_and_a_new_import(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = world.service(auditor)
    first = analysed(world, svc, world.imported(auditor).id)
    item = finding_of(svc, first, "ANSSI-FLT-001")
    assert item.tracking is Tracking.TODO and item.entry is None and item.linked

    svc.track(first.id, item.row.id, TrackingEntry(Tracking.IN_PROGRESS, " à revoir "))
    svc.track(first.id, item.row.id, TrackingEntry(Tracking.FIXED, "corrigé"))
    world.db.commit()
    assert len(world.db.scalars(select(FindingTrackingRow)).all()) == 1

    for import_id in (first.import_id, world.imported(auditor).id):
        again = finding_of(svc, analysed(world, svc, import_id), "ANSSI-FLT-001")
        assert again.tracking is Tracking.FIXED
        assert again.entry is not None and again.entry.comment == "corrigé"

    # Le suivi appartient au projet : le même fichier importé ailleurs n'en hérite pas.
    stranger = world.user("autre", Role.AUDITOR, "b")
    elsewhere = world.service(stranger)
    other = analysed(world, elsewhere, world.imported(stranger, "b").id)
    assert finding_of(elsewhere, other, "ANSSI-FLT-001").tracking is Tracking.TODO
    assert elsewhere.exceptions(other) == {}


def test_exception_rules_and_score(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = world.service(auditor)
    run = analysed(world, svc, world.imported(auditor).id)
    item = finding_of(svc, run, "ANSSI-FLT-001")
    today = world.clock.now().date()
    for refused in (
        TrackingEntry(Tracking.EXCEPTION, until=today + timedelta(days=5)),
        TrackingEntry(Tracking.EXCEPTION, justification="  ", until=today + timedelta(days=5)),
        TrackingEntry(Tracking.EXCEPTION, justification="Raison"),
        exception(today),
        exception(today - timedelta(days=1)),
    ):
        with pytest.raises(ValidationError, match="Une exception exige"):
            svc.track(run.id, item.row.id, refused)

    before, exceptions = current_score(world, svc, run)
    assert before is not None and exceptions == 0
    # « Corrigé » est une déclaration : seule une nouvelle analyse change le score.
    svc.track(run.id, item.row.id, TrackingEntry(Tracking.FIXED))
    assert current_score(world, svc, run) == (before, 0)

    svc.track(run.id, item.row.id, exception(today + timedelta(days=5)))
    world.db.commit()
    raised, exceptions = current_score(world, svc, run)
    assert raised is not None and raised > before and exceptions == 1
    # Deux constats, un seul couvert : le contrôle reste non conforme.
    svc.track(run.id, finding_of(svc, run, "ANSSI-FLT-010").row.id, exception(today + timedelta(5)))
    assert current_score(world, svc, run) == (raised, 1)

    world.clock.advance(5 * DAY)  # dernier jour, encore valable
    assert finding_of(svc, run, "ANSSI-FLT-001").tracking is Tracking.EXCEPTION
    world.clock.advance(DAY)
    expired = finding_of(svc, run, "ANSSI-FLT-001")
    assert expired.tracking is Tracking.TODO and expired.expired
    assert current_score(world, svc, run) == (before, 0)
    store = svc.findings(run)
    assert store.page(FindingCriteria(tracking="exception")).total == 0
    assert store.page(FindingCriteria(tracking="todo")).total == 22


def test_tracking_is_restricted_and_logged_without_free_text(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = world.service(auditor)
    run = analysed(world, svc, world.imported(auditor).id)
    item = finding_of(svc, run, "ANSSI-FLT-001")
    entry = exception(world.clock.now().date() + timedelta(days=9))

    reader = world.service(world.user("lecteur", Role.READER))
    assert reader.finding(run.id, item.row.id)[1].row.id == item.row.id
    with pytest.raises(PermissionDeniedError):
        reader.track(run.id, item.row.id, entry)
    stranger = world.service(world.user("autre", Role.AUDITOR, "b"))
    with pytest.raises(NotFoundError):
        stranger.track(run.id, item.row.id, entry)
    with pytest.raises(NotFoundError):
        stranger.finding(run.id, item.row.id)
    # Un constat ne s'atteint pas par une autre analyse que la sienne.
    second = analysed(world, svc, run.import_id)
    with pytest.raises(NotFoundError):
        svc.finding(second.id, item.row.id)

    svc.track(run.id, item.row.id, entry)
    world.db.commit()
    event = world.db.scalars(
        select(AuditEventRow).where(AuditEventRow.action == "audit.finding.tracked")
    ).one()
    assert event.details["rule"] == "ANSSI-FLT-001" and event.details["status"] == "exception"
    assert "Banc" not in str(event.details) and "vu" not in event.details.values()


def test_filters(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = world.service(auditor)
    store = svc.findings(analysed(world, svc, world.imported(auditor).id))

    def total(**params: str) -> int:
        return store.page(FindingCriteria.parse(params)).total

    assert total() == 22
    assert total(status="undetermined") == 2 and total(status="non_compliant") == 20
    assert total(severity="critical") == 1
    assert total(rule="ANSSI-FLT-010") == 2
    assert total(q="TOUT-OUVERT") == 8 and total(q="100%") == 0
    assert total(severity="critical", status="undetermined") == 0
    assert total(severity="inconnue", status="compliant", tracking="x", page="-3") == 22
    last = store.page(FindingCriteria.parse({"page": "9999"}))
    assert last.page == last.pages == 1 and len(last.items) == 22
    criteria = FindingCriteria.parse({"severity": "high", "q": "x", "page": "2"})
    assert criteria.params(2) == {"severity": "high", "q": "x", "page": "2"}


def test_runs_of_an_older_version_are_to_be_redone(client: TestClient, world: World) -> None:
    make_user(world.db, "auditeur", role=Role.AUDITOR, project_id=world.projects["a"].id)
    admin = world.user("admin", Role.ADMIN, None)
    svc = world.service(admin)
    run = analysed(world, svc, world.imported(admin).id)
    world.db.execute(update(AuditRunRow).values(controls=None, result={"engine_version": "1.0.0"}))
    world.db.commit()
    world.db.expire_all()
    with pytest.raises(ValidationError, match="version antérieure"):
        svc.result(run)
    _web_login(client, world.clock, "auditeur")
    page = client.get(f"/audits/{run.id}")
    assert page.status_code == 200 and "à relancer" in page.text
    assert client.get(f"/audits/{run.id}/report", params={"format": "pdf"}).status_code == 400
    assert client.get(f"/api/v1/audits/{run.id}").json()["result"] is None
    assert "non calculé" in client.get("/").text


def test_web_analysis(client: TestClient, world: World) -> None:
    project = world.projects["a"]
    make_user(world.db, "auditeur", role=Role.AUDITOR, project_id=project.id)
    admin = world.user("admin", Role.ADMIN, None)
    svc = world.service(admin)
    run = analysed(world, svc, world.imported(admin).id)
    csrf = _web_login(client, world.clock, "auditeur")
    today = world.clock.now().date()
    value = latest_scores(world.db, [project.id], today, weights(world.settings))[project.id]
    assert f"<strong>{value}</strong> / 100" in client.get("/").text
    assert client.get("/", params={"tri": "score"}).status_code == 200

    page = client.get(f"/imports/{run.import_id}/analysis").text
    assert f"{value} / 100" in page and "contrôles indéterminés : 2" in page
    assert "critique 10, haute 5, moyenne 2, basse 1" in page
    filtered = client.get(f"/audits/{run.id}", params={"rule": "ANSSI-FLT-001"}).text
    assert "Constats : 1 " in filtered
    url = f"/audits/{run.id}/findings/{finding_of(svc, run, 'ANSSI-FLT-001').row.id}"
    assert f'href="{url}?rule=ANSSI-FLT-001"' in filtered

    detail = client.get(url).text
    for expected in ("Preuve", "Toute source", "Recommandation", "DAT-NT", "Voir l&#39;élément"):
        assert expected in detail, expected
    assert f'href="/imports/{run.import_id}/elements/rule-' in detail
    data = {
        "status": "exception",
        "note": "<b>vu</b>",
        "justification": "Banc de test\r\nisolé",
        "until": "",
        "csrf_token": csrf,
    }
    assert client.post(url, data={**data, "csrf_token": "x"}).status_code == 403
    refused = client.post(url, data=data)
    assert refused.status_code == 400 and "date de fin à venir" in refused.text
    assert "&lt;b&gt;vu&lt;/b&gt;" in refused.text  # la saisie n'est pas perdue
    data["until"] = (today + timedelta(days=30)).isoformat()
    assert client.post(url, data={**data, "until": "demain"}).status_code == 400
    assert client.post(url, data={**data, "note": "x" * 5000}).status_code == 400
    saved = client.post(url, data=data)
    assert saved.status_code == 303 and saved.headers["location"].partition("?")[0] == url
    page = client.get(f"/audits/{run.id}", params={"tracking": "exception"}).text
    assert "Constats : 1 " in page and f"jusqu&#39;au {data['until']}" in page
    assert "contrôles couverts par des exceptions : 1" in page
    assert "couvert par des exceptions" in page


def test_reader_sees_the_tracking_but_no_form(client: TestClient, world: World) -> None:
    make_user(world.db, "lecteur", role=Role.READER, project_id=world.projects["a"].id)
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = world.service(auditor)
    run = analysed(world, svc, world.imported(auditor).id)
    item = finding_of(svc, run, "PAN-BP-004")
    svc.track(run.id, item.row.id, exception(world.clock.now().date() + timedelta(days=9)))
    world.db.commit()
    csrf = _web_login(client, world.clock, "lecteur")
    url = f"/audits/{run.id}/findings/{item.row.id}"
    page = client.get(url).text
    assert "Banc de test isolé" in page and "<textarea" not in page
    assert client.post(url, data={"status": "todo", "csrf_token": csrf}).status_code == 403
    assert "Lancer l&#39;analyse" not in client.get(f"/audits/{run.id}").text


def test_no_secret_in_the_analysis(client: TestClient, world: World) -> None:
    make_user(world.db, "auditeur", role=Role.AUDITOR, project_id=world.projects["a"].id)
    admin = world.user("admin", Role.ADMIN, None)
    svc = world.service(admin)
    run = analysed(world, svc, world.imported(admin).id)
    _web_login(client, world.clock, "auditeur")
    pages = [client.get(f"/audits/{run.id}").text]
    items = svc.findings(run).page(FindingCriteria()).items
    pages += [client.get(f"/audits/{run.id}/findings/{i.row.id}").text for i in items]
    for page in pages:
        assert "NotARealHash" not in page and "synthetic-community" not in page
