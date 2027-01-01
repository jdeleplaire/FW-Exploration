"""Rapports téléchargés : suivi du jour, score, copie de travail, secrets, droits, transaction."""

from __future__ import annotations

import csv
import io
import re
import zipfile
import zlib
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.audit_runs.findings import Tracking, score, weights
from fwaudit.audit_runs.service import TrackingEntry
from fwaudit.auth.rbac import Role
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.models import Project
from fwaudit.editing.service import WorkingCopyService
from fwaudit.imports.service import ImportService
from fwaudit.reports.formats import Report, ReportFormat, render_report
from fwaudit.reports.view import ReportData, build_view
from fwaudit.web import routes_audits

from .helpers import make_user
from .test_audits import World
from .test_findings import analysed, exception, finding_of
from .test_imports import _web_login, _work

pytestmark = pytest.mark.integration
SYNTHETIC = Path("tests/fixtures/synthetic/parsers")
CONFIGURATIONS = sorted(p for p in SYNTHETIC.rglob("*.xml") if p.parent.name != "snippets")
#: Valeurs secrètes écrites dans les fixtures.
SECRET = re.compile(
    r"NotARealHash|AnotherFakeHash|synthetic-community|SyntheticEncrypted|psk-synthetique"
    r"|FWAUDIT-SECRET-REF"
)


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def world(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> World:
    return World(db, clock, box, settings, projects)


def readable(report: Report) -> str:
    """Texte d'un rapport, archives et flux compressés ouverts."""
    content = report.content
    if content.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            content = b"\n".join(archive.read(name) for name in archive.namelist())
    elif content.startswith(b"%PDF"):
        streams = re.findall(rb"stream\n(.*?)\nendstream", content, flags=re.DOTALL)
        content += b"\n".join(zlib.decompress(stream) for stream in streams)
    return content.decode("utf-8", errors="replace")


def test_report_carries_the_tracking_of_the_day(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = world.service(auditor)
    run = analysed(world, svc, world.imported(auditor).id)
    today = world.clock.now().date()
    accepted = finding_of(svc, run, "ANSSI-FLT-001")
    svc.track(run.id, accepted.row.id, exception(today + timedelta(days=5)))
    other = finding_of(svc, run, "ANSSI-FLT-002")
    svc.track(run.id, other.row.id, TrackingEntry(Tracking.IN_PROGRESS, "=1+1", "ignorée"))
    world.db.commit()

    weighting = weights(world.settings)
    data = svc.report(run.id, ReportFormat.CSV, weighting)
    assert run.controls is not None
    assert build_view(data).score == score(run.controls, svc.exceptions(run), weighting)
    text = render_report(data, ReportFormat.CSV).content.decode("utf-8-sig")
    rows = {r["Contrôle"]: r for r in csv.DictReader(io.StringIO(text), delimiter=";")}
    assert rows["ANSSI-FLT-001"]["Suivi"].startswith("Exception jusqu'au")
    assert rows["ANSSI-FLT-001"]["Justification de l'exception"] == "Banc de test isolé"
    assert rows["ANSSI-FLT-002"]["Suivi"] == "En cours"
    assert rows["ANSSI-FLT-002"]["Commentaire"] == "'=1+1"
    assert rows["ANSSI-FLT-002"]["Justification de l'exception"] == ""

    # Échue, l'exception redevient « à traiter » et le contrôle compte de nouveau.
    world.clock.advance(6 * 86_400)
    later = svc.report(run.id, ReportFormat.CSV, weighting)
    assert build_view(later).score.exceptions == 0
    assert later.follow_up(later.result.findings[0]).expired


def test_report_of_a_working_copy_says_so(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = world.service(auditor)
    first = analysed(world, svc, world.imported(auditor).id)
    copies = WorkingCopyService(world.db, world.clock, auditor)
    copy = copies.open(first.import_id)
    run = analysed(world, svc, copy.id)
    data = svc.report(run.id, ReportFormat.PDF, {})
    assert data.info.working_copy and not data.info.stale
    assert f"configuration n° {first.import_id}," in data.info.reference
    target = finding_of(svc, run, "ANSSI-FLT-001").row.element_id
    fix = next(c.fix for c in data.result.controls if c.rule_id == "ANSSI-FLT-004")
    assert fix is not None
    copies.fix(copy.id, [target], fix, "ANSSI-FLT-004")
    assert svc.report(run.id, ReportFormat.PDF, {}).info.stale


def test_fixtures_hold_secrets() -> None:
    """Sans quoi le test suivant ne prouverait rien."""
    assert sum(bool(SECRET.search(path.read_text("utf-8"))) for path in CONFIGURATIONS) >= 2


@pytest.mark.parametrize("path", CONFIGURATIONS, ids=lambda p: p.stem)
def test_no_secret_in_any_report(world: World, path: Path) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    imports = ImportService(world.db, world.clock, auditor)
    source = path.read_bytes()
    row = imports.create(world.projects["a"].id, path.name, source, world.box)
    world.db.commit()
    _work(world.settings)
    world.db.refresh(row)
    assert row.status == "succeeded", row.error
    svc = world.service(auditor)
    run = analysed(world, svc, row.id)
    for report_format in ReportFormat:
        data = svc.report(run.id, report_format, weights(world.settings))
        assert not SECRET.search(readable(render_report(data, report_format))), report_format


def test_downloads(client: TestClient, world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    run = analysed(world, world.service(auditor), world.imported(auditor).id)
    make_user(world.db, "lecteur", role=Role.READER, project_id=world.projects["a"].id)
    world.db.commit()
    _web_login(client, world.clock, "lecteur")
    page = client.get(f"/audits/{run.id}").text
    last: list[str] = []
    listeners = {
        "after_begin": lambda *_: last.append("begin"),
        "after_commit": lambda *_: last.append("commit"),
    }
    for name, listener in listeners.items():
        event.listen(Session, name, listener)
    state: list[str] = []

    def spy(data: ReportData, report_format: ReportFormat) -> Report:
        state.append(last[-1])
        return render_report(data, report_format)

    monkeypatch.setattr(routes_audits, "render_report", spy)
    for report_format in ReportFormat:
        url = f"/audits/{run.id}/report?format={report_format.value}"
        assert f'href="{url}"' in page
        for path in (url, "/api/v1" + url):
            response = client.get(path)
            assert response.status_code == 200
            name = f'attachment; filename="audit-{run.id}.{report_format.value}"'
            assert response.headers["content-disposition"] == name
    for name, listener in listeners.items():
        event.remove(Session, name, listener)
    # La mise en forme ne retient jamais le verrou de la base.
    assert state == ["commit"] * (2 * len(ReportFormat))
