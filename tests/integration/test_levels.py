"""Export groupé de Panorama : import, arborescence, filtres, suivi, correctif et rapports."""

from __future__ import annotations

import io
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.audit.rules import Fix
from fwaudit.audit_runs.findings import FindingCriteria, fixable, weights
from fwaudit.audit_runs.service import AuditRunService
from fwaudit.auth.rbac import Role
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import AuditRunRow, ConfigImportRow, ElementRow, Project
from fwaudit.editing.service import WorkingCopyService
from fwaudit.imports.service import ImportService
from fwaudit.reports.formats import ReportFormat, render_report
from tests.bundles import bundle

from .helpers import make_user
from .test_audits import World
from .test_findings import analysed, exception, finding_of
from .test_imports import _web_login, _work

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def world(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> World:
    return World(db, clock, box, settings, projects)


def imported(world: World, name: str = "auditeur") -> tuple[AuditRunService, ConfigImportRow]:
    """Importe l'archive synthétique."""
    auditor = world.user(name, Role.AUDITOR)
    imports = ImportService(world.db, world.clock, auditor)
    row = imports.create(world.projects["a"].id, "lot.tgz", bundle(), world.box)
    world.db.commit()
    _work(world.settings)
    world.db.refresh(row)
    assert row.status == "succeeded", row.error
    assert row.central and row.stats is not None and row.stats["levels"] == 9
    return world.service(auditor), row


def totals(svc: AuditRunService, run: AuditRunRow, **params: str) -> int:
    """Nombre de constats non conformes d'un filtre."""
    criteria = FindingCriteria.parse({"status": "non_compliant", **params})
    assert FindingCriteria.parse(criteria.params()) == criteria
    return svc.findings(run).page(criteria).total


def test_filters_match_the_scores(world: World) -> None:
    svc, row = imported(world)
    run = analysed(world, svc, row.id)
    scores = svc.levels(run, weights(world.settings))
    assert scores is not None and scores.averaged == 4
    for level in scores.levels:
        key = f"{level.scope.ref.level.value}:{level.scope.ref.name or ''}"
        assert totals(svc, run, level=key) == level.own_findings
        both = level.own_findings + level.inherited_findings
        assert totals(svc, run, level=key, inherited="1") == both
    for item in scores.firewalls:
        assert totals(svc, run, firewall=item.firewall.id) == item.findings
    assert totals(svc, run, level="device_group:absent") == 0
    assert totals(svc, run, firewall="absent") == 0


def test_tracking_follows_the_definition(world: World) -> None:
    svc, row = imported(world)
    run = analysed(world, svc, row.id)
    before = svc.levels(run, weights(world.settings))
    item = finding_of(svc, run, "ANSSI-ADM-001")
    assert item.row.scope_name == "tpl-base"
    until = world.clock.now().date() + timedelta(days=30)
    svc.track(run.id, item.row.id, exception(until))
    world.db.commit()
    after = svc.levels(run, weights(world.settings))
    assert before is not None and after is not None
    assert before.average is not None and after.average is not None
    assert after.average > before.average
    again = analysed(world, svc, row.id)
    assert finding_of(svc, again, "ANSSI-ADM-001").tracking.value == "exception"
    today = world.clock.now().date()
    assert item.row.element_id not in fixable(world.db, again, "ANSSI-ADM-001", today)


def test_partial_finding_is_never_fixed_automatically(world: World) -> None:
    svc, row = imported(world)
    run = analysed(world, svc, row.id)
    assert finding_of(svc, run, "ANSSI-FLT-009").row.detail["partial"] is True
    assert fixable(world.db, run, "ANSSI-FLT-009", world.clock.now().date()) == []


def test_local_rule_is_read_only_in_a_panorama_import(world: World) -> None:
    _svc, row = imported(world)
    auditor = world.user("editeur", Role.AUDITOR)
    copies = WorkingCopyService(world.db, world.clock, auditor)
    found = {
        e.name: e
        for e in world.db.scalars(
            select(ElementRow).where(ElementRow.import_id == row.id, ElementRow.kind == "rule")
        )
    }
    reason = copies.refusal(row, found["local-ssh"])
    assert reason is not None and "propre au pare-feu" in reason
    assert copies.refusal(row, found["paris-tout"]) is None
    copy = copies.open(row.id)
    with pytest.raises(ValidationError, match="propre au pare-feu"):
        copies.fix(copy.id, [found["local-ssh"].element_id], Fix.DISABLE, "ANSSI-FLT-013")


def test_reports_show_levels(world: World) -> None:
    svc, row = imported(world)
    run = analysed(world, svc, row.id)
    weighting = weights(world.settings)
    data = svc.report(run.id, ReportFormat.CSV, weighting)
    table = render_report(data, ReportFormat.CSV).content.decode("utf-8-sig")
    assert "Niveau à corriger" in table and "device group « paris »" in table
    assert "fw-paris-01 / vsys1, fw-paris-02 / vsys1" in table
    page = render_report(data, ReportFormat.HTML).content.decode()
    for text in ("Score moyen des pare-feu", "Score par pare-feu", "Sans pare-feu", "tpl-base"):
        assert text in page
    for kind in (ReportFormat.XLSX, ReportFormat.PDF, ReportFormat.DOCX):
        assert len(io.BytesIO(render_report(data, kind).content).getvalue()) > 1000


def test_web_pages(client: TestClient, world: World) -> None:
    make_user(world.db, "lecteur", role=Role.READER, project_id=world.projects["a"].id)
    svc, row = imported(world)
    _web_login(client, world.clock, "lecteur")
    url = f"/imports/{row.id}/levels"
    page = client.get(url).text
    assert "Scores par niveau" in page and "device group « france »" in page
    assert "fw-paris-02" in page and "aucun niveau" in page
    run = analysed(world, svc, row.id)
    page = client.get(url).text
    assert "Score moyen des pare-feu" in page and "Aucun pare-feu : non audité" in page
    assert "device_group%3Aparis" in page
    analysis = client.get(f"/audits/{run.id}?level=device_group:paris&inherited=1").text
    assert "détail par niveau" in analysis and "vsys concernés" in analysis
    assert "lyon-dns" not in analysis.split('id="resultats"')[1]
    item = finding_of(svc, run, "ANSSI-FLT-001")
    shown = client.get(f"/audits/{run.id}/findings/{item.row.id}").text
    assert "Niveau à corriger" in shown or "fw-isole" in shown


def test_firewall_import_has_no_hierarchy(client: TestClient, world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    row = world.imported(auditor)
    make_user(world.db, "lecteur", role=Role.READER, project_id=world.projects["a"].id)
    world.db.commit()
    _web_login(client, world.clock, "lecteur")
    assert "Arborescence" not in client.get(f"/imports/{row.id}/security").text
    assert "Aucun niveau connu" in client.get(f"/imports/{row.id}/levels").text
