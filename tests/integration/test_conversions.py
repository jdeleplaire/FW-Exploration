"""Tests d'intégration des conversions : service, relecture isolée, acquittement, interface, API."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthContext
from fwaudit.cli import main as cli
from fwaudit.conversion.result import ConversionResult
from fwaudit.conversion_runs.service import CONVERSION_JOB, ConversionRunService
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.db.models import AuditEventRow, ConfigImportRow, ConversionRunRow, JobRow, Perimeter
from fwaudit.imports.service import ImportService
from fwaudit.model.base import make_id
from fwaudit.reports.formats import ReportFormat

from .helpers import make_user
from .test_audits import World
from .test_imports import _web_login, _work

pytestmark = pytest.mark.integration
FIXTURES = Path("tests/fixtures/synthetic/parsers")
BLOCKED = "checkpoint/management_export.json"  # vers Cisco : points bloquants
CLEAN = "checkpoint/multi_domain.json"  # vers Palo Alto : aucune perte


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def world(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, tree: dict[str, Perimeter]
) -> World:
    return World(db, clock, box, settings, tree)


def _import(
    world: World, ctx: AuthContext, path: str = BLOCKED, perimeter: str = "a"
) -> ConfigImportRow:
    svc = ImportService(world.db, world.clock, ctx)
    data = (FIXTURES / path).read_bytes()
    row = svc.create(world.tree[perimeter].id, Path(path).name, data, world.box)
    world.db.commit()
    _work(world.settings)
    world.db.refresh(row)
    assert row.status == "succeeded", row.error
    return row


def _service(world: World, ctx: AuthContext) -> ConversionRunService:
    return ConversionRunService(world.db, world.clock, ctx)


def _converted(
    world: World, ctx: AuthContext, path: str = BLOCKED, target: str = "cisco"
) -> ConversionRunRow:
    svc = _service(world, ctx)
    config_import = _import(world, ctx, path)
    row = svc.create(config_import.id, svc.devices(config_import)[0].id, target)
    world.db.commit()
    _work(world.settings)
    world.db.refresh(row)
    assert row.status == "succeeded", row.error
    return row


def _actions(db: Session) -> list[str]:
    return [e.action for e in db.scalars(select(AuditEventRow).order_by(AuditEventRow.seq))]


def test_blocking_points_must_be_acknowledged_before_export(world: World) -> None:
    db = world.db
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = _service(world, auditor)
    config_import = _import(world, auditor)
    assert svc.can_run(config_import)
    row = svc.create(config_import.id, svc.devices(config_import)[0].id, "cisco")
    db.commit()
    job = db.get(JobRow, row.job_id)
    assert job is not None and job.kind == CONVERSION_JOB
    assert not svc.exportable(row)
    with pytest.raises(ValidationError, match="Aucun résultat"):
        svc.export(row.id)
    with pytest.raises(ValidationError, match="aucun point bloquant"):
        svc.acknowledge(row.id, "trop tôt")

    _work(world.settings)
    db.refresh(row)
    assert row.status == "succeeded", row.error
    result = svc.result(row)
    assert result.report.incomplete and row.summary == result.summary()
    assert not svc.exportable(row)
    with pytest.raises(ValidationError, match="Acquitter"):
        svc.export(row.id)
    # Le rapport, lui, reste accessible : il sert à décider.
    for report_format in ReportFormat:
        report = svc.report(row.id, report_format)
        assert report.filename == f"conversion-{row.id}.{report_format.value}" and report.content

    for reason in ("   ", "x" * 1001):
        with pytest.raises(ValidationError, match="motif"):
            svc.acknowledge(row.id, reason)
    svc.acknowledge(row.id, " Règles reprises à la main. ")
    db.commit()
    assert row.acknowledgement == "Règles reprises à la main."
    assert svc.acknowledged_by(row) == "auditeur"
    with pytest.raises(ValidationError, match="déjà"):
        svc.acknowledge(row.id, "encore")
    exported = svc.export(row.id)
    assert exported.content == row.output and exported.filename.startswith(f"conversion-{row.id}-")
    db.commit()

    events = {e.action: e for e in db.scalars(select(AuditEventRow))}
    for action in ("requested", "succeeded"):
        assert f"conversion.run.{action}" in events
    assert events["conversion.exported"].details["sha256"] == result.sha256
    assert events["conversion.report.exported"].actor == "auditeur"
    # Le journal est lu par des administrateurs sans accès aux configurations.
    acknowledged = events["conversion.acknowledged"].details
    assert acknowledged["blocking"] == result.summary()["blocking"]
    assert "reprises" not in str(acknowledged) and row.device_name not in str(acknowledged)

    ImportService(db, world.clock, auditor).delete(config_import.id)
    db.commit()
    assert db.scalar(select(ConversionRunRow.id).where(ConversionRunRow.id == row.id)) is None


def test_faithful_conversion_is_exported_directly(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    row = _converted(world, auditor, CLEAN, "paloalto")
    svc = _service(world, auditor)
    assert svc.exportable(row) and svc.export(row.id).content.startswith("<?xml")
    with pytest.raises(ValidationError, match="aucun point bloquant"):
        svc.acknowledge(row.id, "inutile")


def test_requests_are_validated(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = _service(world, auditor)
    config_import = _import(world, auditor)
    device = svc.devices(config_import)[0].id
    for target in ("checkpoint", "autre"):
        with pytest.raises(ValidationError, match="constructeur cible"):
            svc.create(config_import.id, device, target)
    with pytest.raises(ValidationError, match="introuvable"):
        svc.create(config_import.id, make_id("device", "x", "y"), "cisco")
    pending = ImportService(world.db, world.clock, auditor).create(
        world.tree["a"].id, "x.txt", (FIXTURES / CLEAN).read_bytes(), world.box
    )
    assert svc.devices(pending) == []
    with pytest.raises(ValidationError, match="analysé avec succès"):
        svc.create(pending.id, device, "cisco")


def test_permissions_follow_the_perimeter(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    row = _converted(world, auditor)
    reader = _service(world, world.user("lecteur", Role.READER))
    assert reader.get(row.id).id == row.id
    assert not reader.can_run(row.config_import)
    for attempt in (
        lambda: reader.create(row.import_id, row.device_id, "cisco"),
        lambda: reader.acknowledge(row.id, "non"),
        lambda: reader.export(row.id),
    ):
        with pytest.raises(PermissionDeniedError):
            attempt()
    stranger = _service(world, world.user("ailleurs", Role.AUDITOR, "b"))
    for hidden in (
        lambda: stranger.get(row.id),
        lambda: stranger.export(row.id),
        lambda: stranger.acknowledge(row.id, "non"),
        lambda: stranger.report(row.id, ReportFormat.JSON),
        lambda: stranger.list_for_import(row.import_id),
        lambda: stranger.create(row.import_id, row.device_id, "cisco"),
        lambda: stranger.get(999_999),
    ):
        with pytest.raises(NotFoundError):
            hidden()


def test_failures_are_results(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    db = world.db
    auditor = world.user("auditeur", Role.AUDITOR)
    svc = _service(world, auditor)
    config_import = _import(world, auditor)
    device = svc.devices(config_import)[0].id
    failed = svc.create(config_import.id, device, "cisco")
    config_import.document = None  # NIR purgé entre la demande et l'exécution
    db.commit()
    _work(world.settings)
    db.refresh(failed)
    assert failed.status == "failed" and "NIR" in (failed.error or "")
    assert not svc.exportable(failed) and "conversion.run.failed" in _actions(db)

    other = _import(world, auditor, CLEAN)
    gone = svc.create(other.id, svc.devices(other)[0].id, "cisco")
    db.commit()
    ImportService(db, world.clock, auditor).delete(other.id)
    db.commit()
    _work(world.settings)
    job = db.scalars(select(JobRow).where(JobRow.kind == CONVERSION_JOB)).all()[-1]
    assert job.state == "succeeded" and job.result == {"status": "skipped"}
    assert gone.id


# --- Interface web -------------------------------------------------------------------------------


def test_web_conversion_flow(client: TestClient, world: World, clock: FixedClock) -> None:
    db = world.db
    ctx = world.user("importeur", Role.AUDITOR)
    config_import = _import(world, ctx)
    make_user(db, "web", role=Role.AUDITOR, perimeter_id=world.tree["a"].id)
    db.commit()
    token = _web_login(client, clock, "web")
    page = client.get(f"/imports/{config_import.id}")
    assert "Lancer la conversion" in page.text and '<option value="cisco">' in page.text
    assert '<option value="checkpoint">' not in page.text

    device = _service(world, ctx).devices(config_import)[0].id
    url = f"/imports/{config_import.id}/conversions"
    form = {"csrf_token": token, "device_id": device, "target": "checkpoint"}
    refused = client.post(url, data=form)
    assert refused.status_code == 400 and "constructeur cible" in refused.text
    assert client.post(url, data={**form, "csrf_token": "faux"}).status_code == 403

    created = client.post(url, data={**form, "target": "cisco"})
    assert created.status_code == 303
    here = created.headers["location"]
    assert "Conversion en attente" in client.get(here).text
    _work(world.settings)
    db.expire_all()

    page = client.get(here)
    assert "Comparaison avant / après" in page.text and "peut ouvrir du trafic" in page.text
    assert "point(s) bloquant(s)" in page.text and f"{here}/export" not in page.text
    everything = client.get(f"{here}?rules=all")
    assert len(everything.text) > len(page.text)
    assert client.get(f"{here}?rules=x").status_code == 400
    assert client.get(f"{here}/export").status_code == 400

    ack = f"{here}/acknowledge"
    assert client.post(ack, data={"csrf_token": token, "reason": " "}).status_code == 400
    assert client.post(ack, data={"csrf_token": "faux", "reason": "ok"}).status_code == 403
    done = client.post(ack, data={"csrf_token": token, "reason": "<b>repris</b>"})
    assert done.status_code == 303 and "&lt;b&gt;repris&lt;/b&gt;" in client.get(here).text
    export = client.get(f"{here}/export")
    assert export.status_code == 200 and "attachment" in export.headers["content-disposition"]
    pdf = client.get(f"{here}/report?format=pdf")
    assert pdf.content.startswith(b"%PDF-")
    assert here in client.get(f"/imports/{config_import.id}").text


def test_web_reader_sees_the_comparison_only(
    client: TestClient, world: World, clock: FixedClock
) -> None:
    row = _converted(world, world.user("importeur", Role.AUDITOR))
    make_user(world.db, "lit", role=Role.READER, perimeter_id=world.tree["a"].id)
    world.db.commit()
    token = _web_login(client, clock, "lit")
    page = client.get(f"/conversions/{row.id}")
    assert page.status_code == 200 and "Acquitter les points bloquants" not in page.text
    assert "Lancer la conversion" not in client.get(f"/imports/{row.import_id}").text
    here = f"/conversions/{row.id}"
    assert client.get(f"{here}/export").status_code == 403
    form = {"csrf_token": token, "reason": "non"}
    assert client.post(f"{here}/acknowledge", data=form).status_code == 403


# --- API -----------------------------------------------------------------------------------------


def test_api_conversion_flow(client: TestClient, world: World, clock: FixedClock) -> None:
    config_import = _import(world, world.user("importeur", Role.AUDITOR))
    make_user(world.db, "api", role=Role.AUDITOR, perimeter_id=world.tree["a"].id)
    world.db.commit()
    token = _web_login(client, clock, "api")
    headers = {"X-CSRF-Token": token}
    base = f"/api/v1/imports/{config_import.id}"
    device = client.get(f"{base}/devices").json()[0]
    assert device["vendor"] == "checkpoint" and "checkpoint" not in device["targets"]

    body = {"device_id": device["id"], "target": "cisco"}
    assert client.post(f"{base}/conversions", json=body).status_code == 400
    bad = client.post(f"{base}/conversions", json=body, headers={"X-CSRF-Token": "faux"})
    assert bad.status_code == 403
    created = client.post(f"{base}/conversions", json=body, headers=headers)
    assert created.status_code == 202 and created.json()["status"] == "queued"
    here = f"/api/v1/conversions/{created.json()['id']}"
    assert client.get(here).json()["result"] is None
    _work(world.settings)
    world.db.expire_all()

    detail = client.get(here).json()
    assert detail["status"] == "succeeded" and detail["exportable"] is False
    assert ConversionResult.model_validate(detail["result"]).report.incomplete
    assert client.get(f"{here}/export").status_code == 400
    ack = client.post(f"{here}/acknowledge", json={"reason": "repris"}, headers=headers)
    assert ack.json()["exportable"] is True and ack.json()["acknowledged_by"] == "api"
    assert client.get(f"{here}/export").status_code == 200
    assert client.get(f"{here}/report").headers["content-type"].startswith("application/json")
    assert [c["id"] for c in client.get(f"{base}/conversions").json()] == [created.json()["id"]]


def test_api_requires_authentication_and_perimeter(
    client: TestClient, world: World, clock: FixedClock
) -> None:
    row = _converted(world, world.user("importeur", Role.AUDITOR))
    here = f"/api/v1/conversions/{row.id}"
    paths = (here, f"{here}/export", f"{here}/report", f"/api/v1/imports/{row.import_id}/devices")
    for path in paths:
        assert client.get(path).status_code in {303, 401}
    make_user(world.db, "loin", role=Role.AUDITOR, perimeter_id=world.tree["b"].id)
    world.db.commit()
    _web_login(client, clock, "loin")
    for path in paths:
        assert client.get(path).status_code == 404
