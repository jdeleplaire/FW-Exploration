"""Tests d'intégration des audits : service, tâche du worker, interface web et API."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.audit.result import AuditResult
from fwaudit.audit_runs.findings import weights
from fwaudit.audit_runs.service import AUDIT_JOB, AuditRunService
from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthContext
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.db.models import AuditEventRow, AuditRunRow, ConfigImportRow, JobRow, Project
from fwaudit.imports.service import ImportService
from fwaudit.reports.formats import ReportFormat, render_report

from .helpers import make_user
from .test_imports import _ctx, _web_login, _work

pytestmark = pytest.mark.integration
AUDIT_CASES = Path("tests/fixtures/synthetic/audit/audit_cases.xml").read_bytes()


@dataclass
class World:
    """Contexte d'un test : base, horloge, clé, paramètres et projets."""

    db: Session
    clock: FixedClock
    box: SecretBox
    settings: Settings
    projects: dict[str, Project]

    def user(self, name: str, role: Role, project: str | None = "a") -> AuthContext:
        """Crée un utilisateur connecté (rôle sur le projet ``project``)."""
        project_id = self.projects[project].id if project else None
        return _ctx(
            self.db, self.clock, self.box, self.settings, name, role=role, project_id=project_id
        )

    def imported(self, ctx: AuthContext, project: str = "a") -> ConfigImportRow:
        """Importe et analyse la fixture d'audit."""
        svc = ImportService(self.db, self.clock, ctx)
        row = svc.create(self.projects[project].id, "audit_cases.xml", AUDIT_CASES, self.box)
        self.db.commit()
        _work(self.settings)
        self.db.refresh(row)
        assert row.status == "succeeded", row.error
        return row

    def service(self, ctx: AuthContext) -> AuditRunService:
        """Service des audits pour ``ctx``."""
        return AuditRunService(self.db, self.clock, ctx, self.settings.rules_dir)


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def world(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> World:
    return World(db, clock, box, settings, projects)


def test_audit_pipeline_end_to_end(world: World) -> None:
    db = world.db
    auditor = world.user("auditeur", Role.AUDITOR)
    config_import = world.imported(auditor, "a")
    svc = world.service(auditor)
    assert svc.can_run(config_import)

    row = svc.create(config_import.id)
    db.commit()
    assert row.status == "queued"
    assert row.packs == {
        "requested": {
            "anssi": "2.1.0",
            "fwaudit": "1.0.0",
            "paloalto": "2.1.0",
        }
    }
    job = db.get(JobRow, row.job_id)
    assert job is not None and job.kind == AUDIT_JOB
    assert job.project_id == world.projects["a"].id
    with pytest.raises(ValidationError, match="Aucun résultat"):
        svc.result(row)

    _work(world.settings)
    db.refresh(row)
    assert row.status == "succeeded", row.error
    result = svc.result(row)
    expected = {"critical": 1, "high": 6, "medium": 7, "low": 6, "info": 0}
    assert row.summary == result.summary() == expected
    assert [r.id for r in svc.list_for_import(config_import.id)] == [row.id]

    for report_format in ReportFormat:
        data = svc.report(row.id, report_format, weights(world.settings))
        assert data.info.project == world.projects["a"].name and not data.info.working_copy
        assert render_report(data, report_format).content

    actions = [e.action for e in db.scalars(select(AuditEventRow).order_by(AuditEventRow.seq))]
    for action in ("audit.run.requested", "audit.run.succeeded", "audit.report.exported"):
        assert action in actions

    # Un audit disparaît avec son import (suppression en cascade dans la base).
    ImportService(db, world.clock, auditor).delete(config_import.id)
    db.commit()
    assert db.scalar(select(AuditRunRow.id).where(AuditRunRow.id == row.id)) is None


def test_audit_requests_are_validated(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    config_import = world.imported(auditor)
    svc = world.service(auditor)
    with pytest.raises(ValidationError, match="packs introuvables : cis"):
        svc.create(config_import.id, ["anssi", "cis"])
    with pytest.raises(ValidationError, match="Aucun pack"):
        svc.create(config_import.id, [])
    only = svc.create(config_import.id, ["paloalto", "paloalto"])
    assert only.packs == {"requested": {"paloalto": "2.1.0"}}

    imports = ImportService(world.db, world.clock, auditor)
    pending = imports.create(world.projects["a"].id, "x.xml", AUDIT_CASES, world.box)
    with pytest.raises(ValidationError, match="analysé avec succès"):
        svc.create(pending.id)
    with pytest.raises(NotFoundError):
        svc.create(999_999)
    with pytest.raises(NotFoundError):
        svc.get(999_999)


def test_audit_job_failures_are_results(world: World, tmp_path: Path) -> None:
    db = world.db
    auditor = world.user("auditeur", Role.AUDITOR)
    config_import = world.imported(auditor)
    svc = world.service(auditor)
    broken = svc.create(config_import.id, ["anssi"])
    db.commit()
    # Le pack devient invalide entre la demande et l'exécution.
    (tmp_path / "anssi").mkdir()
    (tmp_path / "anssi" / "pack.yaml").write_text(yaml.safe_dump({"id": "anssi"}), "utf-8")
    _work(world.settings.model_copy(update={"rules_dir": tmp_path}))
    db.refresh(broken)
    assert broken.status == "failed" and broken.error and "pack.yaml" in broken.error
    job = db.get(JobRow, broken.job_id)
    assert job is not None and job.state == "succeeded"

    # NIR disparu (cas défensif) : échec motivé.
    lost = svc.create(config_import.id)
    config_import.document = None
    db.commit()
    _work(world.settings)
    db.refresh(lost)
    assert lost.status == "failed" and lost.error == "l'import n'a plus de NIR"


def test_audit_of_a_deleted_import_is_skipped(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    config_import = world.imported(auditor)
    row = world.service(auditor).create(config_import.id)
    job_id = row.job_id
    ImportService(world.db, world.clock, auditor).delete(config_import.id)
    world.db.commit()
    _work(world.settings)
    job = world.db.get(JobRow, job_id)
    assert job is not None
    world.db.refresh(job)
    assert job.state == "succeeded" and job.result == {"status": "skipped"}


def test_audit_project_isolation_and_roles(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    config_import = world.imported(auditor, "a")
    row = world.service(auditor).create(config_import.id)
    world.db.commit()
    _work(world.settings)
    world.db.refresh(row)

    other = world.service(world.user("autre", Role.AUDITOR, "b"))
    for call in (
        lambda: other.get(row.id),
        lambda: other.create(config_import.id),
        lambda: other.list_for_import(config_import.id),
        lambda: other.report(row.id, ReportFormat.HTML, {}),
    ):
        with pytest.raises(NotFoundError):
            call()

    reader = world.service(world.user("lecteur", Role.READER))
    assert reader.get(row.id).id == row.id
    assert not reader.can_run(config_import)
    with pytest.raises(PermissionDeniedError):
        reader.create(config_import.id)
    assert reader.report(row.id, ReportFormat.CSV, {}).result.findings

    admin = world.service(world.user("admin", Role.ADMIN, None))
    assert admin.get(row.id).id == row.id


def test_web_audit_flow(client: TestClient, world: World) -> None:
    make_user(world.db, "auditeur", role=Role.AUDITOR, project_id=world.projects["a"].id)
    world.db.commit()
    csrf = _web_login(client, world.clock, "auditeur")
    files = {"file": ("audit_cases.xml", AUDIT_CASES, "application/xml")}
    form = {"project_id": str(world.projects["a"].id), "csrf_token": csrf}
    location = client.post("/imports", data=form, files=files).headers["location"]
    tab = f"{location}/analysis"
    assert "Lancer l&#39;analyse" not in client.get(tab).text  # fichier pas encore lu
    _work(world.settings)
    assert f'href="{tab}"' in client.get(location).text
    page = client.get(tab).text
    assert "Lancer l&#39;analyse" in page and 'value="anssi"' in page
    assert "n&#39;a pas encore été analysée" in page

    url = f"{location}/audits"
    assert client.post(url, data={"packs": ["anssi"], "csrf_token": "x"}).status_code == 403
    refused = client.post(url, data={"packs": ["inconnu"], "csrf_token": csrf})
    assert refused.status_code == 400 and "packs introuvables" in refused.text
    launched = client.post(url, data={"packs": ["anssi", "paloalto"], "csrf_token": csrf})
    assert launched.status_code == 303
    audit_location = launched.headers["location"]
    assert "Analyse en attente" in client.get(audit_location).text

    _work(world.settings)
    text = client.get(audit_location).text
    assert text.lower().count("<script") == 1 and '<script src="/static/htmx.min.js"' in text
    assert "Constats : 22 " in text and "ANSSI-FLT-001" in text
    assert "référence à vérifier" in text and "faits non analysés" in text
    assert f'href="{audit_location}/report?format=pdf"' in text
    assert "ANSSI-FLT-001" in client.get(tab).text

    report = f"{audit_location}/report"
    pdf = client.get(report, params={"format": "pdf"})
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    audit_id = audit_location.rsplit("/", 1)[1]
    assert pdf.headers["content-disposition"] == f'attachment; filename="audit-{audit_id}.pdf"'
    html = client.get(report, params={"format": "html"})
    assert html.headers["content-type"].startswith("text/html")
    assert "attachment" in html.headers["content-disposition"]
    assert client.get(report, params={"format": "odt"}).status_code == 400
    assert client.get("/audits/999999").status_code == 404


def test_api_audits(client: TestClient, world: World) -> None:
    make_user(world.db, "auditeur", role=Role.AUDITOR, project_id=world.projects["a"].id)
    world.db.commit()
    _web_login(client, world.clock, "auditeur")
    headers = {"X-CSRF-Token": client.get("/api/v1/me").json()["csrf_token"]}
    files = {"file": ("audit_cases.xml", AUDIT_CASES, "application/xml")}
    data = {"project_id": str(world.projects["a"].id)}
    import_id = client.post("/api/v1/imports", data=data, files=files, headers=headers).json()["id"]
    _work(world.settings)

    packs = client.get("/api/v1/audit-packs").json()
    assert [p["id"] for p in packs] == [
        "anssi",
        "fwaudit",
        "paloalto",
    ]
    url = f"/api/v1/imports/{import_id}/audits"
    assert client.post(url, json={}).status_code == 400  # en-tête CSRF absent
    assert client.post(url, json={"packs": ["x"], "extra": 1}, headers=headers).status_code == 400
    launched = client.post(url, json={"packs": ["paloalto"]}, headers=headers)
    assert launched.status_code == 202
    body = launched.json()
    assert body["status"] == "queued" and body["packs"] == {"paloalto": "2.1.0"}
    assert client.get(f"/api/v1/audits/{body['id']}").json()["result"] is None

    _work(world.settings)
    detail = client.get(f"/api/v1/audits/{body['id']}").json()
    assert detail["status"] == "succeeded"
    assert detail["summary"]["high"] == 1  # PAN-BP-004
    assert len(detail["result"]["findings"]) == 5  # PAN-BP-001 à 005
    assert [a["id"] for a in client.get(url).json()] == [body["id"]]
    report = client.get(f"/api/v1/audits/{body['id']}/report")
    assert AuditResult.model_validate_json(report.content).findings
    csv = client.get(f"/api/v1/audits/{body['id']}/report", params={"format": "csv"})
    assert csv.content.startswith(b"\xef\xbb\xbf")


def test_audits_require_authentication(client: TestClient) -> None:
    assert client.get("/audits/1").headers["location"] == "/login"
    assert client.get("/api/v1/audits/1").status_code == 401
    assert client.get("/api/v1/audit-packs").status_code == 401
