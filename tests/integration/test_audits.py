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
from fwaudit.audit_runs.service import AUDIT_JOB, AuditRunService
from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthContext
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.db.models import AuditEventRow, AuditRunRow, ConfigImportRow, JobRow, Perimeter
from fwaudit.imports.service import ImportService
from fwaudit.reports.formats import ReportFormat

from .helpers import make_user
from .test_imports import _ctx, _web_login, _work

pytestmark = pytest.mark.integration
AUDIT_CASES = Path("tests/fixtures/synthetic/audit/audit_cases.xml").read_bytes()


@dataclass
class World:
    """Contexte d'un test : base, horloge, clé, paramètres et périmètres."""

    db: Session
    clock: FixedClock
    box: SecretBox
    settings: Settings
    tree: dict[str, Perimeter]

    def user(self, name: str, role: Role, perimeter: str | None = "a") -> AuthContext:
        """Crée un utilisateur connecté (rôle sur le périmètre ``perimeter``)."""
        perimeter_id = self.tree[perimeter].id if perimeter else None
        return _ctx(
            self.db, self.clock, self.box, self.settings, name, role=role, perimeter_id=perimeter_id
        )

    def imported(self, ctx: AuthContext, perimeter: str = "a") -> ConfigImportRow:
        """Importe et analyse la fixture d'audit."""
        svc = ImportService(self.db, self.clock, ctx)
        row = svc.create(self.tree[perimeter].id, "audit_cases.xml", AUDIT_CASES, self.box)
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
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, tree: dict[str, Perimeter]
) -> World:
    return World(db, clock, box, settings, tree)


def test_audit_pipeline_end_to_end(world: World) -> None:
    db = world.db
    auditor = world.user("auditeur", Role.AUDITOR)
    config_import = world.imported(auditor, "a_site")
    svc = world.service(auditor)
    assert svc.can_run(config_import)

    row = svc.create(config_import.id)
    db.commit()
    assert row.status == "queued"
    assert row.packs == {
        "requested": {
            "anssi": "1.0.0",
            "checkpoint": "1.0.0",
            "cisco": "1.0.0",
            "fortinet": "1.0.0",
            "juniper": "1.0.0",
            "paloalto": "1.0.0",
        }
    }
    job = db.get(JobRow, row.job_id)
    assert job is not None and job.kind == AUDIT_JOB
    assert job.perimeter_id == world.tree["a_site"].id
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
        report = svc.report(row.id, report_format)
        assert report.filename == f"audit-{row.id}.{report_format.value}"
        assert report.content
    pdf = svc.report(row.id, ReportFormat.PDF)
    assert pdf.content.startswith(b"%PDF-") and pdf.media_type == "application/pdf"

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
    assert only.packs == {"requested": {"paloalto": "1.0.0"}}

    imports = ImportService(world.db, world.clock, auditor)
    pending = imports.create(world.tree["a"].id, "x.xml", AUDIT_CASES, world.box)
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

    # NIR disparu (cas défensif) : échec motivé, sans nouvel essai.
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


def test_audit_perimeter_isolation_and_roles(world: World) -> None:
    auditor = world.user("auditeur", Role.AUDITOR)
    config_import = world.imported(auditor, "a_site")
    row = world.service(auditor).create(config_import.id)
    world.db.commit()
    _work(world.settings)
    world.db.refresh(row)

    other = world.service(world.user("autre", Role.AUDITOR, "b"))
    for call in (
        lambda: other.get(row.id),
        lambda: other.create(config_import.id),
        lambda: other.list_for_import(config_import.id),
        lambda: other.report(row.id, ReportFormat.HTML),
    ):
        with pytest.raises(NotFoundError):
            call()

    reader = world.service(world.user("lecteur", Role.READER))
    assert reader.get(row.id).id == row.id
    assert not reader.can_run(config_import)
    with pytest.raises(PermissionDeniedError):
        reader.create(config_import.id)
    with pytest.raises(PermissionDeniedError):
        reader.report(row.id, ReportFormat.PDF)

    analyst = world.service(world.user("analyste", Role.ANALYST))
    assert analyst.report(row.id, ReportFormat.CSV).content
    with pytest.raises(PermissionDeniedError):
        analyst.create(config_import.id)

    admin = world.service(world.user("admin", Role.ADMIN, None))
    with pytest.raises(NotFoundError):
        admin.get(row.id)


def test_web_audit_flow(client: TestClient, world: World) -> None:
    make_user(world.db, "auditeur", role=Role.AUDITOR, perimeter_id=world.tree["a"].id)
    world.db.commit()
    csrf = _web_login(client, world.clock, "auditeur")
    files = {"file": ("audit_cases.xml", AUDIT_CASES, "application/xml")}
    form = {"perimeter_id": str(world.tree["a"].id), "csrf_token": csrf}
    location = client.post("/imports", data=form, files=files).headers["location"]
    assert "Lancer l&#39;audit" not in client.get(location).text  # pas encore analysé
    _work(world.settings)
    page = client.get(location).text
    assert "Lancer l&#39;audit" in page and 'value="anssi"' in page
    assert "Aucun audit pour cet import." in page

    url = f"{location}/audits"
    assert client.post(url, data={"packs": ["anssi"], "csrf_token": "x"}).status_code == 403
    refused = client.post(url, data={"packs": ["inconnu"], "csrf_token": csrf})
    assert refused.status_code == 400 and "packs introuvables" in refused.text
    launched = client.post(url, data={"packs": ["anssi", "paloalto"], "csrf_token": csrf})
    assert launched.status_code == 303
    audit_location = launched.headers["location"]
    assert "Audit en attente" in client.get(audit_location).text

    _work(world.settings)
    text = client.get(audit_location).text
    assert "<script" not in text.lower()
    assert "Constats (20)" in text and "ANSSI-FLT-001" in text
    assert "Références à vérifier" in text and "faits non analysés" in text
    assert f'href="{audit_location}/report?format=pdf"' in text
    assert "terminé" in client.get(location).text

    report = f"{audit_location}/report"
    pdf = client.get(report, params={"format": "pdf"})
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    audit_id = audit_location.rsplit("/", 1)[1]
    assert pdf.headers["content-disposition"] == f'attachment; filename="audit-{audit_id}.pdf"'
    html = client.get(report, params={"format": "html"})
    assert html.headers["content-type"].startswith("text/html")
    assert "attachment" in html.headers["content-disposition"]
    assert client.get(report, params={"format": "docx"}).status_code == 400
    assert client.get("/audits/999999").status_code == 404


def test_api_audits(client: TestClient, world: World) -> None:
    make_user(world.db, "auditeur", role=Role.AUDITOR, perimeter_id=world.tree["a"].id)
    world.db.commit()
    _web_login(client, world.clock, "auditeur")
    headers = {"X-CSRF-Token": client.get("/api/v1/me").json()["csrf_token"]}
    files = {"file": ("audit_cases.xml", AUDIT_CASES, "application/xml")}
    data = {"perimeter_id": str(world.tree["a"].id)}
    import_id = client.post("/api/v1/imports", data=data, files=files, headers=headers).json()["id"]
    _work(world.settings)

    packs = client.get("/api/v1/audit-packs").json()
    assert [p["id"] for p in packs] == [
        "anssi",
        "checkpoint",
        "cisco",
        "fortinet",
        "juniper",
        "paloalto",
    ]
    url = f"/api/v1/imports/{import_id}/audits"
    assert client.post(url, json={}).status_code == 400  # en-tête CSRF absent
    assert client.post(url, json={"packs": ["x"], "extra": 1}, headers=headers).status_code == 400
    launched = client.post(url, json={"packs": ["paloalto"]}, headers=headers)
    assert launched.status_code == 202
    body = launched.json()
    assert body["status"] == "queued" and body["packs"] == {"paloalto": "1.0.0"}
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
