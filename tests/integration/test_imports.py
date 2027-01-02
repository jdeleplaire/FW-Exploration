"""Tests d'intégration du pipeline d'import : service, worker, interface web et API."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthContext, AuthService
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox, open_blob
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.db.models import AuditEventRow, ConfigImportRow, JobRow, Project
from fwaudit.imports.service import IMPORT_JOB, ImportService, blob_context
from fwaudit.model import from_json, nir_equivalent
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.paloalto import PanosParser

from .helpers import full_login, make_user

pytestmark = pytest.mark.integration
FIXTURES = Path("tests/fixtures/synthetic/parsers/paloalto")
MULTI = (FIXTURES / "multi_vsys.xml").read_bytes()
KEYS = cli.worker_keys(bytes(range(32)))


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


def _ctx(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, name: str, **binding: object
) -> AuthContext:
    make_user(db, name, **binding)  # type: ignore[arg-type]
    svc = AuthService(db, clock, box, settings)
    return full_login(svc, name, clock, box)[1]


def _work(settings: Settings) -> None:
    while cli.run_worker_once(settings, KEYS):
        pass


def test_import_pipeline_end_to_end(
    db: Session,
    clock: FixedClock,
    box: SecretBox,
    settings: Settings,
    projects: dict[str, Project],
) -> None:
    auditor = _ctx(
        db, clock, box, settings, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id
    )
    svc = ImportService(db, clock, auditor)
    assert [p.name for p in svc.importable_projects()] == ["Projet A"]
    row = svc.create(projects["a"].id, "../running-config.xml", MULTI, box)
    db.commit()
    assert (row.status, row.filename, row.parser) == (
        "queued",
        "running-config.xml",
        "paloalto.panos",
    )
    assert MULTI not in row.original
    assert open_blob(box, row.original, context=blob_context(row.sha256)) == MULTI
    job = db.get(JobRow, row.job_id)
    assert job is not None and job.kind == IMPORT_JOB and job.project_id == projects["a"].id

    _work(settings)
    db.refresh(row)
    assert row.status == "succeeded", row.error
    assert row.vendor == "paloalto" and row.parser_version
    assert row.stats is not None and row.stats["contexts"] >= 2
    # Le NIR stocké est identique à une analyse directe (même clé d'empreinte, même date).
    direct = PanosParser().parse(
        ParseRequest(MULTI, row.filename, row.created_at, KEYS.fingerprint_key)
    )
    assert nir_equivalent(svc.document(row), direct.document)

    nir = svc.export_nir(row.id)
    assert nir.filename == f"import-{row.id}.nir.json"
    assert nir_equivalent(from_json(nir.content), direct.document)
    native, _result = svc.export_native(row.id)
    assert native.filename.endswith(".xml")
    reparsed = PanosParser().parse(
        ParseRequest(native.content.encode(), "x.xml", row.created_at, KEYS.fingerprint_key)
    )
    assert nir_equivalent(reparsed.document, direct.document)

    actions = [e.action for e in db.scalars(select(AuditEventRow).order_by(AuditEventRow.seq))]
    for action in (
        "config.import.requested",
        "config.import.succeeded",
        "config.import.export_nir",
        "config.import.export_native",
    ):
        assert action in actions

    svc.delete(row.id)
    db.commit()
    assert db.get(ConfigImportRow, row.id) is None
    assert "config.import.deleted" in [e.action for e in db.scalars(select(AuditEventRow))]


def test_refused_file_is_a_result_not_a_retry(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> None:
    auditor = _ctx(
        db, clock, box, settings, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id
    )
    svc = ImportService(db, clock, auditor)
    broken = MULTI[: len(MULTI) // 2]  # détecté comme PAN-OS, mais tronqué
    row = svc.create(projects["a"].id, "tronque.xml", broken, box)
    db.commit()
    _work(settings)
    db.refresh(row)
    assert row.status == "failed" and row.error
    assert row.document is None
    job = db.get(JobRow, row.job_id)
    assert job is not None and job.state == "succeeded"
    with pytest.raises(ValidationError, match="Aucun NIR"):
        svc.export_nir(row.id)
    assert svc.report(row).issues == ()


def test_deleted_before_processing_is_skipped(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> None:
    auditor = _ctx(
        db, clock, box, settings, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id
    )
    svc = ImportService(db, clock, auditor)
    row = svc.create(projects["a"].id, "c.xml", MULTI, box)
    job_id = row.job_id
    svc.delete(row.id)
    db.commit()
    _work(settings)
    job = db.get(JobRow, job_id)
    assert job is not None and job.result == {"status": "skipped"}


def test_upload_validation(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> None:
    auditor = _ctx(
        db, clock, box, settings, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id
    )
    svc = ImportService(db, clock, auditor)
    with pytest.raises(ValidationError, match="non reconnu"):
        svc.create(projects["a"].id, "x.txt", b"hostname fw\n", box)
    with pytest.raises(ValidationError, match="vide"):
        svc.create(projects["a"].id, "x.xml", b"", box)
    with pytest.raises(NotFoundError):
        svc.create(999_999, "x.xml", MULTI, box)
    with pytest.raises(NotFoundError):
        svc.create(projects["b"].id, "x.xml", MULTI, box)


def test_project_isolation_and_roles(
    db: Session,
    clock: FixedClock,
    box: SecretBox,
    settings: Settings,
    projects: dict[str, Project],
) -> None:
    auditor = _ctx(
        db, clock, box, settings, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id
    )
    row = ImportService(db, clock, auditor).create(projects["a"].id, "c.xml", MULTI, box)
    db.commit()

    other = _ctx(db, clock, box, settings, "autre", role=Role.AUDITOR, project_id=projects["b"].id)
    other_svc = ImportService(db, clock, other)
    assert other_svc.list_visible(limit=10) == []
    with pytest.raises(NotFoundError):
        other_svc.get(row.id)

    reader = _ctx(
        db, clock, box, settings, "lecteur", role=Role.READER, project_id=projects["a"].id
    )
    reader_svc = ImportService(db, clock, reader)
    assert [r.id for r in reader_svc.list_visible(limit=10)] == [row.id]
    assert reader_svc.importable_projects() == []
    with pytest.raises(PermissionDeniedError):
        reader_svc.create(projects["a"].id, "c.xml", MULTI, box)
    with pytest.raises(PermissionDeniedError):
        reader_svc.export_nir(row.id)
    with pytest.raises(NotFoundError):
        reader_svc.delete(row.id)

    admin = _ctx(db, clock, box, settings, "admin", role=Role.ADMIN)
    admin_svc = ImportService(db, clock, admin)
    assert [r.id for r in admin_svc.list_visible(limit=10)] == [row.id]
    assert admin_svc.list_visible(limit=10, project_id=projects["b"].id) == []
    assert [p.name for p in admin_svc.importable_projects()] == ["Projet A", "Projet B"]
    with pytest.raises(NotFoundError):
        admin_svc.get(999_999)


# --- Interface web et API -------------------------------------------------------------------


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', html)
    assert match
    return match.group(1)


def _web_login(client: TestClient, clock: FixedClock, username: str) -> str:
    from .test_web import _login  # noqa: PLC0415 - réutilisation du parcours de connexion

    return _login(client, clock, username)


def test_web_upload_detail_exports_delete(
    client: TestClient,
    db: Session,
    clock: FixedClock,
    settings: Settings,
    projects: dict[str, Project],
) -> None:
    make_user(db, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id)
    db.commit()
    csrf = _web_login(client, clock, "auditeur")
    project_url = f"/projects/{projects['a'].id}"
    page = client.get(project_url)
    assert page.status_code == 200 and "Projet A" in page.text
    assert f'href="{project_url}"' in client.get("/").text
    assert "<script" not in page.text.lower()

    files = {"file": ("running-config.xml", MULTI, "application/xml")}
    form = {"project_id": str(projects["a"].id), "csrf_token": csrf}
    assert client.post("/imports", data={**form, "csrf_token": "x"}, files=files).status_code == 403
    response = client.post("/imports", data=form, files=files)
    assert response.status_code == 303
    location = response.headers["location"]
    import_id = int(location.rsplit("/", 1)[1])
    assert "en attente" in client.get(location).text

    _work(settings)
    detail = client.get(location).text
    assert "analysé" in detail and "Rapport d&#39;analyse" in detail
    nir = client.get(f"{location}/nir")
    assert nir.status_code == 200
    assert (
        nir.headers["content-disposition"] == f'attachment; filename="import-{import_id}.nir.json"'
    )
    native = client.get(f"{location}/export")
    assert native.status_code == 200 and native.text.startswith("<")
    assert "attachment" in native.headers["content-disposition"]

    bad = client.post(
        "/imports", data=form, files={"file": ("x.txt", b"hostname fw", "text/plain")}
    )
    assert bad.status_code == 400 and "non reconnu" in bad.text
    big = client.post("/imports", data=form, files={"file": ("g.xml", b"x" * (1024 * 1024 + 1))})
    assert big.status_code == 400 and "trop volumineux" in big.text

    deleted = client.post(f"{location}/delete", data={"csrf_token": csrf})
    assert deleted.status_code == 303 and deleted.headers["location"] == project_url
    assert client.get(location).status_code == 404


def test_api_imports(
    client: TestClient,
    db: Session,
    clock: FixedClock,
    settings: Settings,
    projects: dict[str, Project],
) -> None:
    make_user(db, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id)
    db.commit()
    _web_login(client, clock, "auditeur")
    token = client.get("/api/v1/me").json()["csrf_token"]
    files = {"file": ("running-config.xml", MULTI, "application/xml")}
    data = {"project_id": str(projects["a"].id)}
    assert client.post("/api/v1/imports", data=data, files=files).status_code == 400
    denied = client.post("/api/v1/imports", data=data, files=files, headers={"X-CSRF-Token": "x"})
    assert denied.status_code == 403
    created = client.post(
        "/api/v1/imports", data=data, files=files, headers={"X-CSRF-Token": token}
    )
    assert created.status_code == 202
    body = created.json()
    assert body["status"] == "queued" and body["project_id"] == projects["a"].id
    assert "original" not in body and "document" not in body

    _work(settings)
    listed = client.get("/api/v1/imports").json()
    assert [i["id"] for i in listed] == [body["id"]]
    detail = client.get(f"/api/v1/imports/{body['id']}").json()
    assert detail["status"] == "succeeded" and detail["issues"]
    assert client.get(f"/api/v1/imports/{body['id']}/nir").json()["nir_version"] == "1.2.0"
    assert client.get(f"/api/v1/imports/{body['id']}/export").status_code == 200
    assert client.delete(f"/api/v1/imports/{body['id']}").status_code == 400
    removed = client.delete(f"/api/v1/imports/{body['id']}", headers={"X-CSRF-Token": token})
    assert removed.status_code == 204
    assert client.get(f"/api/v1/imports/{body['id']}").status_code == 404


def test_imports_require_authentication(client: TestClient) -> None:
    assert client.get("/imports/1").headers["location"] == "/login"
    assert client.get("/api/v1/imports").status_code == 401


PANORAMA = Path("tests/fixtures/synthetic/parsers/panorama/panorama.xml").read_bytes()


def test_panorama_export_import_and_audit(
    client: TestClient,
    db: Session,
    clock: FixedClock,
    settings: Settings,
    projects: dict[str, Project],
) -> None:
    """Un export Panorama s'importe par le worker, puis s'audite pare-feu par pare-feu."""
    make_user(db, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id)
    db.commit()
    csrf = _web_login(client, clock, "auditeur")
    files = {"file": ("panorama.xml", PANORAMA, "application/xml")}
    form = {"project_id": str(projects["a"].id), "csrf_token": csrf}
    location = client.post("/imports", data=form, files=files).headers["location"]
    import_id = int(location.rsplit("/", 1)[1])
    _work(settings)
    row = db.get(ConfigImportRow, import_id)
    assert row is not None
    db.refresh(row)
    assert (row.status, row.parser) == ("succeeded", "paloalto.panorama"), row.error
    assert row.stats is not None and row.stats["devices"] == 3
    detail = client.get(location).text
    assert "Export natif indisponible" in detail
    assert f'href="/imports/{import_id}/export"' not in detail
    refused = client.get(f"{location}/export")
    assert refused.status_code == 400 and "Panorama" in refused.text

    audit = client.post(
        f"{location}/audits", data={"csrf_token": csrf, "packs": ["anssi", "paloalto"]}
    )
    assert audit.status_code == 303
    _work(settings)
    page = client.get(audit.headers["location"]).text
    assert "fw-site-a-01" in page and "panorama-lab" in page
