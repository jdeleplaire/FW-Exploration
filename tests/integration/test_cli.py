"""Tests de la CLI d'administration (base de test substituée, aucune écriture hors transaction)."""

from __future__ import annotations

import ssl
import stat
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.db import jobs
from fwaudit.db.models import ConfigImportRow, JobRow, Project, User

from .helpers import PASSWORD, http_server, self_signed

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def _wire(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: sessionmaker[Session],
    settings: Settings,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)


def test_generate_master_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    key = tmp_path / "master.key"
    assert cli.main(["generate-master-key", str(key)]) == 0
    assert stat.S_IMODE(key.stat().st_mode) == 0o400
    assert cli.main(["generate-master-key", str(key)]) == 1  # jamais d'écrasement
    assert "Erreur" in capsys.readouterr().err


def test_create_admin_and_verify(
    monkeypatch: pytest.MonkeyPatch, db: Session, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: next(answers))
    assert cli.main(["create-admin", "--username", "chef", "--display-name", "Chef"]) == 0
    assert db.scalars(select(User).where(User.username == "chef")).one()
    assert cli.main(["verify-audit-log"]) == 0
    assert "intègre" in capsys.readouterr().out


def test_create_admin_password_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter([PASSWORD, "différent"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: next(answers))
    assert cli.main(["create-admin", "--username", "chef2", "--display-name", "C"]) == 1


def test_verify_detects_broken_chain(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from fwaudit.core.audit_trail import ChainVerification  # noqa: PLC0415

    monkeypatch.setattr(
        cli.audit_log, "verify", lambda _s: ChainVerification(valid=False, checked=3, broken_at=4)
    )
    assert cli.main(["verify-audit-log"]) == 2
    assert "ROMPU" in capsys.readouterr().err


def test_migrate_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(cli, "upgrade", calls.append)
    assert cli.main(["migrate"]) == 0
    assert calls == [cli.load_settings().database_url]


def test_worker_once(
    monkeypatch: pytest.MonkeyPatch,
    db: Session,
    settings: Settings,
    clock: FixedClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from fwaudit.core.errors import ValidationError  # noqa: PLC0415

    keys = cli.worker_keys(bytes(range(32)))
    assert not cli.run_worker_once(settings, keys)

    def boom(_c: jobs.JobContext) -> dict[str, object]:
        raise ValidationError("échec")

    monkeypatch.setitem(cli.JOB_HANDLERS, "ok", lambda c: {"echo": c.params})
    monkeypatch.setitem(cli.JOB_HANDLERS, "ko", boom)

    def bug(_c: jobs.JobContext) -> dict[str, object]:
        raise RuntimeError("extrait du fichier importé")

    monkeypatch.setitem(cli.JOB_HANDLERS, "bug", bug)
    for kind in ("ok", "ko", "bug", "inconnu"):
        jobs.enqueue(db, clock, kind=kind, params={"k": kind})
    db.commit()
    while cli.run_worker_once(settings, keys):
        pass
    states = {j.kind: (j.state, j.error) for j in db.scalars(select(JobRow))}
    assert states["ok"] == ("succeeded", None)
    assert states["ko"] == ("failed", "échec")
    assert states["inconnu"][0] == "failed"
    assert states["bug"] == ("failed", cli.INTERNAL_ERROR)
    assert "extrait" not in caplog.text


def test_interrupted_import_fails_without_retry(
    db: Session, settings: Settings, clock: FixedClock, projects: dict[str, Project]
) -> None:
    now = clock.now()
    job = jobs.enqueue(db, clock, kind="config.import", params={})
    row = ConfigImportRow(
        project_id=projects["a"].id,
        filename="x.xml",
        sha256="0" * 64,
        size=1,
        original=b"x",
        status="queued",
        parser="paloalto.panos",
        job_id=job.id,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    jobs.claim(db, clock)
    db.commit()
    assert cli.fail_interrupted_jobs(settings) == 1
    db.refresh(row)
    db.refresh(job)
    assert (row.status, row.error, job.state) == ("failed", cli.INTERRUPTED, "failed")
    assert cli.fail_interrupted_jobs(settings) == 0


def test_serve_uses_tls_and_trusts_no_proxy(
    monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    import uvicorn  # noqa: PLC0415

    calls: dict[str, object] = {}
    monkeypatch.setattr(cli, "upgrade", lambda _url: None)
    tls = settings.model_copy(update={"tls_enabled": True})
    monkeypatch.setattr(cli, "load_settings", lambda: tls)
    monkeypatch.setattr(uvicorn, "run", lambda _app, **options: calls.update(options))
    assert cli.main(["serve", "--port", "9443"]) == 0
    assert calls["port"] == 9443
    assert calls["ssl_certfile"] == str(settings.tls_cert_file)
    assert calls["proxy_headers"] is False
    assert isinstance(calls["limit_concurrency"], int)


def test_healthcheck(monkeypatch: pytest.MonkeyPatch, settings: Settings, tmp_path: Path) -> None:
    cert = self_signed(tmp_path)
    tls = settings.model_copy(update={"tls_enabled": True, "tls_cert_file": cert})
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, tmp_path / "tls.key")
    with http_server(context) as port:
        monkeypatch.setattr(cli, "load_settings", lambda: tls)
        assert cli.main(["healthcheck", "--port", str(port)]) == 0
        monkeypatch.setattr(cli, "load_settings", lambda: settings)  # HTTP vers un port TLS
        assert cli.main(["healthcheck", "--port", str(port)]) == 1
    assert cli.main(["healthcheck", "--port", str(port)]) == 1  # serveur arrêté
