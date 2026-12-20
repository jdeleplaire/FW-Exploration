"""Tests de la CLI d'administration (base de test substituée, aucune écriture hors transaction)."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.cli import main as cli
from fwaudit.core.config import Settings
from fwaudit.db import jobs
from fwaudit.db.models import JobRow, User

from .helpers import PASSWORD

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
    monkeypatch: pytest.MonkeyPatch, db: Session, settings: Settings, clock: object
) -> None:
    from fwaudit.core.errors import ValidationError  # noqa: PLC0415

    keys = cli.worker_keys(bytes(range(32)))
    assert not cli.run_worker_once(settings, "w", keys)

    def boom(_c: jobs.JobContext) -> dict[str, object]:
        raise ValidationError("échec")

    monkeypatch.setitem(cli.JOB_HANDLERS, "ok", lambda c: {"echo": c.params})
    monkeypatch.setitem(cli.JOB_HANDLERS, "ko", boom)
    for kind in ("ok", "ko", "inconnu"):
        jobs.enqueue(db, clock, kind=kind, params={"k": kind})  # type: ignore[arg-type]
    db.commit()
    while cli.run_worker_once(settings, "w", keys):
        pass
    states = {j.kind: (j.state, j.error) for j in db.scalars(select(JobRow))}
    assert states["ok"] == ("succeeded", None)
    assert states["ko"][0] == "queued" and states["ko"][1] == "échec"
    assert states["inconnu"][0] == "queued"
