"""Sauvegarde et restauration sur une vraie base, en dehors de la base partagée des tests."""

from __future__ import annotations

import io
import sqlite3
import stat
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from fwaudit.cli import main as cli
from fwaudit.core.clock import SystemClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import generate_master_key, load_master_key
from fwaudit.core.errors import ConfigurationError, IntegrityError, ValidationError
from fwaudit.db import audit_log, backup, jobs
from fwaudit.db.engine import transaction
from fwaudit.db.migrate import is_current, upgrade
from fwaudit.db.models import AuditEventRow, JobRow, SessionRow

from .helpers import make_user

pytestmark = pytest.mark.integration
NOW = datetime(2027, 1, 1, 12, tzinfo=UTC)


@pytest.fixture
def config(tmp_path: Path, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Installation propre : base au schéma courant, clé maîtresse, répertoire de sauvegarde."""
    (tmp_path / "data").mkdir()
    (tmp_path / "sauvegardes").mkdir()
    key = tmp_path / "master.key"
    key.write_text(generate_master_key())
    key.chmod(0o400)
    found = settings.model_copy(update={"data_dir": tmp_path / "data", "master_key_file": key})
    upgrade(found.database_url)
    monkeypatch.setattr(cli, "load_settings", lambda: found)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    return found


def add_job(config: Settings, kind: str) -> None:
    with transaction(cli.session_factory_for(config)) as session:
        jobs.enqueue(session, SystemClock(), kind=kind, params={})


def kinds(config: Settings) -> set[str]:
    with transaction(cli.session_factory_for(config)) as session:
        return set(session.scalars(select(JobRow.kind)))


def stop(config: Settings) -> None:
    """Ferme les connexions de l'application, comme l'arrêt des conteneurs."""
    cli.session_factory_for(config).kw["bind"].dispose()


def saved(config: Settings) -> Path:
    directory = config.data_dir.parent / "sauvegardes"
    assert cli.main(["backup", str(directory)]) == 0
    return max(directory.glob("*.fwbackup"))


def test_backup_then_restore(config: Settings, capsys: pytest.CaptureFixture[str]) -> None:
    add_job(config, "avant")
    with transaction(cli.session_factory_for(config)) as session:
        user = make_user(session, "admin")
        session.add(
            SessionRow(
                token_hash="0" * 64,
                user_id=user.id,
                created_at=NOW,
                last_seen_at=NOW,
                expires_at=NOW + timedelta(hours=1),
            )
        )
    path = saved(config)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    content = path.read_bytes()
    assert content.startswith(backup.MAGIC)
    assert b"SQLite format" not in content and b"avant" not in content
    assert cli.main(["restore", "--check", str(path)]) == 0

    add_job(config, "apres")
    # Services en marche : refus, et la base n'est pas touchée.
    assert cli.main(["restore", str(path)]) == 1
    assert "arrêter les services" in capsys.readouterr().err
    assert kinds(config) == {"avant", "apres"}

    stop(config)
    assert cli.main(["restore", str(path)]) == 0
    assert "Ancienne base conservée" in capsys.readouterr().out
    assert kinds(config) == {"avant"} and is_current(config.database_url)
    with transaction(cli.session_factory_for(config)) as session:
        assert audit_log.verify(session).valid
        assert session.scalars(select(SessionRow)).all() == []
        assert "backup.restored" in set(session.scalars(select(AuditEventRow.action)))
    names = {p.name.removesuffix("-wal").removesuffix("-shm") for p in config.data_dir.iterdir()}
    assert names == {"fwaudit.db", "fwaudit.db.avant-restauration"}


def test_restore_on_a_new_machine(config: Settings) -> None:
    add_job(config, "avant")
    path = saved(config)
    stop(config)
    config.database_path.unlink()
    for suffix in ("-wal", "-shm"):
        config.database_path.with_name("fwaudit.db" + suffix).unlink(missing_ok=True)
    assert cli.main(["restore", str(path)]) == 0
    assert kinds(config) == {"avant"}


def test_damaged_or_foreign_files_are_refused(config: Settings, tmp_path: Path) -> None:
    path = saved(config)
    stop(config)
    before = config.database_path.read_bytes()
    content = path.read_bytes()
    altered = content[:-1] + bytes([content[-1] ^ 1])
    for name, wrong in (
        ("altere", altered),
        ("tronque", content[:-20]),
        ("vide", backup.MAGIC),
        ("etranger", b"<config/>"),
    ):
        bad = tmp_path / name
        bad.write_bytes(wrong)
        assert cli.main(["restore", str(bad)]) == 1, name
    other = tmp_path / "autre.key"
    other.write_text(generate_master_key())
    other.chmod(0o400)
    with (
        pytest.raises(IntegrityError, match="clé maîtresse différente"),
        backup.opened(path, config.data_dir, load_master_key(other)),
    ):
        pass
    assert cli.main(["restore", str(tmp_path / "absent")]) == 1
    assert config.database_path.read_bytes() == before
    assert not list(config.data_dir.glob("*.tmp*"))


@pytest.mark.parametrize("size", [0, 1, 10, 20, 25])
def test_blocks(size: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """Toute taille se relit ; un bloc entier retiré, déplacé ou ajouté est refusé."""
    monkeypatch.setattr(backup, "CHUNK", 10)
    key, plain = bytes(32), bytes(range(size))
    sealed = io.BytesIO()
    backup.encrypt(io.BytesIO(plain), sealed, key)
    out = io.BytesIO()
    backup.decrypt(io.BytesIO(sealed.getvalue()), out, key)
    assert out.getvalue() == plain
    start = len(backup.MAGIC) + backup.SALT_BYTES
    head, body = sealed.getvalue()[:start], sealed.getvalue()[start:]
    step = 10 + backup.TAG_BYTES
    parts = [body[i : i + step] for i in range(0, len(body), step)]
    variants = [[*parts, parts[-1]]]
    if len(parts) > 1:
        variants += [parts[:-1], parts[::-1]]
    for variant in variants:
        with pytest.raises(IntegrityError):
            backup.decrypt(io.BytesIO(head + b"".join(variant)), io.BytesIO(), key)


def _sealed(config: Settings, tmp_path: Path, content: bytes) -> Path:
    path = tmp_path / "x.fwbackup"
    with path.open("wb") as target:
        backup.encrypt(io.BytesIO(content), target, load_master_key(config.master_key_file))
    return path


def test_broken_database_is_refused(
    config: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["restore", str(_sealed(config, tmp_path, b"pas une base" * 100))]) == 1
    assert "endommagée" in capsys.readouterr().err
    stop(config)
    backup.release(config.database_path)
    content = bytearray(config.database_path.read_bytes())
    content[8 * 4096 : 12 * 4096] = bytes(4 * 4096)
    assert cli.main(["restore", str(_sealed(config, tmp_path, bytes(content)))]) == 1
    assert "endommagée" in capsys.readouterr().err


def test_newer_schema_is_refused(config: Settings, capsys: pytest.CaptureFixture[str]) -> None:
    with closing(sqlite3.connect(config.database_path)) as database, database:
        database.execute("UPDATE alembic_version SET version_num = '9999'")
    with pytest.raises(ConfigurationError, match="version plus récente"):
        upgrade(config.database_url)
    assert cli.main(["backup", str(config.data_dir.parent / "sauvegardes")]) == 1
    assert "version plus récente" in capsys.readouterr().err
    assert not list((config.data_dir.parent / "sauvegardes").iterdir())


def test_older_schema_is_upgraded(config: Settings, tmp_path: Path) -> None:
    """Retour d'une sauvegarde faite avant une mise à jour."""
    old = tmp_path / "ancienne.db"
    upgrade(f"sqlite:///{old}", "0004")
    backup.release(old)
    path = _sealed(config, tmp_path, old.read_bytes())
    stop(config)
    assert cli.main(["restore", str(path)]) == 0
    assert is_current(config.database_url)


def test_broken_journal_is_reported(config: Settings, capsys: pytest.CaptureFixture[str]) -> None:
    for kind in ("a", "b"):
        with transaction(cli.session_factory_for(config)) as session:
            audit_log.append_event(session, SystemClock(), actor="x", action=kind)
    with closing(sqlite3.connect(config.database_path)) as database, database:
        database.execute("DROP TRIGGER IF EXISTS audit_events_no_update")
        database.execute("UPDATE audit_events SET actor = 'y' WHERE seq = 1")
    path = saved(config)
    stop(config)
    assert cli.main(["restore", str(path)]) == 2
    assert "ROMPU" in capsys.readouterr().err


def test_missing_database(config: Settings, tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="base absente"):
        backup.create(tmp_path / "rien.db", tmp_path, bytes(32), NOW)
