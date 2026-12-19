"""Test de la fabrique d'application de production."""

from pathlib import Path

import pytest
from fastapi import FastAPI

from fwaudit.core.crypto import generate_master_key
from fwaudit.web.main import build_app


def test_build_app_reads_config_and_master_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "master.key"
    key.write_text(generate_master_key())
    key.chmod(0o400)
    monkeypatch.setenv("FWAUDIT_CONFIG", str(tmp_path / "absent.toml"))
    monkeypatch.setenv("FWAUDIT_MASTER_KEY_FILE", str(key))
    monkeypatch.setenv("FWAUDIT_DATABASE_URL", "postgresql+psycopg://fwaudit@127.0.0.1:1/fwaudit")
    assert isinstance(build_app(), FastAPI)  # le moteur est paresseux : aucune connexion
