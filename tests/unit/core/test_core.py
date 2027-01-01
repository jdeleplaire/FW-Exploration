"""Tests du module core : configuration, horloge, chiffrement, journalisation, journal d'audit."""

import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fwaudit.core import audit_trail
from fwaudit.core.clock import FixedClock, SystemClock
from fwaudit.core.config import Environment, load_settings
from fwaudit.core.crypto import SecretBox, generate_master_key, load_master_key
from fwaudit.core.errors import ConfigurationError, IntegrityError
from fwaudit.core.logging import JsonFormatter, configure_logging

# --- configuration -------------------------------------------------------------------------


def test_defaults_are_production_safe(tmp_path: Path) -> None:
    settings = load_settings({"FWAUDIT_CONFIG": str(tmp_path / "absent.toml")})
    assert settings.env is Environment.PRODUCTION
    assert settings.cookie_secure


def test_toml_then_env_override(tmp_path: Path) -> None:
    cfg = tmp_path / "f.toml"
    cfg.write_text('env = "development"\nmax_config_mb = 10\nlog_level = "debug"\n')
    settings = load_settings({"FWAUDIT_CONFIG": str(cfg), "FWAUDIT_MAX_CONFIG_MB": "20"})
    assert settings.env is Environment.DEVELOPMENT
    assert settings.max_config_mb == 20
    assert settings.log_level == "DEBUG"


@pytest.mark.parametrize(
    "env",
    [
        {"FWAUDIT_TLS_ENABLED": "false"},  # interdit en production
        {"FWAUDIT_LOG_LEVEL": "bavard"},
        {"FWAUDIT_COOKIE_SECURE": "false"},  # interdit en production
    ],
)
def test_invalid_settings(tmp_path: Path, env: dict[str, str]) -> None:
    with pytest.raises(ConfigurationError):
        load_settings({"FWAUDIT_CONFIG": str(tmp_path / "absent.toml"), **env})


def test_invalid_toml(tmp_path: Path) -> None:
    cfg = tmp_path / "f.toml"
    cfg.write_text("= cassé")
    with pytest.raises(ConfigurationError):
        load_settings({"FWAUDIT_CONFIG": str(cfg)})


# --- horloge -------------------------------------------------------------------------------


def test_clocks() -> None:
    assert SystemClock().now().tzinfo is not None
    clock = FixedClock(datetime(2026, 1, 1, tzinfo=UTC))
    clock.advance(60)
    assert clock.now() == datetime(2026, 1, 1, 0, 1, tzinfo=UTC)
    with pytest.raises(ValueError, match="fuseau"):
        FixedClock(datetime(2026, 1, 1))


# --- chiffrement ---------------------------------------------------------------------------


def test_secret_box_roundtrip_and_context_binding() -> None:
    box = SecretBox(bytes(range(32)))
    blob = box.encrypt(b"secret", context="totp:1")
    assert box.decrypt(blob, context="totp:1") == b"secret"
    with pytest.raises(IntegrityError):
        box.decrypt(blob, context="totp:2")
    with pytest.raises(IntegrityError):
        box.decrypt(blob[:-1] + bytes([blob[-1] ^ 1]), context="totp:1")
    with pytest.raises(IntegrityError):
        box.decrypt(b"\x02" + blob[1:], context="totp:1")
    with pytest.raises(ConfigurationError):
        SecretBox(b"court")


def test_master_key_file(tmp_path: Path) -> None:
    key_file = tmp_path / "master.key"
    key_file.write_text(generate_master_key())
    key_file.chmod(0o600)
    assert len(load_master_key(key_file)) == 32
    key_file.chmod(0o640)
    with pytest.raises(ConfigurationError, match="droits"):
        load_master_key(key_file)


@pytest.mark.parametrize("content", ["pas du base64 !", "YWJj"])
def test_master_key_invalid_content(tmp_path: Path, content: str) -> None:
    key_file = tmp_path / "master.key"
    key_file.write_text(content)
    key_file.chmod(0o400)
    with pytest.raises(ConfigurationError):
        load_master_key(key_file)


def test_master_key_missing(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        load_master_key(tmp_path / "absent")


# --- journalisation ------------------------------------------------------------------------


def test_json_formatter_includes_extras_and_exceptions() -> None:
    record = logging.makeLogRecord({"msg": "bonjour %s", "args": ("monde",), "levelname": "INFO"})
    record.request_id = "abc"
    payload = json.loads(JsonFormatter().format(record))
    assert payload["msg"] == "bonjour monde"
    assert payload["request_id"] == "abc"
    try:
        raise RuntimeError("boum")
    except RuntimeError:
        import sys  # noqa: PLC0415

        record.exc_info = sys.exc_info()
    assert "boum" in json.loads(JsonFormatter().format(record))["exc"]


def test_configure_logging() -> None:
    configure_logging("WARNING")
    root = logging.getLogger()
    assert root.level == logging.WARNING
    assert isinstance(root.handlers[0].formatter, JsonFormatter)


# --- journal d'audit (chaînage) --------------------------------------------------------------


def _chain(n: int) -> list[audit_trail.AuditRecord]:
    records: list[audit_trail.AuditRecord] = []
    prev = audit_trail.GENESIS_HASH
    start = datetime(2026, 1, 1, tzinfo=UTC)
    for seq in range(1, n + 1):
        fields = {
            "seq": seq,
            "ts": start + timedelta(minutes=seq),
            "actor": "alice",
            "action": "test.action",
            "target": f"user:{seq}",
            "details": {"n": seq},
        }
        digest = audit_trail.compute_hash(prev_hash=prev, **fields)  # type: ignore[arg-type]
        records.append(audit_trail.AuditRecord(prev_hash=prev, hash=digest, **fields))  # type: ignore[arg-type]
        prev = digest
    return records


def test_intact_chain() -> None:
    result = audit_trail.verify_chain(_chain(5))
    assert result.valid
    assert result.checked == 5


def test_tampered_chain_detected() -> None:
    records = _chain(5)
    r = records[2]
    records[2] = audit_trail.AuditRecord(
        r.seq, r.ts, "mallory", r.action, r.target, r.details, r.prev_hash, r.hash
    )
    result = audit_trail.verify_chain(records)
    assert not result.valid
    assert result.broken_at == 3


def test_deleted_record_detected() -> None:
    records = _chain(5)
    del records[1]
    assert audit_trail.verify_chain(records).broken_at == 3
