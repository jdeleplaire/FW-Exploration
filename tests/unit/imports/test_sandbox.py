"""Tests de l'analyse isolée : protocole JSON, revalidation, bornes et vrai sous-processus."""

from __future__ import annotations

import io
import json
import resource
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.imports import sandbox
from fwaudit.imports.sandbox import Limits, run_isolated
from fwaudit.parsers.base import ParseRequest

FIXTURE = Path("tests/fixtures/synthetic/parsers/paloalto/multi_vsys.xml")
PARSER = "paloalto.panos"
LIMITS = Limits(timeout_seconds=60, memory_mb=2048)


def _request(data: bytes) -> ParseRequest:
    return ParseRequest(data, "conf.xml", datetime(2026, 6, 1, tzinfo=UTC), bytes(range(32)))


def test_request_round_trip() -> None:
    request = _request(b"\x00\xffcontenu")
    parser, decoded = sandbox.decode_request(sandbox.encode_request(PARSER, request))
    assert parser == PARSER
    assert decoded == request


@pytest.mark.parametrize(
    "raw",
    [b"", b"[]", b"{}", b'{"data": "!!", "filename": "a", "imported_at": "x"}', b"\xff"],
)
def test_malformed_request_is_refused(raw: bytes) -> None:
    with pytest.raises(ValidationError, match="mal formée"):
        sandbox.decode_request(raw)


def test_analyse_success_and_refusals() -> None:
    ok = sandbox.analyse(sandbox.encode_request(PARSER, _request(FIXTURE.read_bytes())))
    assert ok["status"] == "ok"
    assert ok["document"]["meta"]["parser"] == PARSER
    refused = sandbox.analyse(sandbox.encode_request(PARSER, _request(b"<autre/>")))
    assert refused["status"] == "error"
    unknown = sandbox.analyse(sandbox.encode_request("inconnu", _request(b"x")))
    assert unknown == {"status": "error", "message": "parseur inconnu : inconnu"}


def test_internal_error_is_reported_without_detail(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_name: str) -> object:
        raise RuntimeError("extrait sensible du fichier")

    monkeypatch.setattr(sandbox, "get_parser", boom)
    response = sandbox.analyse(sandbox.encode_request(PARSER, _request(b"x")))
    assert response == {"status": "error", "message": sandbox.INTERNAL_ERROR}


def test_serve_writes_json() -> None:
    out = io.BytesIO()
    sandbox.serve(io.BytesIO(b"pas du json"), out)
    assert json.loads(out.getvalue())["status"] == "error"


def test_parse_response_revalidates() -> None:
    with pytest.raises(ValidationError, match="code -9"):
        sandbox.parse_response(b"", -9)
    with pytest.raises(ValidationError, match="code 1"):
        sandbox.parse_response(b"[1]", 1)
    with pytest.raises(ValidationError, match="refus"):
        sandbox.parse_response(b'{"status": "error", "message": "refus"}', 0)
    with pytest.raises(ValidationError, match="invalide"):
        sandbox.parse_response(b'{"status": "ok", "document": {"x": 1}, "report": {}}', 0)
    with pytest.raises(ValidationError, match="invalide"):
        sandbox.parse_response(b'{"status": "ok"}', 0)


def test_apply_limits_sets_every_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[int, tuple[int, int]] = {}

    def record(kind: int, value: tuple[int, int]) -> None:
        calls[kind] = value

    monkeypatch.setattr(resource, "setrlimit", record)
    sandbox.apply_limits(Limits(timeout_seconds=7, memory_mb=100))
    assert calls[resource.RLIMIT_CPU] == (7, 7)
    assert calls[resource.RLIMIT_AS] == (100 * sandbox.MIB, 100 * sandbox.MIB)
    assert calls[resource.RLIMIT_FSIZE] == (0, 0)
    assert calls[resource.RLIMIT_NPROC] == (0, 0)
    assert calls[resource.RLIMIT_NOFILE] == (sandbox.MAX_CHILD_FDS, sandbox.MAX_CHILD_FDS)
    assert calls[resource.RLIMIT_CORE] == (0, 0)


def test_command_is_isolated_and_fixed() -> None:
    cmd = sandbox.command(LIMITS)
    assert cmd[:4] == [sys.executable, "-I", "-m", sandbox.MODULE]
    assert cmd[4:] == ["60", "2048"]


def test_real_subprocess_parses_fixture() -> None:
    result = run_isolated(PARSER, _request(FIXTURE.read_bytes()), LIMITS)
    assert result.document.meta.parser == PARSER
    assert len(result.document.devices) == 1


def test_real_subprocess_refuses_hostile_file() -> None:
    hostile = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><racine>&a;</racine>'
    with pytest.raises(ValidationError, match="DOCTYPE"):
        run_isolated(PARSER, _request(hostile), LIMITS)


def test_real_subprocess_memory_bound() -> None:
    # 40 Mo d'entrée pour 64 Mio de mémoire virtuelle : l'enfant ne peut pas aller au bout.
    big = b"<racine>" + b"<a>x</a>" * 5_000_000 + b"</racine>"
    with pytest.raises(ValidationError, match="ressources dépassées"):
        run_isolated(PARSER, _request(big), Limits(60, 64))


def test_timeout_kills_child(monkeypatch: pytest.MonkeyPatch) -> None:
    slow = [sys.executable, "-I", "-c", "import time; time.sleep(30)"]
    monkeypatch.setattr(sandbox, "command", lambda _limits: slow)
    with pytest.raises(ValidationError, match="délai de 1 s"):
        run_isolated(PARSER, _request(b"x"), Limits(timeout_seconds=1, memory_mb=256))
