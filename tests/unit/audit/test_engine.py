"""Tests du moteur d'audit : applicabilité, messages, erreurs, tri et sérialisation."""

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from fwaudit.audit import engine
from fwaudit.audit.engine import ENGINE_VERSION, MAX_MESSAGE, applies_to, evaluate, render_message
from fwaudit.audit.facts import SubjectView
from fwaudit.audit.loader import RulePack, load_pack
from fwaudit.audit.result import AuditResult
from fwaudit.audit.rules import AuditRule, Severity, Subject
from fwaudit.model.document import NirDocument

from .conftest import NOW, rule_data, write_pack


def subject(**facts: Any) -> SubjectView:
    return SubjectView(Subject.SECURITY_RULE, "id", "r1", "fw", "vsys1", "paloalto", facts)


def pack_of(tmp_path: Path, *rules: dict[str, Any]) -> RulePack:
    return load_pack(write_pack(tmp_path, {f"r{i}.yaml": r for i, r in enumerate(rules)}))


def test_applies_to() -> None:
    assert applies_to(AuditRule.model_validate(rule_data()), "cisco")
    specific = AuditRule.model_validate(rule_data(vendors=["paloalto"]))
    assert applies_to(specific, "paloalto")
    assert not applies_to(specific, "fortinet")


def test_render_message() -> None:
    rule = AuditRule.model_validate(
        rule_data(message="{name}/{context}/{device} par {shadowed_by} n°{position} {enabled} {x}")
    )
    text = render_message(rule, subject(shadowed_by="r0", position=3, enabled=True))
    # Les booléens et les faits inconnus ne sont pas substitués.
    assert text == "r1/vsys1/fw par r0 n°3 {enabled} {x}"


def test_render_message_is_single_pass_and_bounded() -> None:
    rule = AuditRule.model_validate(rule_data(message="{shadowed_by} {name.__class__}"))
    assert render_message(rule, subject(shadowed_by="{device}")) == "{device} {name.__class__}"
    long_rule = AuditRule.model_validate(rule_data(message="{shadowed_by}"))
    assert len(render_message(long_rule, subject(shadowed_by="x" * 1000))) == MAX_MESSAGE


def test_rules_for_other_vendors_are_not_applicable(
    tmp_path: Path, audit_cases: NirDocument
) -> None:
    pack = pack_of(tmp_path, rule_data())
    rule = pack.rules[0].model_copy(update={"vendors": ("autre",)})
    result = evaluate(audit_cases, [dataclasses.replace(pack, rules=(rule,))], now=NOW)
    assert result.findings == ()
    assert result.outcomes[0].applicable is False
    assert result.outcomes[0].findings == 0


def test_evaluation_errors_are_captured(
    tmp_path: Path, audit_cases: NirDocument, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*_args: object) -> bool:
        raise ValueError("boum")

    pack = pack_of(tmp_path, rule_data())
    monkeypatch.setattr(engine, "matches", explode)
    result = evaluate(audit_cases, [pack], now=NOW)
    assert result.outcomes[0].error == "ValueError : boum"
    assert result.findings == ()


def test_evaluate_builds_a_complete_result(tmp_path: Path, audit_cases: NirDocument) -> None:
    pack = pack_of(
        tmp_path,
        rule_data(),
        rule_data(
            id="ANSSI-TST-002",
            severity="critical",
            message="{name} : tout est ouvert",
            condition={
                "subject": "security_rule",
                "match": {"fact": "application_is_any", "is": True},
            },
        ),
    )
    result = evaluate(audit_cases, [pack], now=NOW)
    assert result.engine_version == ENGINE_VERSION
    assert result.evaluated_at == NOW
    assert result.document.vendor == "paloalto"
    assert result.document.devices == ("fw-audit-lab",)
    assert [p.id for p in result.packs] == ["anssi"]
    assert [(f.rule_id, f.element_name) for f in result.findings] == [
        ("ANSSI-TST-002", "tout-ouvert"),
        ("ANSSI-TST-001", "ancienne-regle"),
    ]
    finding = result.findings[0]
    assert finding.message == "tout-ouvert : tout est ouvert"
    assert finding.remediation == "Corriger sur PAN-OS."
    assert finding.severity is Severity.CRITICAL
    assert result.summary() == {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
    assert list(result.summary()) == ["critical", "high", "medium", "low", "info"]
    # Aucune règle n'examine l'administration : pas de remarque de couverture à son sujet.
    assert result.notes == ()


def test_result_round_trips_through_json(packs: list[RulePack], audit_cases: NirDocument) -> None:
    result = evaluate(audit_cases, packs, now=NOW)
    assert result.notes == ("paloalto.panos : faits non analysés (aaa_count, syslog_count)",)
    assert AuditResult.model_validate_json(result.model_dump_json()) == result
