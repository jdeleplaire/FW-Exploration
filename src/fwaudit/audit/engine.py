"""Moteur d'audit : applique des packs de règles à un document NIR (domaine pur, sans base).

Pour chaque règle applicable au constructeur de l'équipement, les sujets de la nature visée sont
examinés ; chaque sujet qui vérifie la condition produit un constat. Une erreur d'évaluation
n'interrompt jamais l'audit : la règle est marquée en erreur dans le bilan et le rapport le dit.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import datetime

from fwaudit.audit.conditions import matches
from fwaudit.audit.facts import SubjectCollector, SubjectView
from fwaudit.audit.loader import RulePack
from fwaudit.audit.result import (
    AuditedDocument,
    AuditResult,
    Finding,
    PackInfo,
    RuleOutcome,
)
from fwaudit.audit.rules import AuditRule
from fwaudit.model.document import NirDocument

ENGINE_VERSION = "1.0.0"
MAX_MESSAGE = 400
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")


def applies_to(rule: AuditRule, vendor: str) -> bool:
    """Vrai si la règle concerne le constructeur ``vendor``."""
    return "any" in rule.vendors or vendor in rule.vendors


def render_message(rule: AuditRule, subject: SubjectView) -> str:
    """Texte du constat : ``{name}``, ``{context}``, ``{device}`` et ``{<fait>}`` remplacés.

    Seuls les faits textuels ou entiers sont substitués, en une seule passe (une valeur qui
    contient ``{device}`` n'est pas réinterprétée), et jamais par ``str.format`` sur un gabarit
    venant d'un pack (``{name.__class__}`` permettrait d'explorer des objets internes).
    """
    values: dict[str, str] = {
        key: str(value)
        for key, value in subject.facts.items()
        if isinstance(value, str | int) and not isinstance(value, bool)
    }
    values.update(name=subject.name, context=subject.context, device=subject.device)
    text = _PLACEHOLDER.sub(lambda m: values.get(m[1], m[0]), rule.message)
    return text[:MAX_MESSAGE]


def _finding(rule: AuditRule, pack: RulePack, subject: SubjectView) -> Finding:
    return Finding(
        rule_id=rule.id,
        pack_id=pack.manifest.id,
        title=rule.title,
        severity=rule.severity,
        referential=rule.referential,
        reference=rule.reference,
        reference_a_verifier=rule.reference_a_verifier,
        subject=rule.condition.subject,
        element_id=subject.element_id,
        element_name=subject.name,
        device=subject.device,
        context=subject.context,
        message=render_message(rule, subject),
        remediation=rule.remediation.for_vendor(subject.vendor),
    )


def evaluate_rule(
    rule: AuditRule, pack: RulePack, collector: SubjectCollector
) -> tuple[RuleOutcome, list[Finding]]:
    """Évalue une règle ; une exception devient une erreur de bilan."""
    vendors = {device.vendor.value for device in collector.document.devices}
    applicable = any(applies_to(rule, vendor) for vendor in vendors)
    findings: list[Finding] = []
    error: str | None = None
    if applicable:
        try:
            for subject in collector.subjects(rule.condition.subject):
                if applies_to(rule, subject.vendor) and matches(
                    rule.condition.match, subject.facts
                ):
                    findings.append(_finding(rule, pack, subject))
        except (ValueError, TypeError, KeyError) as exc:
            findings, error = [], f"{type(exc).__name__} : {exc}"[:500]
    outcome = RuleOutcome(
        rule_id=rule.id,
        pack_id=pack.manifest.id,
        title=rule.title,
        severity=rule.severity,
        applicable=applicable,
        reference_a_verifier=rule.reference_a_verifier,
        findings=len(findings),
        error=error,
    )
    return outcome, findings


def _audited(document: NirDocument) -> AuditedDocument:
    meta = document.meta
    return AuditedDocument(
        file_sha256=meta.file_sha256,
        parser=meta.parser,
        parser_version=meta.parser_version,
        vendor=meta.detected_vendor.value,
        imported_at=meta.imported_at,
        devices=tuple(d.name for d in document.devices),
    )


def evaluate(document: NirDocument, packs: Sequence[RulePack], *, now: datetime) -> AuditResult:
    """Audite ``document`` avec ``packs``.

    Args:
        document: document NIR validé.
        packs: packs de règles validés.
        now: date de l'évaluation (avec fuseau).

    Returns:
        Le résultat, constats triés par sévérité décroissante puis règle et élément.
    """
    collector = SubjectCollector(document)
    outcomes: list[RuleOutcome] = []
    findings: list[Finding] = []
    for pack in packs:
        for rule in pack.rules:
            outcome, found = evaluate_rule(rule, pack, collector)
            outcomes.append(outcome)
            findings.extend(found)
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.device, f.context, f.element_name))
    return AuditResult(
        engine_version=ENGINE_VERSION,
        evaluated_at=now,
        document=_audited(document),
        packs=tuple(
            PackInfo(
                id=p.manifest.id,
                title=p.manifest.title,
                version=p.manifest.version,
                referential=p.manifest.referential,
            )
            for p in packs
        ),
        outcomes=tuple(outcomes),
        findings=tuple(findings),
        notes=tuple(dict.fromkeys(collector.notes)),
    )
