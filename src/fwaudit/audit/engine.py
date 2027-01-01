"""Moteur d'audit : applique des packs de règles à un document NIR (domaine pur, sans base).

Chaque règle examine les éléments de la nature visée. Un élément est « non applicable » s'il ne
remplit pas la condition d'application, « non conforme » s'il vérifie la condition du contrôle,
« conforme » s'il ne la vérifie pas, « indéterminé » si un fait inconnu empêche de conclure. Une
erreur d'évaluation n'interrompt jamais l'audit : le contrôle est indéterminé et son bilan le dit.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from datetime import datetime

from fwaudit.audit.conditions import matches
from fwaudit.audit.evidence import evidence
from fwaudit.audit.facts import SubjectCollector, SubjectView
from fwaudit.audit.loader import RulePack
from fwaudit.audit.result import (
    AuditedDocument,
    AuditResult,
    Control,
    Finding,
    PackInfo,
    Status,
)
from fwaudit.audit.rules import AuditRule, RuleCondition
from fwaudit.model.document import NirDocument

ENGINE_VERSION = "2.0.0"
MAX_MESSAGE = 400
UNDETERMINED_PREFIX = "À vérifier : "
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
_FINDING_ORDER = (Status.NON_COMPLIANT, Status.UNDETERMINED)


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


def status_of(condition: RuleCondition, subject: SubjectView) -> Status:
    """Résultat d'un contrôle pour un élément.

    Une condition non vérifiée l'emporte sur un doute : l'élément est conforme même si l'on ignore
    s'il était concerné.
    """
    concerned = True if condition.when is None else matches(condition.when, subject.facts)
    if concerned is False:
        return Status.NOT_APPLICABLE
    matched = matches(condition.match, subject.facts)
    if matched is False:
        return Status.COMPLIANT
    return Status.NON_COMPLIANT if matched and concerned else Status.UNDETERMINED


def _finding(rule: AuditRule, subject: SubjectView, status: Status) -> Finding:
    message = render_message(rule, subject)
    if status is Status.UNDETERMINED:
        # Le texte du constat affirmerait ce que le contrôle ne peut pas conclure.
        message = f"{UNDETERMINED_PREFIX}{rule.title} — « {subject.name} »"[:MAX_MESSAGE]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        status=status,
        element_id=subject.element_id,
        element_name=subject.name,
        device=subject.device,
        context=subject.context,
        message=message,
        evidence=evidence(rule.condition, subject.kind, subject.facts),
        source=subject.source,
    )


def _overall(counts: Counter[Status]) -> Status:
    """Résultat du contrôle : le plus défavorable de ses éléments."""
    for status in (Status.NON_COMPLIANT, Status.UNDETERMINED, Status.COMPLIANT):
        if counts[status]:
            return status
    return Status.NOT_APPLICABLE


def evaluate_rule(
    rule: AuditRule, pack: RulePack, collector: SubjectCollector
) -> tuple[Control, list[Finding]]:
    """Évalue un contrôle ; une exception devient une erreur de bilan."""
    counts: Counter[Status] = Counter()
    findings: list[Finding] = []
    error: str | None = None
    try:
        for subject in collector.subjects(rule.condition.subject):
            if not applies_to(rule, subject.vendor):
                continue
            status = status_of(rule.condition, subject)
            counts[status] += 1
            if status in _FINDING_ORDER:
                findings.append(_finding(rule, subject, status))
    except (ValueError, TypeError, KeyError) as exc:
        findings, error = [], f"{type(exc).__name__} : {exc}"[:500]
        counts.clear()
    control = Control(
        rule_id=rule.id,
        pack_id=pack.manifest.id,
        title=rule.title,
        description=rule.description,
        severity=rule.severity,
        referential=rule.referential,
        reference=rule.reference,
        reference_a_verifier=rule.reference_a_verifier,
        subject=rule.condition.subject,
        remediation=rule.remediation.for_vendor(collector.document.meta.detected_vendor.value),
        false_positives=rule.false_positives,
        status=Status.UNDETERMINED if error else _overall(counts),
        examined=counts.total() - counts[Status.NOT_APPLICABLE],
        findings=counts[Status.NON_COMPLIANT],
        undetermined=counts[Status.UNDETERMINED],
        fix=rule.fix,
        error=error,
    )
    return control, findings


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
        Le résultat ; constats non conformes d'abord, puis par sévérité, contrôle et élément.
    """
    collector = SubjectCollector(document)
    controls: list[Control] = []
    findings: list[Finding] = []
    for pack in packs:
        for rule in pack.rules:
            control, found = evaluate_rule(rule, pack, collector)
            controls.append(control)
            findings.extend(found)
    findings.sort(
        key=lambda f: (
            _FINDING_ORDER.index(f.status),
            -f.severity.rank,
            f.rule_id,
            f.device,
            f.context,
            f.element_name,
        )
    )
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
        controls=tuple(controls),
        findings=tuple(findings),
        notes=tuple(dict.fromkeys(collector.notes)),
    )
