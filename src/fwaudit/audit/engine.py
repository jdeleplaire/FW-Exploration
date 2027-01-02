"""Moteur d'audit : applique des packs de règles à un document NIR (domaine pur, sans base).

Chaque règle examine les éléments de la nature visée. Un élément est « non applicable » s'il ne
remplit pas la condition d'application, « non conforme » s'il vérifie la condition du contrôle,
« conforme » s'il ne la vérifie pas, « indéterminé » si un fait inconnu empêche de conclure. Une
erreur d'évaluation n'interrompt jamais l'audit : le contrôle est indéterminé et son bilan le dit.

Un élément que plusieurs pare-feu reçoivent d'une console centrale compte une fois, au niveau qui le
définit (:mod:`fwaudit.audit.levels`).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime

from fwaudit.audit.conditions import matches
from fwaudit.audit.evidence import evidence
from fwaudit.audit.facts import SubjectCollector, SubjectView
from fwaudit.audit.levels import Definers, Group, LevelBoards, Seen, level_name
from fwaudit.audit.loader import RulePack
from fwaudit.audit.result import (
    AuditedDocument,
    AuditResult,
    Control,
    Evidence,
    Finding,
    PackInfo,
    Status,
)
from fwaudit.audit.rules import AuditRule, RuleCondition
from fwaudit.model.document import NirDocument
from fwaudit.model.scope import ScopeRef

ENGINE_VERSION = "2.1.0"
MAX_MESSAGE = 400
PARTIAL_LABEL = "Défini plus haut"
PARTIAL_NOTE = "constat limité à une partie de ses pare-feu : ne pas le corriger à ce niveau"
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


def _partial(group: Group) -> Iterator[Evidence]:
    """Mise en garde : l'élément est défini plus haut, où d'autres pare-feu s'en servent."""
    origin = group.subject.origin
    if group.partial and origin is not None:
        level = level_name(ScopeRef(level=origin.level, name=origin.name))
        yield Evidence(label=PARTIAL_LABEL, value=f"{level} ; {PARTIAL_NOTE}")


def _finding(rule: AuditRule, group: Group) -> Finding:
    subject, status = group.subject, group.status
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
        evidence=(*evidence(rule.condition, subject.kind, subject.facts), *_partial(group)),
        source=subject.source,
        tracking_id=group.tracking_id,
        definer=group.definer,
        affected=tuple(group.affected),
        partial=group.partial,
    )


def _overall(counts: Counter[Status]) -> Status:
    """Résultat du contrôle : le plus défavorable de ses éléments."""
    for status in (Status.NON_COMPLIANT, Status.UNDETERMINED, Status.COMPLIANT):
        if counts[status]:
            return status
    return Status.NOT_APPLICABLE


@dataclass(frozen=True, slots=True)
class Scene:
    """Ce qu'un contrôle examine et alimente.

    Attributes:
        collector: éléments du document.
        definers: niveau qui définit chaque élément.
        boards: bilans par niveau et par équipement.
    """

    collector: SubjectCollector
    definers: Definers
    boards: LevelBoards


def _groups(rule: AuditRule, scene: Scene) -> list[Group]:
    """Éléments examinés, chacun une fois ; les bilans reçoivent chaque exemplaire."""
    seen = [
        Seen(scene.definers.of(rule, subject), subject, status_of(rule.condition, subject))
        for subject in scene.collector.subjects(rule.condition.subject)
        if applies_to(rule, subject.vendor)
    ]
    groups = scene.definers.groups(rule, seen)
    if scene.definers.active:
        for item in seen:
            scene.boards.see(rule.id, item.definer, item.subject, item.status)
    return groups


def evaluate_rule(rule: AuditRule, pack: RulePack, scene: Scene) -> tuple[Control, list[Finding]]:
    """Évalue un contrôle ; une exception devient une erreur de bilan."""
    counts: Counter[Status] = Counter()
    findings: list[Finding] = []
    error: str | None = None
    try:
        groups = _groups(rule, scene)
        findings = [_finding(rule, g) for g in groups if g.status in _FINDING_ORDER]
    except (ValueError, TypeError, KeyError) as exc:
        error = f"{type(exc).__name__} : {exc}"[:500]
        scene.boards.fail(rule.id)
    else:
        counts.update(g.status for g in groups)
        for group in groups:
            if group.status is Status.NON_COMPLIANT:
                scene.boards.count(rule.id, group)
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
        remediation=rule.remediation.for_vendor(
            scene.collector.document.meta.detected_vendor.value
        ),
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
    scene = Scene(collector, Definers(document), LevelBoards(document))
    controls: list[Control] = []
    findings: list[Finding] = []
    for pack in packs:
        for rule in pack.rules:
            control, found = evaluate_rule(rule, pack, scene)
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
        levels=scene.boards.levels(),
        firewalls=scene.boards.firewalls(),
    )
