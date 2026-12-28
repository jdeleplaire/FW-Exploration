"""Moteur de conversion : NIR vers constructeur cible, relecture, comparaison, rapport (ADR-0020).

Déroulement, toujours par le modèle neutre :

1. l'équipement choisi est isolé dans un document NIR à un seul équipement ;
2. le renderer du constructeur cible produit la configuration et déclare ses pertes ;
3. cette configuration est **relue par le parseur cible**, comme un fichier importé ;
4. les deux NIR sont comparés ; tout écart que le renderer n'a pas déclaré est ajouté au rapport,
   en point **bloquant** s'il peut ouvrir du trafic refusé à l'origine.

La relecture est un contrôle indépendant du renderer : une erreur de rendu devient un point du
rapport au lieu de passer inaperçue.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from fwaudit.conversion.compare import Compared, compare_context, pair_contexts
from fwaudit.conversion.result import ConversionResult, RuleComparison, Status
from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Device
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.renderers.registry import RENDERERS, get_renderer

#: Relit une configuration produite ; lève :class:`ValidationError` si elle est illisible.
Reader = Callable[[bytes, str], NirDocument]
REVIEW = "Comparer les deux versions, puis corriger la règle avant tout chargement."


@dataclass(frozen=True, slots=True)
class Conversion:
    """Configuration produite et résultat.

    Attributes:
        text: configuration native du constructeur cible.
        result: rapport et comparaison.
    """

    text: str
    result: ConversionResult


def targets_for(device: Device) -> list[Vendor]:
    """Constructeurs vers lesquels un équipement peut être converti (tous sauf le sien)."""
    return [r.vendor for r in RENDERERS if r.vendor is not device.vendor]


def rule_count(device: Device) -> int:
    """Nombre de règles de sécurité et NAT d'un équipement."""
    return sum(
        sum(len(b.rules) for b in c.rulebases) + sum(len(b.rules) for b in c.nat_rulebases)
        for c in device.contexts
    )


def isolate(document: NirDocument, device_id: str) -> tuple[NirDocument, Device]:
    """Document réduit à l'équipement ``device_id``.

    Raises:
        ValidationError: équipement inconnu.
    """
    for device in document.devices:
        if device.id == device_id:
            return document.model_copy(update={"devices": (device,)}), device
    msg = "équipement introuvable dans cet import"
    raise ValidationError(msg)


def convert(document: NirDocument, device_id: str, target: Vendor, read: Reader) -> Conversion:
    """Convertit un équipement vers un autre constructeur.

    Args:
        document: NIR de l'import.
        device_id: équipement à convertir (une conversion porte sur un seul pare-feu).
        target: constructeur visé.
        read: relecture de la configuration produite.

    Raises:
        ValidationError: équipement inconnu, cible identique à l'origine ou rendu impossible.
    """
    single, device = isolate(document, device_id)
    if target is device.vendor:
        msg = "la cible doit être un autre constructeur ; utiliser l'export natif de l'import"
        raise ValidationError(msg)
    rendered = get_renderer(target).render(single)
    data = rendered.text.encode("utf-8")
    issues = list(rendered.report.issues)
    try:
        written = read(data, rendered.filename)
    except ValidationError as exc:
        issues.append(
            ConversionIssue(
                feature="conversion.unreadable",
                severity=Severity.BLOCKING,
                explanation=f"La configuration produite n'a pas pu être relue : {exc}. Aucune "
                "comparaison n'est disponible, le fichier est à vérifier entièrement.",
            )
        )
        compared: list[Compared] = []
    else:
        pairs = pair_contexts(device.contexts, [c for d in written.devices for c in d.contexts])
        compared = [compare_context(source, converted) for source, converted in pairs]
        issues.extend(_undeclared(compared, rendered.report))
    return Conversion(
        text=rendered.text,
        result=ConversionResult(
            device=device.name,
            source_vendor=device.vendor,
            target_vendor=target,
            filename=rendered.filename,
            media_type=rendered.media_type,
            sha256=hashlib.sha256(data).hexdigest(),
            report=ConversionReport(issues=tuple(issues)),
            contexts=tuple(c.view for c in compared),
        ),
    )


def _undeclared(compared: list[Compared], report: ConversionReport) -> list[ConversionIssue]:
    """Écarts constatés à la relecture que le renderer n'a pas déclarés."""
    declared = {i.element_id for i in report.issues if i.element_id is not None}
    blocked = {i.element_id for i in report.issues if i.severity is Severity.BLOCKING}
    found: list[ConversionIssue] = []
    for context in compared:
        for kind, rows, ids in (
            ("policy", context.view.rules, context.rule_ids),
            ("nat", context.view.nat_rules, context.nat_ids),
        ):
            for position, row in enumerate(rows):
                element_id = ids[position] if position < len(ids) else None
                known = blocked if row.opens else declared
                if row.status is Status.IDENTICAL or element_id in known:
                    continue
                found.append(_row_issue(kind, row, element_id))
        for notice in context.notices:
            if notice.element_id not in (blocked if notice.opens else declared):
                found.append(
                    ConversionIssue(
                        element_id=notice.element_id,
                        feature=f"comparison.{notice.feature}",
                        severity=Severity.BLOCKING if notice.opens else Severity.LOSS,
                        explanation=notice.text,
                        proposed_action=REVIEW if notice.opens else None,
                    )
                )
    return found


def _row_issue(kind: str, row: RuleComparison, element_id: str | None) -> ConversionIssue:
    """Point du rapport pour une règle dont l'écart n'était pas déclaré."""
    view = row.source or row.targets[0]
    label = "Règle NAT" if kind == "nat" else "Règle"
    text = f"{label} « {view.name} » : {' ; '.join(row.differences)}."
    if row.opens:
        text += " Du trafic refusé à l'origine pourrait être accepté."
    return ConversionIssue(
        element_id=element_id,
        feature=f"comparison.{kind}.{row.status.value}",
        severity=Severity.BLOCKING if row.opens else Severity.LOSS,
        explanation=text,
        proposed_action=REVIEW,
    )
