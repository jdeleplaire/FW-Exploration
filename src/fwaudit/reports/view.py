"""Vue d'une analyse commune à tous les rapports : suivi, score et libellés français.

Chaque format lit cette vue plutôt que le résultat brut : chiffres, ordre des sections et réserves
sont ainsi identiques d'un format à l'autre.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime

from fwaudit.audit.levels import Excepted, LevelScores, level_name, level_scores
from fwaudit.audit.result import AuditResult, Control, Finding, Status
from fwaudit.audit.rules import Reference, Severity
from fwaudit.audit.score import ControlState, Score, compute

SEVERITY_LABELS: dict[Severity, str] = {
    Severity.CRITICAL: "Critique",
    Severity.HIGH: "Haute",
    Severity.MEDIUM: "Moyenne",
    Severity.LOW: "Basse",
    Severity.INFO: "Information",
}
TO_VERIFY = "référence à vérifier"
STATUS_LABELS: dict[Status, str] = {
    Status.COMPLIANT: "Conforme",
    Status.NON_COMPLIANT: "Non conforme",
    Status.NOT_APPLICABLE: "Non applicable",
    Status.UNDETERMINED: "Indéterminé",
}


@dataclass(frozen=True, slots=True)
class FollowUp:
    """Suivi d'un constat par l'équipe, à la date du rapport.

    Attributes:
        label: suivi en vigueur.
        comment: commentaire.
        justification: raison de l'exception.
        until: dernier jour de l'exception.
        excepted: une exception est en cours de validité.
        expired: l'exception est échue.
    """

    label: str
    comment: str = ""
    justification: str = ""
    until: date | None = None
    excepted: bool = False
    expired: bool = False


TO_DO = FollowUp("À traiter")


@dataclass(frozen=True, slots=True)
class ReportInfo:
    """Informations d'en-tête fournies par l'appelant (hors résultat d'audit).

    Attributes:
        title: titre du rapport.
        project: nom du projet.
        source_name: nom du fichier audité (déjà réduit à un nom simple par l'import).
        generated_at: date de génération du rapport (avec fuseau).
        generated_by: identifiant de la personne qui l'a demandé.
        reference: numéros de configuration et d'analyse.
        working_copy: l'analyse porte sur une copie de travail.
        stale: la copie a été modifiée depuis l'analyse.
    """

    title: str
    project: str
    source_name: str
    generated_at: datetime
    generated_by: str
    reference: str = ""
    working_copy: bool = False
    stale: bool = False


@dataclass(frozen=True, slots=True)
class ReportData:
    """Tout ce qu'un rapport utilise, sans lien avec la base.

    Attributes:
        info: en-tête.
        result: résultat d'audit.
        weights: poids des sévérités dans le score.
        follow_ups: suivi, par contrôle et élément (ou sa définition) ; absent : à traiter.
    """

    info: ReportInfo
    result: AuditResult
    weights: Mapping[Severity, int]
    follow_ups: Mapping[tuple[str, str], FollowUp] = field(default_factory=dict)

    def follow_up(self, finding: Finding) -> FollowUp:
        """Suivi d'un constat."""
        return self.follow_ups.get(
            (finding.rule_id, finding.tracking_id or finding.element_id), TO_DO
        )


@dataclass(frozen=True, slots=True)
class ControlView:
    """Contrôle et ses constats.

    Attributes:
        control: bilan du contrôle.
        failed: constats non conformes.
        doubtful: constats indéterminés.
        excepted: constats non conformes sous exception valide.
    """

    control: Control
    failed: tuple[Finding, ...]
    doubtful: tuple[Finding, ...]
    excepted: int

    @property
    def covered(self) -> bool:
        """Vrai si tous les constats sont sous exception."""
        return self.state.is_exception

    @property
    def state(self) -> ControlState:
        """Données utiles au score."""
        c = self.control
        return ControlState(c.rule_id, c.severity, c.status, c.findings, self.excepted)

    @property
    def status_label(self) -> str:
        """Résultat, exception comprise."""
        label = STATUS_LABELS[self.control.status]
        return f"{label} (sous exception)" if self.covered else label


@dataclass(frozen=True, slots=True)
class ReportView:
    """Contenu d'un rapport, prêt à être mis en forme.

    Attributes:
        data: données d'origine.
        controls: contrôles, du plus grave au moins grave.
        score: score à la date du rapport.
        levels: scores par niveau de Panorama, si l'analyse les connaît.
    """

    data: ReportData
    controls: tuple[ControlView, ...]
    score: Score
    levels: LevelScores | None = None

    @property
    def failed(self) -> tuple[ControlView, ...]:
        """Contrôles non conformes, exceptions comprises."""
        return tuple(c for c in self.controls if c.failed)

    @property
    def doubtful(self) -> tuple[ControlView, ...]:
        """Contrôles qui ne concluent pas pour au moins un élément."""
        return tuple(c for c in self.controls if c.doubtful)


def build_view(data: ReportData) -> ReportView:
    """Construit la vue d'une analyse."""
    grouped: dict[tuple[str, Status], list[Finding]] = {}
    excepted: Counter[str] = Counter()
    for finding in data.result.findings:
        grouped.setdefault((finding.rule_id, finding.status), []).append(finding)
        if finding.status is Status.NON_COMPLIANT and data.follow_up(finding).excepted:
            excepted[finding.rule_id] += 1
    ranks = {severity: rank for rank, severity in enumerate(reversed(Severity))}
    controls = tuple(
        ControlView(
            c,
            tuple(grouped.get((c.rule_id, Status.NON_COMPLIANT), ())),
            tuple(grouped.get((c.rule_id, Status.UNDETERMINED), ())),
            excepted[c.rule_id],
        )
        for c in sorted(data.result.controls, key=lambda c: (ranks[c.severity], c.rule_id))
    )
    score = compute((c.state for c in controls), data.weights)
    return ReportView(data, controls, score, _levels(data))


def _levels(data: ReportData) -> LevelScores | None:
    """Scores par niveau, exceptions en cours déduites."""
    if not data.result.levels:
        return None
    excepted = (
        Excepted(f.rule_id, f.definer, f.affected)
        for f in data.result.of_status(Status.NON_COMPLIANT)
        if data.follow_up(f).excepted
    )
    return level_scores(data.result, excepted, data.weights)


def defined_in(finding: Finding) -> str:
    """Niveau où se corrige un constat."""
    if finding.definer is not None:
        return level_name(finding.definer)
    return f"équipement « {finding.device} »"


def concerned(result: AuditResult, finding: Finding) -> list[str]:
    """Équipements et vsys concernés par un constat."""
    names = {c.id: f"{f.name} / {c.name}" for f in result.firewalls for c in f.contexts}
    found = [names[context] for context in finding.affected if context in names]
    return found or [f"{finding.device} / {finding.context}"]


def reference_text(reference: Reference) -> str:
    """Référence sur une ligne : document, section, version."""
    parts = [reference.document]
    if reference.section:
        parts.append(f"section {reference.section}")
    if reference.version:
        parts.append(reference.version)
    return ", ".join(parts)


def control_reference(control: Control) -> str:
    """Référence d'un contrôle, avec la réserve éventuelle."""
    text = reference_text(control.reference)
    return f"{text} ({TO_VERIFY})" if control.reference_a_verifier else text


def follow_up_text(follow_up: FollowUp) -> str:
    """Suivi sur une ligne."""
    if follow_up.excepted and follow_up.until:
        return f"{follow_up.label} jusqu'au {follow_up.until.isoformat()}"
    return f"{follow_up.label} (exception échue)" if follow_up.expired else follow_up.label


def evidence_text(finding: Finding) -> str:
    """Preuve sur une ligne."""
    return " ; ".join(f"{e.label} : {e.value}" for e in finding.evidence)


def source_text(finding: Finding) -> str:
    """Emplacement dans le fichier importé."""
    source = finding.source
    if source is None:
        return ""
    return f"{source.file}, ligne {source.line_start}" if source.line_start else source.file


def timestamp(value: datetime) -> str:
    """Date lisible et non ambiguë (ISO 8601, à la minute, avec décalage)."""
    return value.isoformat(timespec="minutes")


def clean(text: str) -> str:
    """Texte sans caractère de contrôle ni invisible, refusés par Word et Excel."""
    return "".join(c if c.isprintable() or c == "\n" else " " for c in text.replace("\r\n", "\n"))
