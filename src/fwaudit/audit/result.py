"""Résultat d'un audit : bilan par contrôle et constats (sérialisable en JSON, revalidé)."""

from __future__ import annotations

from collections import Counter
from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict

from fwaudit.audit.rules import Fix, Reference, Referential, Severity, Subject
from fwaudit.model.base import SourceRef
from fwaudit.model.scope import ConfigScope, ScopeRef


class ResultModel(BaseModel):
    """Base des modèles de résultat : immuables, champs inconnus refusés."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Status(StrEnum):
    """Résultat d'un contrôle, ou d'un constat pour les deux premiers."""

    NON_COMPLIANT = "non_compliant"
    UNDETERMINED = "undetermined"
    COMPLIANT = "compliant"
    NOT_APPLICABLE = "not_applicable"


class Evidence(ResultModel):
    """Fait constaté.

    Attributes:
        label: libellé du fait.
        value: valeur lisible.
    """

    label: str
    value: str


class Finding(ResultModel):
    """Élément non conforme, ou pour lequel le contrôle ne peut pas conclure.

    Attributes:
        rule_id: identifiant du contrôle.
        severity: sévérité du contrôle.
        status: non conforme ou indéterminé.
        element_id: identifiant NIR de l'élément.
        element_name: nom de l'élément.
        device: équipement.
        context: contexte.
        message: texte du constat.
        evidence: faits sur lesquels le constat repose.
        source: emplacement dans le fichier importé.
        tracking_id: identifiant du suivi : l'élément, ou sa définition s'il est hérité.
        definer: niveau de Panorama qui définit l'élément ; ``None`` s'il est propre à l'équipement.
        affected: contextes concernés, si l'analyse connaît les niveaux.
        partial: élément défini plus haut, où le constat ne vaut pas pour tous les pare-feu : il ne
            se corrige pas automatiquement.
    """

    rule_id: str
    severity: Severity
    status: Status
    element_id: str
    element_name: str
    device: str
    context: str
    message: str
    evidence: tuple[Evidence, ...] = ()
    source: SourceRef | None = None
    tracking_id: str = ""
    definer: ScopeRef | None = None
    affected: tuple[str, ...] = ()
    partial: bool = False


class Control(ResultModel):
    """Bilan d'un contrôle.

    Attributes:
        rule_id: identifiant.
        pack_id: pack.
        title: titre.
        description: risque.
        severity: sévérité.
        referential: référentiel.
        reference: source du contrôle.
        reference_a_verifier: la source exacte doit être vérifiée.
        subject: nature des éléments examinés.
        remediation: recommandation pour le constructeur de l'équipement.
        false_positives: limites connues.
        status: résultat ; non conforme dès un constat, sinon indéterminé dès un doute.
        examined: éléments concernés.
        findings: éléments non conformes.
        undetermined: éléments indéterminés.
        fix: correctif applicable sur une copie de travail.
        error: erreur d'évaluation ; le contrôle est alors indéterminé, jamais l'audit entier.
    """

    rule_id: str
    pack_id: str
    title: str
    description: str
    severity: Severity
    referential: Referential
    reference: Reference
    reference_a_verifier: bool = False
    subject: Subject
    remediation: str
    false_positives: tuple[str, ...] = ()
    status: Status
    examined: int = 0
    findings: int = 0
    undetermined: int = 0
    fix: Fix | None = None
    error: str | None = None


class Tally(ResultModel):
    """Bilan d'un contrôle pour un niveau ou un équipement.

    Attributes:
        status: résultat.
        findings: éléments non conformes.
    """

    status: Status
    findings: int = 0


class LevelResult(ResultModel):
    """Bilan d'un niveau de configuration ; un contrôle absent n'est pas applicable.

    Attributes:
        scope: niveau.
        own: contrôles sur ce qu'il définit.
        total: contrôles avec ce dont il hérite, sur ses seuls pare-feu.
    """

    scope: ConfigScope
    own: dict[str, Tally]
    total: dict[str, Tally]


class NamedContext(ResultModel):
    """Contexte d'un équipement."""

    id: str
    name: str


class FirewallResult(ResultModel):
    """Bilan d'un équipement sur sa configuration complète.

    Attributes:
        id: identifiant.
        name: nom.
        console: console centrale, et non pare-feu.
        contexts: contextes.
        controls: bilan par contrôle ; absent : non applicable.
    """

    id: str
    name: str
    console: bool
    contexts: tuple[NamedContext, ...]
    controls: dict[str, Tally]


class PackInfo(ResultModel):
    """Pack utilisé pour l'audit."""

    id: str
    title: str
    version: str
    referential: Referential


class AuditedDocument(ResultModel):
    """Document audité (métadonnées NIR)."""

    file_sha256: str
    parser: str
    parser_version: str
    vendor: str
    imported_at: AwareDatetime
    devices: tuple[str, ...]


class AuditResult(ResultModel):
    """Résultat complet d'un audit.

    Attributes:
        engine_version: version du moteur d'audit.
        evaluated_at: date de l'évaluation.
        document: document audité.
        packs: packs utilisés.
        controls: bilan par contrôle.
        findings: constats non conformes puis indéterminés, du plus grave au moins grave.
        notes: remarques de couverture (analyses non effectuées).
        levels: bilan par niveau d'une console centrale, parents avant enfants.
        firewalls: bilan par équipement, si l'analyse connaît les niveaux.
    """

    engine_version: str
    evaluated_at: AwareDatetime
    document: AuditedDocument
    packs: tuple[PackInfo, ...]
    controls: tuple[Control, ...]
    findings: tuple[Finding, ...]
    notes: tuple[str, ...] = ()
    levels: tuple[LevelResult, ...] = ()
    firewalls: tuple[FirewallResult, ...] = ()

    def of_status(self, status: Status) -> tuple[Finding, ...]:
        """Constats d'un statut."""
        return tuple(f for f in self.findings if f.status is status)

    def summary(self) -> dict[str, int]:
        """Nombre de constats non conformes par sévérité (toutes, même à zéro)."""
        counts = Counter(f.severity.value for f in self.of_status(Status.NON_COMPLIANT))
        return {s.value: counts.get(s.value, 0) for s in reversed(Severity)}
