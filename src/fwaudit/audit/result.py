"""Résultat d'un audit : constats, couverture et synthèse (sérialisable en JSON, revalidé)."""

from __future__ import annotations

from collections import Counter

from pydantic import AwareDatetime, BaseModel, ConfigDict

from fwaudit.audit.rules import Reference, Referential, Severity, Subject


class ResultModel(BaseModel):
    """Base des modèles de résultat : immuables, champs inconnus refusés."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Finding(ResultModel):
    """Constat : une règle vérifiée par un élément du NIR.

    Attributes:
        rule_id: identifiant de la règle.
        pack_id: pack de la règle.
        title: titre de la règle.
        severity: sévérité.
        referential: référentiel.
        reference: source de la règle.
        reference_a_verifier: référence à vérifier (signalée dans les rapports).
        subject: nature de l'élément.
        element_id: identifiant NIR de l'élément.
        element_name: nom de l'élément.
        device: équipement.
        context: contexte.
        message: texte du constat.
        remediation: remédiation pour le constructeur de l'équipement.
    """

    rule_id: str
    pack_id: str
    title: str
    severity: Severity
    referential: Referential
    reference: Reference
    reference_a_verifier: bool
    subject: Subject
    element_id: str
    element_name: str
    device: str
    context: str
    message: str
    remediation: str


class RuleOutcome(ResultModel):
    """Bilan d'une règle : appliquée ou non, nombre de constats, erreur éventuelle.

    Attributes:
        rule_id: identifiant.
        pack_id: pack.
        title: titre.
        severity: sévérité.
        applicable: la règle concerne au moins un équipement du document.
        reference_a_verifier: la référence de la règle doit être vérifiée.
        findings: nombre de constats.
        error: erreur d'évaluation (la règle est alors ignorée, jamais l'audit entier).
    """

    rule_id: str
    pack_id: str
    title: str
    severity: Severity
    applicable: bool
    reference_a_verifier: bool = False
    findings: int
    error: str | None = None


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
        outcomes: bilan par règle.
        findings: constats, du plus grave au moins grave.
        notes: remarques de couverture (analyses non effectuées).
    """

    engine_version: str
    evaluated_at: AwareDatetime
    document: AuditedDocument
    packs: tuple[PackInfo, ...]
    outcomes: tuple[RuleOutcome, ...]
    findings: tuple[Finding, ...]
    notes: tuple[str, ...] = ()

    def summary(self) -> dict[str, int]:
        """Nombre de constats par sévérité (toutes les sévérités, même à zéro)."""
        counts = Counter(f.severity.value for f in self.findings)
        return {s.value: counts.get(s.value, 0) for s in reversed(Severity)}
