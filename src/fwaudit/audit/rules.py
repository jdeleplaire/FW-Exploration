"""Schéma des règles d'audit déclaratives et des packs.

Une règle est un fichier YAML validé par :class:`AuditRule`. Sa condition est un arbre booléen
(``all``, ``any``, ``not``) de comparaisons portant sur des **faits** calculés à partir du NIR
(:mod:`fwaudit.audit.facts`) : la règle ne voit jamais la syntaxe native. Un fait qui lit une
extension constructeur (``extensions``) n'est permis que dans une règle ``vendor_specific``.

Exemple minimal::

    id: ANSSI-FLT-001
    title: Règle autorisant tout trafic
    description: …
    referential: anssi
    reference: {document: "…", section: "…", version: "…"}
    reference_a_verifier: true
    severity: critical
    condition:
      subject: security_rule
      when: {fact: action, eq: allow}
      match: {fact: service_is_any, is: true}
    remediation: {generic: "…"}
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

RULE_ID = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$")
PACK_ID = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
SEMVER = r"^\d+\.\d+\.\d+$"
MAX_TEXT = 4000
MAX_DEPTH = 8


class Severity(StrEnum):
    """Sévérité d'un constat, de la plus faible à la plus forte."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Rang croissant (0 pour ``info``), pour trier et comparer."""
        return list(Severity).index(self)


class Referential(StrEnum):
    """Référentiel d'origine d'une règle."""

    ANSSI = "anssi"
    PALOALTO = "paloalto"
    FWAUDIT = "fwaudit"


class Subject(StrEnum):
    """Nature des éléments examinés par une règle (un constat par élément retenu)."""

    SECURITY_RULE = "security_rule"
    RULEBASE = "rulebase"
    CONTEXT = "context"
    ADMIN_ACCESS = "admin_access"
    ADMIN_SERVICE = "admin_service"
    LOCAL_ACCOUNT = "local_account"
    ADDRESS_OBJECT = "address_object"
    SERVICE_OBJECT = "service_object"
    CRYPTO_PROFILE = "crypto_profile"


class StrictModel(BaseModel):
    """Base des modèles de règles : immuables, champs inconnus refusés (fautes de frappe)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_max_length=MAX_TEXT)


class ServiceSpec(StrictModel):
    """Service désigné dans une condition (opérateur ``overlaps``).

    Attributes:
        protocol: ``tcp``, ``udp``, ``sctp``, ``icmp``, ``icmpv6`` ou un numéro de protocole.
        ports: ports destination, ``"445"`` ou ``"137-139"`` (ports seulement pour TCP, UDP, SCTP).
    """

    protocol: str | int
    ports: str | None = Field(default=None, pattern=r"^\d{1,5}(-\d{1,5})?$")


class Comparison(StrictModel):
    """Comparaison d'un fait à une valeur ; exactement un opérateur renseigné.

    Opérateurs : ``is`` (booléen), ``eq``/``ne``, ``in``/``not_in`` (liste de valeurs),
    ``lt``/``le``/``gt``/``ge`` (entiers), ``contains``/``not_contains`` (élément d'une liste),
    ``contains_any`` (au moins un élément d'une liste), ``empty`` (liste vide ou valeur absente),
    ``overlaps`` (ensemble de services), ``has_key`` (extension présente).
    """

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    fact: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    is_: bool | None = Field(default=None, alias="is")
    eq: str | int | bool | None = None
    ne: str | int | bool | None = None
    in_: tuple[str | int, ...] | None = Field(default=None, alias="in")
    not_in: tuple[str | int, ...] | None = None
    lt: int | None = None
    le: int | None = None
    gt: int | None = None
    ge: int | None = None
    contains: str | None = None
    not_contains: str | None = None
    contains_any: tuple[str, ...] | None = None
    empty: bool | None = None
    overlaps: tuple[ServiceSpec, ...] | None = None
    has_key: str | None = None

    @model_validator(mode="after")
    def _one_operator(self) -> Self:
        if len(self.operators()) != 1:
            raise ValueError(f"fait {self.fact} : exactement un opérateur attendu")
        return self

    def operators(self) -> dict[str, Any]:
        """Opérateurs renseignés, sous leur nom YAML (``is``, ``in``…)."""
        values = self.model_dump(by_alias=True, exclude={"fact"}, exclude_none=True)
        return dict(values)

    @property
    def operator(self) -> tuple[str, Any]:
        """L'unique opérateur et sa valeur."""
        ((name, _value),) = self.operators().items()
        return name, getattr(self, _FIELD_OF.get(name, name))


_FIELD_OF = {"is": "is_", "in": "in_"}


class AllOf(StrictModel):
    """Conjonction : toutes les conditions sont vraies."""

    all: tuple[Condition, ...] = Field(min_length=1)


class AnyOf(StrictModel):
    """Disjonction : au moins une condition est vraie."""

    any: tuple[Condition, ...] = Field(min_length=1)


class NotOf(StrictModel):
    """Négation d'une condition."""

    not_: Condition = Field(alias="not")

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


Condition = Annotated[AllOf | AnyOf | NotOf | Comparison, Field(union_mode="left_to_right")]
AllOf.model_rebuild()
AnyOf.model_rebuild()
NotOf.model_rebuild()


def iter_comparisons(condition: Condition, depth: int = 0) -> list[Comparison]:
    """Toutes les comparaisons d'un arbre de conditions.

    Raises:
        ValueError: arbre plus profond que :data:`MAX_DEPTH`.
    """
    if depth > MAX_DEPTH:
        raise ValueError(f"condition trop imbriquée (profondeur maximale {MAX_DEPTH})")
    if isinstance(condition, Comparison):
        return [condition]
    if isinstance(condition, NotOf):
        return iter_comparisons(condition.not_, depth + 1)
    children = condition.all if isinstance(condition, AllOf) else condition.any
    return [c for child in children for c in iter_comparisons(child, depth + 1)]


class RuleCondition(StrictModel):
    """Éléments examinés et condition qui produit un constat.

    Attributes:
        subject: nature des éléments examinés.
        when: éléments concernés ; les autres sont « non applicables » (absent : tous).
        match: condition de non-conformité ; un constat est émis pour chaque élément concerné qui
            la vérifie. Un élément dont un fait inconnu empêche de conclure est « indéterminé ».
    """

    subject: Subject
    when: Condition | None = None
    match: Condition

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        self.comparisons()  # lève ValueError au-delà de MAX_DEPTH
        return self

    def comparisons(self) -> list[Comparison]:
        """Comparaisons des deux conditions."""
        applicability = [] if self.when is None else iter_comparisons(self.when)
        return [*applicability, *iter_comparisons(self.match)]


class Reference(StrictModel):
    """Source d'une règle (document, section, version). Jamais de contenu sous licence recopié.

    Attributes:
        document: titre exact du document.
        section: section, chapitre ou identifiant de recommandation.
        version: version ou date du document.
        url: adresse de consultation (information seulement : aucun accès réseau).
    """

    document: str = Field(min_length=3)
    section: str | None = None
    version: str | None = None
    url: str | None = None


class Remediation(StrictModel):
    """Remédiation générique et, si besoin, par constructeur (texte, pas de commande poussée)."""

    generic: str = Field(min_length=3)
    paloalto: str | None = None

    def for_vendor(self, vendor: str) -> str:
        """Texte propre au constructeur s'il existe, générique sinon."""
        specific = getattr(self, vendor, None)
        return specific if isinstance(specific, str) else self.generic


class Fix(StrEnum):
    """Correctif applicable tel quel à la règle de sécurité d'un constat."""

    LOG_END = "log_end"
    DISABLE = "disable"
    DELETE = "delete"


class AuditRule(StrictModel):
    """Règle d'audit déclarative.

    Attributes:
        id: identifiant stable (``ANSSI-FLT-001``).
        title: titre court.
        description: description du risque.
        referential: référentiel d'origine.
        reference: source exacte.
        reference_a_verifier: la référence exacte n'est pas certaine et doit être vérifiée.
        severity: sévérité des constats.
        vendors: constructeurs concernés (``any`` : tous).
        versions: versions d'OS concernées (information ; ``None`` : toutes).
        vendor_specific: la règle lit des extensions constructeur.
        condition: éléments examinés et condition.
        message: texte du constat ; ``{name}`` est remplacé par le nom de l'élément.
        remediation: remédiation.
        false_positives: faux positifs connus.
        fix: correctif applicable sans choix à faire, sur une copie de travail.
    """

    id: str = Field(pattern=RULE_ID.pattern, max_length=64)
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=3)
    referential: Referential
    reference: Reference
    reference_a_verifier: bool = False
    severity: Severity
    vendors: tuple[str, ...] = ("any",)
    versions: str | None = None
    vendor_specific: bool = False
    condition: RuleCondition
    message: str = Field(default="{name}", max_length=400)
    remediation: Remediation
    false_positives: tuple[str, ...] = ()
    fix: Fix | None = None

    @model_validator(mode="after")
    def _fixes_a_rule(self) -> Self:
        if self.fix is not None and self.condition.subject is not Subject.SECURITY_RULE:
            raise ValueError("un correctif ne porte que sur une règle de sécurité")
        return self


class PackManifest(StrictModel):
    """Manifeste d'un pack de règles (``pack.yaml``).

    Attributes:
        id: identifiant du pack (nom du répertoire).
        title: titre.
        version: version sémantique du pack, indépendante de l'application.
        referential: référentiel des règles du pack.
        nir: versions majeures du NIR prises en charge (ex. ``[1]``).
        description: description.
    """

    id: str = Field(pattern=PACK_ID.pattern)
    title: str = Field(min_length=3, max_length=200)
    version: str = Field(pattern=SEMVER)
    referential: Referential
    nir: tuple[int, ...] = Field(min_length=1)
    description: str | None = None
    kind: Literal["rules"] = "rules"
