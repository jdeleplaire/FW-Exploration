"""État d'analyse Check Point et construction des contextes NIR (ADR-0017).

Chaque passerelle reçoit son propre contexte : les objets que sa politique utilise y sont
convertis à la demande, une seule fois, avec un identifiant propre au contexte.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import JsonValue

from fwaudit.model import addresses as address_sets
from fwaudit.model import services as service_sets
from fwaudit.model.addresses import AddressSet
from fwaudit.model.base import SourceRef, make_id
from fwaudit.model.objects import (
    AddressGroup,
    AddressObject,
    Application,
    Interface,
    Schedule,
    ServiceGroup,
    ServiceObject,
    UserGroup,
    Zone,
)
from fwaudit.model.policy import Context, NatRulebase, Rulebase, UnparsedBlock
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.model.services import ServiceSet
from fwaudit.parsers.checkpoint.bag import Bag


@dataclass
class ParseState:
    """État partagé d'une analyse.

    Attributes:
        filename: nom du fichier importé.
        bag: éléments triés du fichier.
        issues: points relevés.
        converted: identifiants des objets repris dans au moins une passerelle.
    """

    filename: str
    bag: Bag
    issues: list[ConversionIssue] = field(default_factory=list)
    converted: set[str] = field(default_factory=set)
    _seen: set[tuple[str, str]] = field(default_factory=set)

    def issue(
        self,
        severity: Severity,
        feature: str,
        explanation: str,
        element_id: str | None = None,
    ) -> None:
        """Ajoute un point au rapport, une seule fois (un objet sert à plusieurs passerelles)."""
        if (feature, explanation) in self._seen:
            return
        self._seen.add((feature, explanation))
        self.issues.append(
            ConversionIssue(
                element_id=element_id, feature=feature, severity=severity, explanation=explanation
            )
        )

    def source(self) -> SourceRef:
        """Référence d'origine : le fichier (les documents JSON n'ont pas de ligne utile)."""
        return SourceRef(file=self.filename)


@dataclass(frozen=True)
class Ref:
    """Objet converti : nature (table du NIR) et identifiant."""

    kind: str
    element_id: str


@dataclass
class ContextBuilder:
    """Accumulateur des éléments d'un contexte avant validation.

    Attributes:
        context_id: identifiant du contexte.
        name: nom du contexte.
        kind: nature (``gateway``, ``policy-package`` ou ``domain``).
        domain: domaine dans lequel résoudre les noms.
        state: état d'analyse.
    """

    context_id: str
    name: str
    kind: str
    domain: str
    state: ParseState
    extensions: dict[str, JsonValue] = field(default_factory=dict)
    interfaces: list[Interface] = field(default_factory=list)
    zones: list[Zone] = field(default_factory=list)
    addresses: list[AddressObject] = field(default_factory=list)
    address_groups: list[AddressGroup] = field(default_factory=list)
    services: list[ServiceObject] = field(default_factory=list)
    service_groups: list[ServiceGroup] = field(default_factory=list)
    applications: list[Application] = field(default_factory=list)
    schedules: list[Schedule] = field(default_factory=list)
    user_groups: list[UserGroup] = field(default_factory=list)
    rulebases: list[Rulebase] = field(default_factory=list)
    nat_rulebases: list[NatRulebase] = field(default_factory=list)
    unparsed: list[UnparsedBlock] = field(default_factory=list)
    refs: dict[str, Ref] = field(default_factory=dict)
    address_values: dict[str, AddressSet] = field(default_factory=dict)
    service_values: dict[str, ServiceSet] = field(default_factory=dict)
    approximated: set[str] = field(default_factory=set)

    def make(self, kind: str, *parts: str) -> str:
        """Identifiant NIR d'un élément du contexte."""
        return make_id(kind, self.context_id, "\x1f".join(parts))

    # --- Enregistrement (avec l'ensemble de valeurs, utile aux intersections) ------------------

    def add_address(self, item: AddressObject) -> str:
        """Ajoute un objet adresse."""
        if item.id not in self.address_values:
            self.addresses.append(item)
            self.address_values[item.id] = item.to_set()
        return item.id

    def add_address_group(self, item: AddressGroup) -> str:
        """Ajoute un groupe d'adresses (ses membres sont déjà enregistrés)."""
        if item.id not in self.address_values:
            self.address_groups.append(item)
            self.address_values[item.id] = (
                self.address_union(item.member_ids)
                if item.dynamic_filter is None
                else AddressSet(opaque=frozenset({f"dynamic:{item.id}"}))
            )
        return item.id

    def add_service(self, item: ServiceObject) -> str:
        """Ajoute un objet service."""
        if item.id not in self.service_values:
            self.services.append(item)
            self.service_values[item.id] = item.to_set()
        return item.id

    def add_service_group(self, item: ServiceGroup, *, opaque: bool = False) -> str:
        """Ajoute un groupe de services ; ``opaque`` se propage aux groupes qui le contiennent."""
        if item.id not in self.service_values:
            self.service_groups.append(item)
            self.service_values[item.id] = self.service_union(item.member_ids)
            if opaque or any(member in self.approximated for member in item.member_ids):
                self.approximated.add(item.id)
        return item.id

    def address_union(self, ids: tuple[str, ...]) -> AddressSet:
        """Réunion des adresses de plusieurs éléments."""
        result = address_sets.NONE
        for element_id in ids:
            result = result.union(self.address_values[element_id])
        return result

    def service_union(self, ids: tuple[str, ...]) -> ServiceSet:
        """Réunion des services de plusieurs éléments."""
        result = service_sets.NO_SERVICE
        for element_id in ids:
            result = result.union(self.service_values[element_id])
        return result

    def build(self) -> Context:
        """Contexte NIR validé."""
        return Context(
            id=self.context_id,
            name=self.name,
            kind=self.kind,
            vendor_extensions=self.extensions,
            interfaces=tuple(self.interfaces),
            zones=tuple(self.zones),
            addresses=tuple(self.addresses),
            address_groups=tuple(self.address_groups),
            services=tuple(self.services),
            service_groups=tuple(self.service_groups),
            applications=tuple(self.applications),
            schedules=tuple(self.schedules),
            user_groups=tuple(self.user_groups),
            rulebases=tuple(self.rulebases),
            nat_rulebases=tuple(self.nat_rulebases),
            unparsed=tuple(self.unparsed),
        )
