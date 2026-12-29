"""Adaptation d'un NIR d'un autre constructeur aux contraintes d'un format cible (ADR-0020).

Les renderers PAN-OS et FortiOS écrivent les noms tels quels, ce qui convient à l'aller-retour mais
pas à une conversion : deux objets de même nom, un nom refusé par le format cible ou une référence
vers un objet non écrit donnent une configuration fausse. Avant le rendu, ce module produit un NIR
équivalent où :

* les noms sont valides et uniques dans l'espace de noms du format cible ;
* les objets sans équivalent sont retirés des groupes et des règles. Une autorisation amputée est
  plus restreinte ; une règle dont un critère disparaît en entier, ou dont le refus se réduit, est
  écrite **inactive** ou signalée en point bloquant : rien n'est jamais élargi ;
* les groupes mêlant IPv4 et IPv6 sont séparés si le format l'exige.

Un document du constructeur cible n'est jamais modifié.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from typing import Any, Final, TypeVar

from fwaudit.model.base import NirElement, Vendor, make_id
from fwaudit.model.document import NirDocument, iter_elements
from fwaudit.model.objects import (
    AddressGroup,
    AddressObject,
    RefList,
    ServiceGroup,
)
from fwaudit.model.policy import Action, Context, NatRule, SecurityRule
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity

T = TypeVar("T", bound=NirElement)
IPV6_SUFFIX: Final = "_v6"
UNNAMED: Final = "sans-nom"
SHOWN = 5


@dataclass(frozen=True)
class Traits:
    """Contraintes d'un format cible.

    Attributes:
        vendor: constructeur cible.
        label: nom du format, pour le rapport.
        invalid: caractères refusés dans un nom.
        reserved: noms réservés, en minuscules.
        max_object: longueur maximale d'un nom d'objet.
        max_rule: longueur maximale d'un nom de règle.
        max_zone: longueur maximale d'un nom de zone.
        unsupported: raison pour laquelle un objet ne peut pas être écrit, ``None`` sinon.
        is_ipv6: famille d'un objet, si le format sépare les groupes IPv4 et IPv6.
    """

    vendor: Vendor
    label: str
    invalid: re.Pattern[str]
    reserved: frozenset[str]
    max_object: int
    max_rule: int
    max_zone: int
    unsupported: Callable[[NirElement], str | None]
    is_ipv6: Callable[[AddressObject], bool] | None = None


@dataclass(frozen=True)
class Localized:
    """Document adapté au format cible.

    Attributes:
        document: document à rendre.
        issues: points à ajouter au rapport.
        renamed: nom d'origine et nom écrit des éléments renommés, par identifiant.
    """

    document: NirDocument
    issues: list[ConversionIssue]
    renamed: dict[str, tuple[str, str]]

    def report(self, issues: Iterable[ConversionIssue]) -> ConversionReport:
        """Rapport de rendu citant les éléments par leur nom d'origine, connu de l'utilisateur."""
        return ConversionReport(issues=tuple(self._original(issue) for issue in issues))

    def _original(self, issue: ConversionIssue) -> ConversionIssue:
        names = self.renamed.get(issue.element_id or "")
        if names is None:
            return issue
        text = issue.explanation.replace(f"« {names[1]} »", f"« {names[0]} »", 1)
        return issue.model_copy(update={"explanation": text})


def localize(document: NirDocument, traits: Traits) -> Localized:
    """Adapte les équipements d'un autre constructeur que la cible."""
    result = Localized(document, [], {})
    if all(d.vendor is traits.vendor for d in document.devices):
        return result
    devices = []
    for device in document.devices:
        if device.vendor is traits.vendor:
            devices.append(device)
            continue
        contexts = []
        for context in device.contexts:
            adapted = _Localizer(context, traits, result.issues, result.renamed)
            contexts.append(adapted.run())
        # Version et modèle d'origine n'ont pas de sens chez le constructeur cible.
        update = {"contexts": tuple(contexts), "os_version": None, "model": None}
        devices.append(device.model_copy(update=update))
    return replace(result, document=document.model_copy(update={"devices": tuple(devices)}))


@dataclass
class _Localizer:
    """Adaptation d'un contexte."""

    context: Context
    traits: Traits
    issues: list[ConversionIssue]
    renamed: dict[str, tuple[str, str]]
    #: Références de remplacement ; liste vide pour un objet sans équivalent.
    refs: dict[str, tuple[str, ...]] = field(default_factory=dict)
    #: Objets sans équivalent, et groupes amputés, par identifiant.
    reduced: set[str] = field(default_factory=set)

    def run(self) -> Context:
        """Contexte adapté."""
        ctx = self.context
        address_groups = self._address_groups(self._groups(ctx.addresses, ctx.address_groups))
        service_groups = self._groups(ctx.services, ctx.service_groups)
        addresses = [a for a in ctx.addresses if self.refs.get(a.id, (a.id,))]
        services = [s for s in ctx.services if self.refs.get(s.id, (s.id,))]
        limit = self.traits.max_object
        used: set[str] = set()
        named = {
            "addresses": self._named(addresses, used, limit),
            "address_groups": self._named(address_groups, used, limit),
        }
        used = set()
        named["services"] = self._named(services, used, limit)
        named["service_groups"] = self._named(service_groups, used, limit)
        named["schedules"] = self._named(ctx.schedules, set(), limit)
        named["zones"] = self._named(ctx.zones, set(), self.traits.max_zone)
        rules: set[str] = set()
        nat_rules: set[str] = set()
        named["rulebases"] = tuple(
            b.model_copy(
                update={
                    "rules": self._named(
                        [self._security_rule(r) for r in b.rules], rules, self.traits.max_rule
                    )
                }
            )
            for b in ctx.rulebases
        )
        named["nat_rulebases"] = tuple(
            b.model_copy(
                update={
                    "rules": self._named(
                        [self._nat_rule(r) for r in b.rules], nat_rules, self.traits.max_rule
                    )
                }
            )
            for b in ctx.nat_rulebases
        )
        self._report_names()
        return ctx.model_copy(update=named)

    # --- Objets --------------------------------------------------------------------------------

    def _groups[G: (AddressGroup, ServiceGroup)](
        self, objects: Iterable[NirElement], groups: tuple[G, ...]
    ) -> list[G]:
        """Groupes réduits à leurs membres exprimables ; relève les objets sans équivalent."""
        elements: list[NirElement] = [*objects, *groups]
        for element in elements:
            reason = self.traits.unsupported(element)
            if reason is not None:
                self.refs[element.id] = ()
                self.reduced.add(element.id)
                text = f"« {element.name} » : {reason}, sans équivalent {self.traits.label}."
                self._issue(Severity.LOSS, "object.unsupported", text, element.id)
        # Un groupe peut en contenir d'autres : répété jusqu'à stabilité (au plus la profondeur).
        members = {g.id: g.member_ids for g in groups if g.id not in self.refs}
        changed = True
        while changed:
            changed = False
            for group_id, ids in members.items():
                kept = tuple(m for m in ids if self.refs.get(m, (m,)))
                touched = len(kept) < len(ids) or any(m in self.reduced for m in ids)
                if touched and group_id not in self.reduced:
                    self.reduced.add(group_id)
                    changed = True
                if ids and not kept and group_id not in self.refs:
                    self.refs[group_id] = ()
                    changed = True
        return [
            g.model_copy(update={"member_ids": self._kept(g.member_ids)})
            for g in groups
            if g.id not in self.refs
        ]

    def _kept(self, ids: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(m for m in ids if self.refs.get(m, (m,)))

    def _address_groups(self, groups: list[AddressGroup]) -> list[AddressGroup]:
        """Sépare les groupes mêlant IPv4 et IPv6 si le format cible l'exige."""
        is_ipv6 = self.traits.is_ipv6
        if is_ipv6 is None:
            return groups
        by_id = {g.id: g for g in groups}
        families = {a.id: {is_ipv6(a)} for a in self.context.addresses}

        def family(element_id: str) -> set[bool]:
            if element_id not in families:
                group = by_id.get(element_id)
                found = {f for m in (group.member_ids if group else ()) for f in family(m)}
                families[element_id] = found or {False}
            return families[element_id]

        mixed = {g.id for g in groups if len(family(g.id)) > 1}
        twin = {i: make_id("address_group", i, "ipv6") for i in mixed}
        found: list[AddressGroup] = []
        for group in groups:
            if group.id not in mixed:
                found.append(group)
                continue
            self.refs[group.id] = (group.id, twin[group.id])
            ipv4 = tuple(m for m in group.member_ids if False in family(m))
            ipv6 = tuple(twin.get(m, m) for m in group.member_ids if True in family(m))
            found.append(group.model_copy(update={"member_ids": ipv4}))
            name = f"{group.name}{IPV6_SUFFIX}"
            found.append(
                group.model_copy(update={"id": twin[group.id], "name": name, "member_ids": ipv6})
            )
        return found

    def _named(self, elements: Iterable[T], used: set[str], limit: int) -> tuple[T, ...]:
        """Éléments aux noms valides et uniques ; un nom déjà valide est servi en premier."""
        items = list(elements)
        names: dict[int, str] = {}
        cleaned = [clean_name(e.name, self.traits, limit) for e in items]
        order = sorted(range(len(items)), key=lambda i: cleaned[i] != items[i].name)
        for position in order:
            name = distinct(cleaned[position], used, limit)
            used.add(name.casefold())
            names[position] = name
            if name != items[position].name:
                self.renamed[items[position].id] = (items[position].name, name)
        return tuple(
            e if names[i] == e.name else e.model_copy(update={"name": names[i]})
            for i, e in enumerate(items)
        )

    def _report_names(self) -> None:
        """Signale les éléments renommés, avec quelques exemples."""
        mine = {e.id for e in iter_elements(self.context)}
        changed = [f"« {a} » devient « {b} »" for i, (a, b) in self.renamed.items() if i in mine]
        if changed:
            more = f" et {len(changed) - SHOWN} autre(s)" if len(changed) > SHOWN else ""
            self._issue(
                Severity.WARNING,
                "object.names",
                f"« {self.context.name} » : {len(changed)} nom(s) adapté(s) au format "
                f"{self.traits.label} : {', '.join(changed[:SHOWN])}{more}.",
            )
        if self.context.interfaces:
            self._issue(
                Severity.WARNING,
                "interface.names",
                f"« {self.context.name} » : les noms d'interface viennent de l'équipement "
                f"d'origine, à remplacer par ceux du modèle {self.traits.label} cible.",
            )

    # --- Règles --------------------------------------------------------------------------------

    def _replace(self, refs: RefList) -> tuple[RefList, bool, bool]:
        """Références adaptées ; critère réduit ; critère entièrement perdu."""
        if refs == "any":
            return refs, False, False
        kept = tuple(new for ref in refs for new in self.refs.get(ref, (ref,)))
        reduced = any(ref in self.reduced for ref in refs)
        return kept or "any", reduced, not kept

    def _security_rule(self, rule: SecurityRule) -> SecurityRule:
        update: dict[str, Any] = {}
        reduced: list[str] = []
        lost: list[str] = []
        for name, label, negated in (
            ("sources", "sources", rule.negate_source),
            ("destinations", "destinations", rule.negate_destination),
            ("services", "services", False),
        ):
            update[name], partial, whole = self._replace(getattr(rule, name))
            if whole or (partial and negated):
                lost.append(label)
            elif partial:
                reduced.append(label)
        if lost:
            update["enabled"] = False
            self._issue(
                Severity.BLOCKING,
                "policy.unsupported",
                f"Règle « {rule.name} » : critères sans équivalent {self.traits.label} "
                f"({', '.join(lost)}) ; écrite inactive. À reprendre à la main.",
                rule.id,
            )
        elif reduced:
            allows = rule.action is Action.ALLOW
            effect = (
                "elle autorise moins de trafic qu'à l'origine"
                if allows
                else "elle refuse moins de trafic qu'à l'origine ; à compléter à la main"
            )
            self._issue(
                Severity.LOSS if allows or not rule.enabled else Severity.BLOCKING,
                "policy.reduced",
                f"Règle « {rule.name} » : objets sans équivalent {self.traits.label} retirés "
                f"({', '.join(reduced)}) ; {effect}.",
                rule.id,
            )
        return rule.model_copy(update=update)

    def _nat_rule(self, rule: NatRule) -> NatRule:
        update: dict[str, Any] = {}
        incomplete = False
        for name in ("original_sources", "original_destinations", "original_services"):
            update[name], partial, _ = self._replace(getattr(rule, name))
            incomplete = incomplete or partial
        for name in ("translated_source_id", "translated_destination_id", "translated_service_id"):
            target = getattr(rule, name)
            if target is None:
                continue
            incomplete = incomplete or target in self.reduced
            replacement = self.refs.get(target, (target,))
            update[name] = replacement[0] if replacement else None
        if incomplete:
            update["enabled"] = False
            self._issue(
                Severity.LOSS,
                "nat.unsupported",
                f"Règle NAT « {rule.name} » : objets sans équivalent {self.traits.label} ; écrite "
                "inactive. À reprendre à la main.",
                rule.id,
            )
        return rule.model_copy(update=update)

    def _issue(
        self, severity: Severity, feature: str, explanation: str, element_id: str | None = None
    ) -> None:
        self.issues.append(
            ConversionIssue(
                element_id=element_id, feature=feature, severity=severity, explanation=explanation
            )
        )


def clean_name(name: str, traits: Traits, limit: int) -> str:
    """Nom accepté par le format cible : caractères refusés remplacés, longueur bornée."""
    cleaned = traits.invalid.sub("_", name.strip())
    if cleaned != name:
        plain = unicodedata.normalize("NFKD", name.strip()).encode("ascii", "ignore").decode()
        cleaned = traits.invalid.sub("_", plain)
    cleaned = cleaned[:limit].strip() or UNNAMED
    if cleaned.casefold() in traits.reserved or not cleaned[0].isalnum():
        cleaned = f"x-{cleaned}"[:limit].strip()
    return cleaned


def distinct(name: str, used: set[str], limit: int) -> str:
    """Nom non encore utilisé (casse ignorée), suffixé au besoin."""
    candidate, number = name, 1
    while candidate.casefold() in used:
        number += 1
        suffix = f"_{number}"
        candidate = name[: limit - len(suffix)] + suffix
    return candidate
