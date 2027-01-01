"""Index d'un contexte NIR : résolution des références, détection des erreurs.

Le NIR est à plat : groupes et règles référencent des identifiants. L'index :

* vérifie que chaque référence existe **et désigne un élément du bon type** ;
* détecte les cycles dans les groupes d'adresses et de services ;
* résout une liste de références en ensemble d'adresses ou de services normalisé.

Un groupe dynamique n'est jamais résolu : il devient un élément opaque ``dynamic:<id>``.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from fwaudit.model import addresses, services
from fwaudit.model.base import NirElement
from fwaudit.model.objects import (
    AddressGroup,
    AddressObject,
    Application,
    RefList,
    ServiceGroup,
    ServiceObject,
)
from fwaudit.model.policy import Context, NatRule, SecurityRule


class NirReferenceError(ValueError):
    """Référence pendante, de mauvais type, ou cycle dans un groupe."""


def _by_id(elements: Iterable[NirElement]) -> dict[str, NirElement]:
    return {element.id: element for element in elements}


@dataclass
class ContextIndex:
    """Index des éléments d'un contexte, par catégorie de référence.

    Attributes:
        context: contexte indexé.
    """

    context: Context
    _kinds: dict[str, dict[str, NirElement]] = field(init=False)
    _address_sets: dict[str, addresses.AddressSet] = field(default_factory=dict)
    _service_sets: dict[str, services.ServiceSet] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Construit les tables d'éléments par catégorie de référence."""
        ctx = self.context
        self._kinds = {
            "interface": _by_id(ctx.interfaces),
            "zone": _by_id(ctx.zones),
            "address": _by_id((*ctx.addresses, *ctx.address_groups)),
            "service": _by_id((*ctx.services, *ctx.service_groups)),
            "application": _by_id(ctx.applications),
            "schedule": _by_id(ctx.schedules),
            "user": _by_id(ctx.user_groups),
            "profile": _by_id(ctx.security_profiles),
            "url_category": _by_id(ctx.url_categories),
            "log_profile": _by_id(ctx.log_profiles),
            "crypto_profile": _by_id(ctx.crypto_profiles),
            "ike_gateway": _by_id(ctx.ike_gateways),
        }

    # --- Vérification ------------------------------------------------------------------------

    def references(self) -> Iterator[tuple[str, str, str]]:
        """Toutes les références du contexte : (élément porteur, catégorie attendue, cible)."""
        yield from self._object_references()
        yield from self._vpn_references()
        yield from self._policy_references()

    def _object_references(self) -> Iterator[tuple[str, str, str]]:
        """Références des objets réseau, groupes et applications."""
        ctx = self.context
        for interface in ctx.interfaces:
            yield from _optional(interface.id, "zone", interface.zone_id)
        for zone in ctx.zones:
            yield from _many(zone.id, "interface", zone.interface_ids)
        for route in ctx.routes:
            yield from _optional(route.id, "interface", route.interface_id)
        for group in ctx.address_groups:
            yield from _many(group.id, "address", group.member_ids)
        for service_group in ctx.service_groups:
            yield from _many(service_group.id, "service", service_group.member_ids)
        for application in ctx.applications:
            yield from _many(application.id, "service", application.service_ids)
            yield from _many(application.id, "application", application.member_ids)
        for profile in ctx.security_profiles:
            yield from _many(profile.id, "profile", profile.member_ids)

    def _vpn_references(self) -> Iterator[tuple[str, str, str]]:
        """Références des passerelles et tunnels VPN."""
        for gateway in self.context.ike_gateways:
            yield from _many(gateway.id, "crypto_profile", gateway.crypto_profile_ids)
        for tunnel in self.context.vpn_tunnels:
            yield from _many(tunnel.id, "ike_gateway", tunnel.gateway_ids)
            yield from _optional(tunnel.id, "crypto_profile", tunnel.crypto_profile_id)

    def _policy_references(self) -> Iterator[tuple[str, str, str]]:
        """Références des bases de règles, du NAT et de l'administration."""
        ctx = self.context
        for rulebase in ctx.rulebases:
            yield from _optional(rulebase.id, "interface", rulebase.interface_id)
            for rule in rulebase.rules:
                yield from rule_references(rule)
        for nat_rulebase in ctx.nat_rulebases:
            for nat_rule in nat_rulebase.rules:
                yield from _nat_references(nat_rule)
        if ctx.admin_access is not None:
            for admin in ctx.admin_access.services:
                yield from _optional(ctx.admin_access.id, "interface", admin.interface_id)

    def problems(self) -> list[str]:
        """Références pendantes ou de mauvais type, et cycles de groupes."""
        found = [
            f"{owner} : référence {target} introuvable ou n'est pas de type « {kind} »"
            for owner, kind, target in self.references()
            if target not in self._kinds[kind]
        ]
        found.extend(self._cycles("address"))
        found.extend(self._cycles("service"))
        found.extend(self._cycles("application"))
        return found

    def _members(self, kind: str, element_id: str) -> tuple[str, ...]:
        element = self._kinds[kind].get(element_id)
        if isinstance(element, AddressGroup | ServiceGroup | Application):
            return element.member_ids
        return ()

    def _cycles(self, kind: str) -> list[str]:
        """Cycles dans les groupes d'une catégorie (parcours en profondeur tricolore)."""
        state: dict[str, int] = {}  # 1 : en cours, 2 : terminé
        found: list[str] = []

        def visit(node: str) -> None:
            state[node] = 1
            for member in self._members(kind, node):
                if state.get(member) == 1:
                    found.append(f"cycle dans les groupes : {node} → {member}")
                elif member not in state:
                    visit(member)
            state[node] = 2

        for node in self._kinds[kind]:
            if node not in state:
                visit(node)
        return found

    # --- Résolution --------------------------------------------------------------------------

    def resolve_addresses(self, refs: RefList) -> addresses.AddressSet:
        """Ensemble d'adresses désigné par une liste de références.

        Raises:
            NirReferenceError: référence inconnue ou cycle.
        """
        if refs == "any":
            return addresses.ANY
        return addresses.union_all(self._address(ref, ()) for ref in refs)

    def _address(self, ref: str, path: tuple[str, ...]) -> addresses.AddressSet:
        """Ensemble d'un objet ou groupe, calculé une seule fois."""
        if ref not in self._address_sets:
            self._address_sets[ref] = self._address_set(ref, path)
        return self._address_sets[ref]

    def _address_set(self, ref: str, path: tuple[str, ...]) -> addresses.AddressSet:
        element = self._lookup("address", ref, path)
        if isinstance(element, AddressObject):
            return element.to_set()
        if not isinstance(element, AddressGroup):  # pragma: no cover - garanti par la catégorie
            raise NirReferenceError(f"{ref} n'est pas un objet ou groupe d'adresses")
        if element.dynamic_filter is not None:
            return addresses.AddressSet(opaque=frozenset({f"dynamic:{element.id}"}))
        return addresses.union_all(self._address(m, (*path, ref)) for m in element.member_ids)

    def resolve_services(self, refs: RefList) -> services.ServiceSet:
        """Ensemble de services désigné par une liste de références.

        Raises:
            NirReferenceError: référence inconnue ou cycle.
        """
        if refs == "any":
            return services.ANY_SERVICE
        result = services.NO_SERVICE
        for ref in refs:
            result = result.union(self._service(ref, ()))
        return result

    def empty_services(self, refs: RefList) -> frozenset[str]:
        """Groupes de services sans contenu (introuvables ou vides) cités, même indirectement."""
        if refs == "any":
            return frozenset()
        found: set[str] = set()
        pending, seen = list(refs), set(refs)
        while pending:
            element = self._kinds["service"].get(pending.pop())
            if isinstance(element, ServiceGroup):
                if not element.member_ids:
                    found.add(element.id)
                pending.extend(m for m in element.member_ids if m not in seen)
                seen.update(element.member_ids)
        return frozenset(found)

    def _service(self, ref: str, path: tuple[str, ...]) -> services.ServiceSet:
        """Ensemble d'un objet ou groupe, calculé une seule fois."""
        if ref not in self._service_sets:
            self._service_sets[ref] = self._service_set(ref, path)
        return self._service_sets[ref]

    def _service_set(self, ref: str, path: tuple[str, ...]) -> services.ServiceSet:
        element = self._lookup("service", ref, path)
        if isinstance(element, ServiceObject):
            return element.to_set()
        if not isinstance(element, ServiceGroup):  # pragma: no cover - garanti par la catégorie
            raise NirReferenceError(f"{ref} n'est pas un objet ou groupe de services")
        result = services.NO_SERVICE
        for member in element.member_ids:
            result = result.union(self._service(member, (*path, ref)))
        return result

    def _lookup(self, kind: str, ref: str, path: tuple[str, ...]) -> NirElement:
        if ref in path:
            raise NirReferenceError(f"cycle dans les groupes : {' → '.join((*path, ref))}")
        element = self._kinds[kind].get(ref)
        if element is None:
            raise NirReferenceError(f"référence {ref} introuvable (type « {kind} »)")
        return element


def _optional(owner: str, kind: str, target: str | None) -> Iterator[tuple[str, str, str]]:
    if target is not None:
        yield owner, kind, target


def _many(owner: str, kind: str, targets: RefList) -> Iterator[tuple[str, str, str]]:
    if targets != "any":
        for target in targets:
            yield owner, kind, target


def rule_references(rule: SecurityRule) -> Iterator[tuple[str, str, str]]:
    """Références d'une règle de sécurité : (règle, catégorie attendue, cible)."""
    yield from _many(rule.id, "zone", rule.source_zones)
    yield from _many(rule.id, "zone", rule.destination_zones)
    yield from _many(rule.id, "address", rule.sources)
    yield from _many(rule.id, "address", rule.destinations)
    yield from _many(rule.id, "service", rule.services)
    yield from _many(rule.id, "application", rule.applications)
    yield from _many(rule.id, "user", rule.users)
    yield from _optional(rule.id, "schedule", rule.schedule_id)
    yield from _many(rule.id, "profile", rule.profile_ids)
    yield from _many(rule.id, "url_category", rule.url_categories)
    yield from _optional(rule.id, "log_profile", rule.log_profile_id)


def _nat_references(rule: NatRule) -> Iterator[tuple[str, str, str]]:
    yield from _many(rule.id, "zone", rule.source_zones)
    yield from _many(rule.id, "zone", rule.destination_zones)
    yield from _many(rule.id, "address", rule.original_sources)
    yield from _many(rule.id, "address", rule.original_destinations)
    yield from _many(rule.id, "service", rule.original_services)
    yield from _optional(rule.id, "address", rule.translated_source_id)
    yield from _optional(rule.id, "address", rule.translated_destination_id)
    yield from _optional(rule.id, "service", rule.translated_service_id)
