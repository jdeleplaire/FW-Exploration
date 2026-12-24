"""Interfaces, zones, routes et administration d'un contexte Junos (ADR-0019)."""

from __future__ import annotations

import ipaddress
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import Interface, SecretRef, Zone
from fwaudit.model.policy import AdminAccess, AdminService, LocalAccount, Route
from fwaudit.model.report import Severity
from fwaudit.model.secrets import make_secret_ref, marker_fingerprint
from fwaudit.parsers.juniper.builder import ContextBuilder
from fwaudit.parsers.juniper.lexer import Statement
from fwaudit.parsers.juniper.tree import Node, own_statements, take
from fwaudit.vendors.juniper import (
    DEFAULT_PREFERENCE,
    EXT_INBOUND,
    EXT_INBOUND_DIGEST,
    EXT_NO_SCREEN,
    EXT_PACKET_MODE,
    EXT_ROOT_LOGIN,
    EXT_SERVICES_ONLY,
    EXT_SOURCE,
    HOST_ZONE,
    INBOUND_SERVICES,
    MANAGEMENT_PORTS,
    SYSTEM_SERVICES,
    inbound_digest,
)

_ALL: Final = frozenset({"all", "any-service"})


def read_interfaces(ctx: ContextBuilder) -> None:
    """Lit les interfaces logiques (``ge-0/0/0.0``), adresses IPv4 et IPv6 comprises."""
    for port in ctx.root.get("interfaces").active():
        for unit in port.get("unit").active():
            name = f"{port.word}.{unit.word}"
            addresses = [
                value
                for family in ("inet", "inet6")
                for value in unit.values("family", family, "address")
                if _is_interface_address(name, value, ctx)
            ]
            statements = own_statements([unit])
            ctx.interfaces[name] = Interface(
                id=ctx.make("interface", name),
                name=name,
                addresses=tuple(addresses),
                enabled=not (port.has("disable") or unit.has("disable")),
                comment=unit.value("description"),
                source_ref=ctx.state.source(statements),
                vendor_extensions=take(statements),
            )


def _is_interface_address(name: str, value: str, ctx: ContextBuilder) -> bool:
    try:
        ipaddress.ip_interface(value)
    except ValueError:
        ctx.state.issue(
            Severity.WARNING,
            "interface.address",
            f"Interface « {name} » : une adresse n'est pas comprise, elle est ignorée.",
        )
        return False
    return True


# --- Zones -------------------------------------------------------------------------------------


def read_zones(ctx: ContextBuilder) -> None:
    """Lit les zones et le rattachement des interfaces."""
    unscreened: list[JsonValue] = []
    for node in ctx.root.get("security", "zones", "security-zone").active():
        names = node.values("interfaces")
        ids: list[str] = []
        for name in names:
            if name in _ALL:
                ctx.state.issue(
                    Severity.WARNING,
                    "zone.all_interfaces",
                    f"Zone « {node.word} » : « interfaces {name} » lui rattache toute interface "
                    "sans zone ; ce rattachement n'est pas détaillé.",
                )
                continue
            ids.append(ctx.interface(name))
        zone_id = ctx.make("zone", node.word)
        statements = own_statements([node], [node.get("address-book"), *_inbound_nodes(node)])
        ctx.zones[node.word] = Zone(
            id=zone_id,
            name=node.word,
            interface_ids=tuple(dict.fromkeys(ids)),
            comment=node.value("description"),
            source_ref=ctx.state.source(statements),
            vendor_extensions=take(statements),
        )
        for name, interface in ctx.interfaces.items():
            if interface.id in ids:
                ctx.interfaces[name] = interface.model_copy(update={"zone_id": zone_id})
        if not node.has("screen") and node.word != HOST_ZONE:
            unscreened.append(node.word)
    if unscreened:
        ctx.extensions[EXT_NO_SCREEN] = unscreened


def _inbound_nodes(zone: Node) -> list[Node]:
    """Instructions ``host-inbound-traffic`` d'une zone et de ses interfaces."""
    holders = [zone, *zone.get("interfaces").active()]
    return [holder.get("host-inbound-traffic", "system-services") for holder in holders]


# --- Routes ------------------------------------------------------------------------------------


def read_routes(ctx: ContextBuilder) -> None:
    """Lit les routes statiques de l'instance principale (une route par passerelle)."""
    options = ctx.root.get("routing-options")
    for parent in (options, options.get("rib", "inet6.0")):
        for node in parent.get("static", "route").active():
            _route(ctx, node)


def _route(ctx: ContextBuilder, node: Node) -> None:
    preference = _number(node.values("preference")) or DEFAULT_PREFERENCE
    hops = [(name, n) for name in ("next-hop", "qualified-next-hop") for n in _hops(node, name)]
    if not hops:  # discard, reject, next-table : le NIR n'a pas de route sans passerelle
        ctx.state.issue(
            Severity.INFO,
            "route.special",
            f"Route « {node.word} » sans passerelle (rejet ou autre table) : conservée telle "
            "quelle, non analysée.",
        )
        return
    try:
        destination = str(ipaddress.ip_network(node.word, strict=False))
    except ValueError:
        return
    others = own_statements([node], [hop for _, hop in hops])
    for position, (_, hop) in enumerate(hops):
        statements = [*own_statements([hop]), *(others if position == 0 else [])]
        gateway = hop.word if _is_address(hop.word) else None
        own = _number(hop.options(("preference",)).get("preference"))
        ctx.routes.append(
            Route(
                id=ctx.make("route", node.word, hop.word),
                name=f"{node.word} via {hop.word}",
                destination=destination,
                gateway=gateway,
                interface_id=None if gateway else ctx.interface(hop.word),
                metric=own or preference,
                source_ref=ctx.state.source(statements),
                vendor_extensions=take(sorted(statements, key=lambda s: s.rank)),
            )
        )


def _hops(node: Node, word: str) -> list[Node]:
    return node.get(word).active()


def _number(words: list[str] | None) -> int | None:
    return int(words[0]) if words and words[0].isdigit() else None


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


# --- Administration ----------------------------------------------------------------------------


class AdminReader:
    """Lecture de l'administration : services, comptes, journalisation, supervision."""

    def __init__(self, ctx: ContextBuilder, system: Node, *, main: bool) -> None:
        """Prépare la lecture.

        Args:
            ctx: contexte en construction.
            system: instructions ``system`` de l'instance principale.
            main: vrai pour l'instance principale, qui seule porte les réglages globaux.
        """
        self.ctx = ctx
        self.system = system
        self.main = main

    def read(self) -> None:
        """Construit l'accès d'administration, s'il y a de quoi en décrire un."""
        services, inbound = self._services()
        if not self.main:
            if services:
                self.ctx.admin_access = self._access(services, inbound, [])
            return
        root = self.ctx.root
        nodes = [
            self.system.get("services"),
            self.system.get("login"),
            self.system.get("root-authentication"),
            self.system.get("ntp"),
            self.system.get("syslog", "host"),
            self.system.get("radius-server"),
            self.system.get("tacplus-server"),
            root.get("snmp"),
        ]
        statements = own_statements(nodes)
        if services or statements:
            self.ctx.admin_access = self._access(services, inbound, statements)

    def _access(
        self,
        services: list[AdminService],
        inbound: list[Statement],
        statements: list[Statement],
    ) -> AdminAccess:
        extensions = take(statements)
        extensions[EXT_INBOUND] = take(inbound)[EXT_SOURCE]
        extensions[EXT_INBOUND_DIGEST] = inbound_digest(tuple(services))
        root_login = self.system.value("services", "ssh", "root-login")
        if self.main and root_login == "allow":
            extensions[EXT_ROOT_LOGIN] = root_login
        main = self.main
        if not main:
            extensions[EXT_SERVICES_ONLY] = True
        return AdminAccess(
            id=self.ctx.make("admin_access", "system"),
            name="administration",
            services=tuple(services),
            banner=self.system.value("login", "message") if main else None,
            aaa_servers=tuple(
                name
                for kind in ("radius-server", "tacplus-server")
                for name in (self.system.values(kind) if main else [])
            ),
            ntp_servers=tuple(self.system.values("ntp", "server") if main else []),
            syslog_servers=tuple(self.system.values("syslog", "host") if main else []),
            snmp_versions=tuple(self._snmp_versions() if main else []),
            snmp_communities=tuple(self._communities() if main else []),
            local_accounts=tuple(self._accounts() if main else []),
            session_timeout_minutes=self._timeout() if main else None,
            source_ref=self.ctx.state.source([*statements, *inbound]),
            vendor_extensions=extensions,
        )

    # --- Services ------------------------------------------------------------------------------

    def _services(self) -> tuple[list[AdminService], list[Statement]]:
        """Services qui répondent sur chaque interface.

        Un service d'administration répond s'il est admis par la zone (ou par l'interface, dont
        le réglage remplace celui de la zone) **et** activé sous ``system services``.
        """
        found: list[AdminService] = []
        nodes: list[Node] = []
        for zone in self.ctx.root.get("security", "zones", "security-zone").active():
            nodes.extend(_inbound_nodes(zone))
            shared = _allowed(zone.get("host-inbound-traffic", "system-services"))
            for item in zone.get("interfaces").active():
                if item.word in _ALL:
                    continue
                own = item.has("host-inbound-traffic")
                allowed = (
                    _allowed(item.get("host-inbound-traffic", "system-services")) if own else shared
                )
                protocols = tuple(name for name in allowed if self._enabled(name))
                if protocols:
                    interface_id = self.ctx.interface(item.word)
                    found.append(AdminService(interface_id=interface_id, protocols=protocols))
        for name, interface in self.ctx.interfaces.items():
            if name.partition(".")[0] in MANAGEMENT_PORTS and interface.zone_id is None:
                enabled = tuple(s for s in sorted(SYSTEM_SERVICES) if self._enabled(s))
                if enabled and self.system.has("services"):
                    found.append(AdminService(interface_id=interface.id, protocols=enabled))
        return found, own_statements(nodes)

    def _enabled(self, name: str) -> bool:
        """Service activé ; sans section ``system services``, le fichier ne permet pas d'exclure."""
        path = SYSTEM_SERVICES.get(name)
        return path is None or not self.system.has("services") or self.system.has("services", *path)

    # --- Réglages globaux ----------------------------------------------------------------------

    def _snmp_versions(self) -> list[str]:
        snmp = self.ctx.root.get("snmp")
        return [
            *(["v2c"] if snmp.has("community") else []),
            *(["v3"] if snmp.has("v3") else []),
        ]

    def _communities(self) -> list[SecretRef]:
        return [
            self._secret("snmp_community", "snmp community", text)
            for text in self.ctx.root.values("snmp", "community")
        ]

    def _secret(self, kind: str, location: str, text: str) -> SecretRef:
        return make_secret_ref(self.ctx.state.key, kind, location, text)

    def _accounts(self) -> list[LocalAccount]:
        """Comptes locaux, ``root`` compris."""
        login = self.system.get("login", "user")
        accounts = [
            LocalAccount(
                name=user.word,
                role=user.value("class"),
                password=self._password(user.get("authentication"), f"login user {user.word}"),
            )
            for user in login.active()
        ]
        root = self.system.get("root-authentication")
        if root.children:
            password = self._password(root, "root-authentication")
            accounts.append(LocalAccount(name="root", role="super-user", password=password))
        return accounts

    def _password(self, node: Node, location: str) -> SecretRef | None:
        text = node.value("encrypted-password")
        if text is None or marker_fingerprint(text) is None:
            return None
        return self._secret("password", location, text)

    def _timeout(self) -> int | None:
        """Délai d'inactivité : réglage global, ou le plus long des classes utilisées.

        Vaut ``None`` si une classe utilisée n'en fixe aucun : la session ne se ferme pas seule.
        """
        login = self.system.get("login")
        shared = login.value("idle-timeout")
        if shared is not None and shared.isdigit():
            return int(shared)
        classes = {user.value("class") for user in login.get("user").active()}
        delays = [login.value("class", name or "", "idle-timeout") for name in classes]
        numbers = [int(delay) for delay in delays if delay is not None and delay.isdigit()]
        return max(numbers) if numbers and len(numbers) == len(delays) else None


def _allowed(node: Node) -> list[str]:
    """Services admis par un bloc ``system-services``, « all » et exceptions développés."""
    names = {child.word for child in node.active() if not child.has("except")}
    excluded = {child.word for child in node.active() if child.has("except")}
    if names & _ALL:
        names = (names - _ALL) | INBOUND_SERVICES
    return sorted(names - excluded)


# --- Points d'attention ------------------------------------------------------------------------


def report_modes(ctx: ContextBuilder) -> None:
    """Modes de fonctionnement qui changent la portée de la politique."""
    families = ctx.root.get("security", "forwarding-options", "family")
    packet = [f.word for f in families.active() if f.value("mode") == "packet-based"]
    if packet:
        ctx.extensions[EXT_PACKET_MODE] = list(packet)
        ctx.state.issue(
            Severity.WARNING,
            "policy.packet_mode",
            f"« {ctx.name} » : mode paquet pour {', '.join(packet)}. L'équipement n'applique "
            "aucune politique de sécurité à ce trafic.",
        )
    if ctx.root.get("firewall").children:
        ctx.state.issue(
            Severity.WARNING,
            "firewall.filter",
            f"« {ctx.name} » : filtres sans état (« firewall ») présents. Ils peuvent refuser du "
            "trafic avant la politique ; ils sont conservés, pas analysés.",
        )
    if ctx.root.get("routing-instances").children:
        ctx.state.issue(
            Severity.WARNING,
            "routing.instances",
            f"« {ctx.name} » : instances de routage présentes. Leurs routes ne sont pas analysées.",
        )
