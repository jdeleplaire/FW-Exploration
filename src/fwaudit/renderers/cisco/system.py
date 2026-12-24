"""Rendu ASA des interfaces, routes et paramètres d'administration (ADR-0018)."""

from __future__ import annotations

import ipaddress
from itertools import pairwise
from typing import Final

from fwaudit.model.objects import Interface
from fwaudit.model.policy import AdminAccess, Route
from fwaudit.model.report import Severity
from fwaudit.model.secrets import marker, marker_fingerprint
from fwaudit.renderers.cisco.state import Chunk, Output, Section
from fwaudit.vendors.cisco import (
    EXT_EXTRA,
    EXT_SECURITY_LEVEL,
    netmask,
    source_lines,
)
from fwaudit.vendors.provenance import as_strings

MAX_METRIC: Final = 255
Fact = tuple[str, str]


def write_interfaces(output: Output) -> None:
    """Interfaces, d'origine ou régénérées."""
    foreign = False
    for interface in output.context.interfaces:
        if output.unchanged(interface):
            output.original(interface, Section.INTERFACE)
            continue
        foreign = foreign or not source_lines(interface)
        output.replace(interface, Section.INTERFACE, _interface_text(output, interface))
    if foreign:
        output.state.issue(
            Severity.WARNING,
            "interface.names",
            f"« {output.context.name} » : les noms physiques d'interface viennent de l'équipement "
            "d'origine, à remplacer par ceux du modèle Cisco cible.",
        )


def _interface_text(output: Output, interface: Interface) -> str:
    lines = [f"interface {interface.name}"]
    if interface.comment:
        lines.append(f" description {' '.join(interface.comment.split())[:200]}")
    if not interface.enabled:
        lines.append(" shutdown")
    nameif = output.nameifs.get(interface.id)
    if nameif is not None:
        level = interface.vendor_extensions.get(EXT_SECURITY_LEVEL)
        # Même niveau partout : aucun trafic n'est permis sans access-list.
        lines.extend([f" nameif {nameif}", f" security-level {level if level is not None else 0}"])
    extra = as_strings(interface.vendor_extensions.get(EXT_EXTRA))
    primary = False
    for text in interface.addresses:
        address = ipaddress.ip_interface(text)
        if isinstance(address, ipaddress.IPv6Interface):
            line = f" ipv6 address {address}"
        else:
            if primary:
                output.state.issue(
                    Severity.LOSS,
                    "interface.secondary",
                    f"Interface « {interface.name} » : adresse IPv4 secondaire {address} sans "
                    "équivalent ASA, non écrite.",
                    interface.id,
                )
                continue
            primary = True
            line = f" ip address {address.ip} {address.netmask}"
        if not any(item.startswith(line) for item in extra):
            lines.append(line)
    return "\n".join([*lines, *extra])


def write_routes(output: Output) -> None:
    """Routes statiques ; l'interface absente est déduite de la passerelle."""
    for route in output.context.routes:
        if output.unchanged(route):
            output.original(route, Section.ROUTE)
            continue
        nameif = output.nameifs.get(route.interface_id or "") or _interface_towards(output, route)
        if nameif is None or route.gateway is None:
            output.state.issue(
                Severity.LOSS,
                "route.unconverted",
                f"Route « {route.name} » vers {route.destination} : passerelle ou interface de "
                "sortie nommée absente, non écrite.",
                route.id,
            )
            continue
        command = "ipv6 route" if ":" in route.destination else "route"
        metric = min(max(route.metric, 1), MAX_METRIC)
        words = [command, nameif, netmask(route.destination), route.gateway, str(metric)]
        extra = route.vendor_extensions.get(EXT_EXTRA)
        words.extend([extra] if isinstance(extra, str) else [])
        output.replace(route, Section.ROUTE, " ".join(words))


def _interface_towards(output: Output, route: Route) -> str | None:
    """Interface dont le réseau contient la passerelle."""
    if route.gateway is None:
        return None
    gateway = ipaddress.ip_address(route.gateway)
    for interface in output.context.interfaces:
        for text in interface.addresses:
            network = ipaddress.ip_interface(text).network
            if gateway.version == network.version and gateway in network:
                return output.nameifs.get(interface.id)
    return None


# --- Administration ---------------------------------------------------------------------------


def write_admin(output: Output) -> None:
    """Administration : lignes d'origine encore vraies, puis faits nouveaux.

    Les lignes d'origine portent plus que le NIR (réseau source autorisé, options) : elles sont
    gardées une à une tant que le fait qu'elles décrivent figure encore dans le NIR.
    """
    admin = output.context.admin_access
    if admin is None:
        return
    if output.unchanged(admin):
        output.original(admin, Section.ADMIN)
        return
    aliases = _aliases(output)
    wanted = _facts(output, admin)
    found: set[Fact] = set()
    for rank, text in source_lines(admin):
        fact = _fact_of(text.split("\n")[0].split(), aliases)
        if fact is None or fact in wanted:
            output.chunks.append(Chunk(text, rank, Section.ADMIN))
            found.update([fact] if fact else [])
    for fact, line in wanted.items():
        if fact in found:
            continue
        if line is not None:
            output.new(Section.ADMIN, line)
        else:
            output.state.issue(
                Severity.WARNING,
                "admin.incomplete",
                f"Administration : « {fact[0]} {fact[1]} » n'est pas écrit, il manque un paramètre "
                "propre à l'ASA (réseau source, interface, clé).",
                admin.id,
            )


def _aliases(output: Output) -> dict[str, str]:
    """Alias ``name <adresse> <alias>`` du contexte."""
    lines = [text.split() for _, text in source_lines(output.context)]
    return {words[2]: words[1] for words in lines if words[0] == "name" and len(words) > 2}  # noqa: PLR2004


def _facts(output: Output, admin: AdminAccess) -> dict[Fact, str | None]:
    """Faits attendus et leur écriture (``None`` si un paramètre manque)."""
    wanted: dict[Fact, str | None] = {}
    for service in admin.services:
        nameif = output.nameifs.get(service.interface_id, "")
        for protocol in service.protocols:
            wanted[protocol, nameif] = None
    for line in (admin.banner or "").splitlines():
        wanted["banner", line] = f"banner login {line}".rstrip()
    for server in admin.ntp_servers:
        wanted["ntp", server] = f"ntp server {server}" if _is_address(server) else None
    for server in admin.syslog_servers:
        wanted["syslog", server] = None
    for server in admin.aaa_servers:
        wanted["aaa", server] = None
    for reference in admin.snmp_communities:
        text = marker(reference)
        wanted["snmp", reference.fingerprint] = f"snmp-server community {text}"
    for account in admin.local_accounts:
        fact = ("compte", account.name)
        password = marker(account.password) if account.password else None
        privilege = (account.role or "").removeprefix("privilege ")
        level = privilege if privilege.isdigit() else "1"
        wanted[fact] = (
            f"username {account.name} password {password} pbkdf2 privilege {level}"
            if password and " " not in account.name and not account.name.startswith("enable")
            else None
        )
    if admin.session_timeout_minutes is not None:
        minutes = min(max(admin.session_timeout_minutes, 1), 60)
        wanted["délai SSH", str(admin.session_timeout_minutes)] = f"ssh timeout {minutes}"
    return wanted


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _fact_of(words: list[str], aliases: dict[str, str]) -> Fact | None:
    """Fait décrit par une ligne d'origine ; ``None`` si le NIR ne le porte pas."""
    match words:
        case ["ssh", "timeout", minutes]:
            fact = ("délai SSH", minutes)
        case ["ssh" | "telnet" | "http" as command, _, _, interface] | [
            "ssh" | "telnet" | "http" as command,
            _,
            interface,
        ] if words[1] != "server":
            fact = ("https" if command == "http" else command, interface)
        case ["banner", _, *text]:
            fact = ("banner", " ".join(text))
        case ["ntp", "server", server, *_]:
            fact = ("ntp", aliases.get(server, server))
        case ["logging", "host", _, server, *_]:
            fact = ("syslog", aliases.get(server, server))
        case ["username", name, *_]:
            fact = ("compte", name)
        case _:
            return _keyword_fact(words, aliases)
    return fact


def _keyword_fact(words: list[str], aliases: dict[str, str]) -> Fact | None:
    """Fait annoncé par un mot-clé au milieu de la commande."""
    following = dict(pairwise(words))
    if words[:2] == ["enable", "password"]:
        level = following.get("level", "15")
        return "compte", "enable" if level == "15" else f"enable level {level}"
    if words[0] == "snmp-server" and "community" in following:
        return "snmp", marker_fingerprint(following["community"]) or ""
    if words[0] == "aaa-server" and "host" in following:
        return "aaa", aliases.get(following["host"], following["host"])
    return None
