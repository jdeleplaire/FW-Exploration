"""Rendu Junos des interfaces, zones, routes et paramètres d'administration (ADR-0019)."""

from __future__ import annotations

import re
from itertools import pairwise
from typing import Final

from fwaudit.model.objects import Interface, Zone
from fwaudit.model.policy import AdminAccess, Route
from fwaudit.model.report import Severity
from fwaudit.model.secrets import marker, marker_fingerprint
from fwaudit.renderers.juniper.state import (
    MAX_NAME,
    Output,
    Section,
    Spot,
    Words,
    clean_name,
    distinct,
    text_words,
)
from fwaudit.vendors.juniper import (
    DEFAULT_PREFERENCE,
    EXT_INBOUND,
    EXT_INBOUND_DIGEST,
    INBOUND_SERVICES,
    MANAGEMENT_PORTS,
    SYSTEM_SERVICES,
    inbound_digest,
    source_lines,
    split_command,
)
from fwaudit.vendors.provenance import ranked_lines

_ZONE: Final = ("security", "zones", "security-zone")
_NATIVE_PORT: Final = re.compile(
    r"^(?:[a-z]{2}-\d+/\d+/\d+|(?:ae|fab|fxp|gr|ip|lo|reth|st)\d+|irb|vlan)$"
)
#: Options obligatoires de certains services.
_SERVICE_OPTIONS: Final = {"netconf": ("ssh",), "https": ("system-generated-certificate",)}

#: Début d'une ligne d'administration → nature du fait ; sa valeur est le mot suivant.
_ADMIN_HEADS: Final[dict[Words, str]] = {
    ("system", "login", "message"): "bannière",
    ("system", "login", "user"): "compte",
    ("system", "ntp", "server"): "ntp",
    ("system", "syslog", "host"): "syslog",
    ("system", "radius-server"): "aaa",
    ("system", "tacplus-server"): "aaa",
    ("snmp", "community"): "snmp",
}


def assign_interfaces(output: Output) -> None:
    """Noms d'interface logique Junos (``port.unité``)."""
    foreign = False
    used: set[str] = set()
    for interface in output.context.interfaces:
        name = interface.name
        port, _, unit = name.rpartition(".")
        if not output.native or not (port and unit.isdigit()):
            port, unit = (port, unit) if port and unit.isdigit() else (name, "0")
            foreign = foreign or not _NATIVE_PORT.match(port)
            port = re.sub(r"[^\w/-]+", "_", port, flags=re.ASCII)[:MAX_NAME]
            name = f"{port}.{unit}"
            while name in used:
                name = f"{distinct(port, {n.rpartition('.')[0] for n in used})}.{unit}"
        used.add(name)
        output.interfaces[interface.id] = name
    if foreign:
        output.state.issue(
            Severity.WARNING,
            "interface.names",
            f"« {output.context.name} » : les noms d'interface viennent de l'équipement "
            "d'origine, à remplacer par ceux du SRX cible (agrégats et VLAN compris).",
        )


def write_interfaces(output: Output) -> None:
    """Interfaces logiques, d'origine ou régénérées."""
    for interface in output.context.interfaces:
        if output.unchanged(interface):
            output.original(interface, Section.INTERFACE)
        elif not output.silent(interface):
            _write_interface(output, interface)


def _write_interface(output: Output, interface: Interface) -> None:
    port, _, unit = output.interfaces[interface.id].rpartition(".")
    facts: dict[Words, Words] = {}
    if interface.comment:
        facts["description", interface.comment] = ("description", text_words(interface.comment))
    if not interface.enabled:
        facts["disable",] = ("disable",)
    for address in interface.addresses:
        family = "inet6" if ":" in address else "inet"
        fact = ("family", family, "address", address)
        facts[fact] = fact
    if not facts:
        facts["family", "inet"] = ("family", "inet")
    path = ("interfaces", port, "unit", unit)
    spot = Spot(path, Section.INTERFACE, len(path))
    output.merge(interface, spot, facts, _interface_fact)


def _interface_fact(tail: Words) -> Words | None:
    match tail:
        case ["family", "inet" | "inet6", "address", _, *_]:
            return tail[:4]
        case ["description" | "disable", *_]:
            return tail
    return None


def write_zones(output: Output) -> None:
    """Zones et rattachement des interfaces."""
    for zone in output.context.zones:
        if output.unchanged(zone):
            output.original(zone, Section.ZONE)
        elif not output.silent(zone):
            _write_zone(output, zone)


def _write_zone(output: Output, zone: Zone) -> None:
    facts: dict[Words, Words] = {}
    if zone.comment:
        facts["description", zone.comment] = ("description", text_words(zone.comment))
    for interface_id in zone.interface_ids:
        fact = ("interfaces", output.interfaces[interface_id])
        facts[fact] = fact
    path = (*_ZONE, output.name(zone.id))
    if not facts:
        facts[()] = ()
    output.merge(zone, Spot(path, Section.ZONE, len(path)), facts, _zone_fact)


def _zone_fact(tail: Words) -> Words | None:
    match tail:
        case ["interfaces", name, *_]:
            return ("interfaces", name if "." in name else f"{name}.0")
        case ["description", *_]:
            return tail
    return None


# --- Routes ------------------------------------------------------------------------------------


def write_routes(output: Output) -> None:
    """Routes statiques ; plusieurs passerelles d'une destination partagent leurs options."""
    stated: dict[str, int] = {}  # préférence écrite par destination
    for route in output.context.routes:
        if output.unchanged(route):
            output.original(route, Section.ROUTE)
            for _, text in source_lines(route):
                words = split_command(text)
                if "preference" in words[:-1]:
                    stated[route.destination] = int(words[words.index("preference") + 1])
            continue
        hop = route.gateway or output.interfaces.get(route.interface_id or "")
        if hop is None:
            output.state.issue(
                Severity.LOSS,
                "route.unconverted",
                f"Route « {route.name} » vers {route.destination} : ni passerelle ni interface de "
                "sortie, non écrite.",
                route.id,
            )
            continue
        path = _route_path(route)
        origin = output.path_of(route)
        depth = origin.index("route") + 2 if "route" in origin else len(path)
        spot = Spot(path, Section.ROUTE, depth)
        output.merge(route, spot, {("next-hop",): ("next-hop", hop)}, _route_fact)
    for route in output.context.routes:
        wanted = route.metric or DEFAULT_PREFERENCE
        if route.destination not in stated and wanted != DEFAULT_PREFERENCE:
            stated[route.destination] = wanted
            output.line((*_route_path(route), "preference", str(wanted)), Section.ROUTE)
        elif stated.get(route.destination, DEFAULT_PREFERENCE) != wanted:
            output.state.issue(
                Severity.WARNING,
                "route.preference",
                f"Route « {route.name} » : sa priorité ({wanted}) diffère de celle des autres "
                "passerelles de la même destination, à écrire en « qualified-next-hop ».",
                route.id,
            )


def _route_path(route: Route) -> Words:
    table = ("rib", "inet6.0") if ":" in route.destination else ()
    return ("routing-options", *table, "static", "route", route.destination)


def _route_fact(tail: Words) -> Words | None:
    """Passerelle et préférence sont toujours réécrites, les autres options gardées."""
    known = tail[:1] and tail[0] in {"next-hop", "qualified-next-hop", "preference"}
    return ("ancien", *tail) if known else None


# --- Administration ----------------------------------------------------------------------------


def write_admin(output: Output) -> None:
    """Administration : services par interface, puis réglages globaux."""
    admin = output.context.admin_access
    if admin is None:
        return
    _write_inbound(output, admin)
    if output.unchanged(admin):
        output.original(admin, Section.SYSTEM)
        return
    wanted = _admin_facts(output, admin)
    found = _keep_admin(output, admin, wanted)
    for fact, tails in wanted.items():
        if fact in found:
            continue
        for tail in tails:
            output.line(tail, Section.SYSTEM, main=True)
        if not tails:
            output.state.issue(
                Severity.WARNING,
                "admin.incomplete",
                f"Administration : « {' '.join(fact)} » n'est pas écrit, il manque un paramètre "
                "propre à Junos.",
                admin.id,
            )


def _keep_admin(output: Output, admin: AdminAccess, wanted: dict[Words, list[Words]]) -> set[Words]:
    """Réécrit les lignes d'origine encore vraies et rend les faits qu'elles énoncent."""
    found: set[Words] = set()
    for rank, text in source_lines(admin):
        verb, *words = split_command(text)
        fact = _admin_fact(tuple(words))
        if verb == "set" and fact is not None and fact not in wanted:
            if words[:3] != ["system", "login", "class"]:
                continue
        elif fact is not None:
            found.add(fact)
        output.state.original([(rank, text)], Section.SYSTEM)
    return found


def _write_inbound(output: Output, admin: AdminAccess) -> None:
    """Services ouverts sur les interfaces des zones."""
    extensions = admin.vendor_extensions
    lines = ranked_lines(extensions.get(EXT_INBOUND))
    known = {name for zone in output.context.zones for name in _members(output, zone)}
    cited = {
        name if "." in name else f"{name}.0"
        for words in (split_command(text) for _, text in lines)
        for word, name in pairwise(words)
        if word == "interfaces"
    }
    if extensions.get(EXT_INBOUND_DIGEST) == inbound_digest(admin.services) and cited <= known:
        output.state.original(lines, Section.ZONE)
        return
    place = lines[0][0] if lines else None
    zones = {i: output.name(z.id) for z in output.context.zones for i in z.interface_ids}
    for service in admin.services:
        name = output.interfaces.get(service.interface_id, "")
        zone = zones.get(service.interface_id)
        unknown = [p for p in service.protocols if p not in INBOUND_SERVICES]
        for protocol in service.protocols if zone else ():
            if protocol not in unknown:
                path = (*_ZONE, zone or "", "interfaces", name, "host-inbound-traffic")
                output.line((*path, "system-services", protocol), Section.ZONE, place)
        managed = name.partition(".")[0] in MANAGEMENT_PORTS
        if unknown or (zone is None and not managed):
            services = ", ".join(unknown if zone else service.protocols)
            output.state.issue(
                Severity.WARNING,
                "admin.services",
                f"Interface « {name} » : service(s) d'administration non écrit(s) ({services}), "
                f"{'sans équivalent Junos' if zone else 'interface sans zone'}.",
                admin.id,
            )


def _members(output: Output, zone: Zone) -> list[str]:
    return [output.interfaces[interface_id] for interface_id in zone.interface_ids]


def _admin_facts(output: Output, admin: AdminAccess) -> dict[Words, list[Words]]:
    """Faits voulus et commandes qui les énoncent (aucune si un paramètre manque)."""
    system = ("system",)
    facts: dict[Words, list[Words]] = {}
    if admin.banner:
        facts["bannière", admin.banner] = [(*system, "login", "message", admin.banner)]
    for server in admin.ntp_servers:
        facts["ntp", server] = [(*system, "ntp", "server", server)]
    for server in admin.syslog_servers:
        facts["syslog", server] = [(*system, "syslog", "host", server, "any", "any")]
    for server in admin.aaa_servers:
        facts["aaa", server] = []
    for reference in admin.snmp_communities:
        community = ("snmp", "community", marker(reference), "authorization", "read-only")
        facts["snmp", reference.fingerprint] = [community]
    if "v3" in admin.snmp_versions and not output.native:
        facts["snmp", "v3"] = []
    facts.update(_account_facts(output, admin))
    if admin.session_timeout_minutes:
        minutes = str(admin.session_timeout_minutes)
        facts["délai", minutes] = [(*system, "login", "idle-timeout", minutes)]
    if not output.native:
        facts.update(_service_facts(admin))
    return facts


def _service_facts(admin: AdminAccess) -> dict[Words, list[Words]]:
    """Services à activer sur l'équipement, en plus de leur ouverture par interface."""
    protocols = {p for service in admin.services for p in service.protocols}
    return {
        ("service", protocol): [
            (
                "system",
                "services",
                *SYSTEM_SERVICES[protocol],
                *_SERVICE_OPTIONS.get(protocol, ()),
            )
        ]
        for protocol in sorted(protocols & set(SYSTEM_SERVICES))
    }


def _account_facts(output: Output, admin: AdminAccess) -> dict[Words, list[Words]]:
    facts: dict[Words, list[Words]] = {}
    for account in admin.local_accounts:
        facts["compte", account.name] = _account(output, account.name, account.role)
        password = marker(account.password) if account.password else None
        if password and facts["compte", account.name]:
            user = ("system", "login", "user", clean_name(account.name), "authentication")
            facts["compte", account.name].append((*user, "encrypted-password", password))
    return facts


def _account(output: Output, name: str, role: str | None) -> list[Words]:
    """Compte local ; sa classe est à choisir s'il vient d'un autre constructeur."""
    if name == "root":  # existe toujours, sans classe
        return []
    if not output.native:
        output.state.issue(
            Severity.WARNING,
            "admin.role",
            f"Compte « {name} » (rôle d'origine : {role or 'inconnu'}) écrit en lecture seule : "
            "choisir sa classe Junos.",
        )
        role = "read-only"
    return [("system", "login", "user", clean_name(name), "class", role or "read-only")]


def _admin_fact(words: Words) -> Words | None:
    """Fait énoncé par une ligne d'origine ; ``None`` si le NIR ne le porte pas."""
    if words[:2] == ("system", "root-authentication"):
        return ("compte", "root")
    if words[:2] == ("system", "login") and words[-2:-1] == ("idle-timeout",):
        return ("délai", words[-1])
    for head, label in _ADMIN_HEADS.items():
        if words[: len(head)] == head and len(words) > len(head):
            value = words[len(head)]
            return (label, marker_fingerprint(value) or "" if label == "snmp" else value)
    return None
