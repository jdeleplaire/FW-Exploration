"""Rendu d'une configuration système Gaia en commandes clish (ADR-0017)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Final

from fwaudit.model.policy import AdminAccess, Context, Device
from fwaudit.model.report import Severity
from fwaudit.model.secrets import marker
from fwaudit.renderers.checkpoint.state import RenderState
from fwaudit.vendors.checkpoint import EXT_DIGEST, EXT_LINE, EXT_LINES, join_words
from fwaudit.vendors.checkpoint_gaia import SNMP_V3, TELNET, facts_digest

FILENAME: Final = "gaia-configuration.txt"


def render(device: Device, state: RenderState) -> str:
    """Commandes de l'équipement.

    Lignes d'origine tant que rien n'a changé ; sinon, commandes régénérées depuis le NIR, suivies
    des commandes non interprétées.
    """
    if not device.contexts:
        return ""
    context = device.contexts[0]
    unread = [
        (_number(block.vendor_extensions.get(EXT_LINE)) + index, line)
        for block in context.unparsed
        for index, line in enumerate(block.text.split("\n"))
    ]
    if device.vendor_extensions.get(EXT_DIGEST) == facts_digest(device, context):
        raw = context.vendor_extensions.get(EXT_LINES)
        known = [
            (_number(entry[0]), str(entry[1]))
            for entry in (raw if isinstance(raw, list) else [])
            if isinstance(entry, list)
        ]
        lines = [line for _, line in sorted([*known, *unread], key=lambda item: item[0])]
    else:
        state.issue(
            Severity.WARNING,
            "gaia.regenerated",
            "Configuration modifiée depuis l'import : commandes régénérées ; les options non "
            "modélisées des commandes d'origine (version NTP, niveau syslog, port RADIUS…) "
            "prennent leur valeur par défaut.",
        )
        lines = [join_words(words) for words in _commands(device, context)]
        lines.extend(line for _, line in unread)
    return "\n".join(lines) + "\n"


def _number(value: object) -> int:
    return value if isinstance(value, int) else 0


def _commands(device: Device, context: Context) -> Iterator[list[str]]:
    yield ["set", "hostname", device.name]
    names = {}
    for interface in context.interfaces:
        names[interface.id] = interface.name
        prefix = ["set", "interface", interface.name]
        if interface.comment:
            yield [*prefix, "comments", interface.comment]
        yield [*prefix, "state", "on" if interface.enabled else "off"]
        for value in interface.addresses:
            address, _, length = value.partition("/")
            family = "ipv6" if ":" in address else "ipv4"
            yield [*prefix, f"{family}-address", address, "mask-length", length]
    for route in context.routes:
        ipv6 = ":" in route.destination
        destination = "default" if route.destination.endswith("/0") else route.destination
        target = (
            ["address", route.gateway]
            if route.gateway
            else ["logical", names.get(route.interface_id or "", "")]
        )
        priority = ["priority", str(route.metric)] if route.metric else []
        prefix = ["set", "ipv6", "static-route"] if ipv6 else ["set", "static-route"]
        yield [*prefix, destination, "nexthop", "gateway", *target, *priority, "on"]
    if context.admin_access is not None:
        yield from _admin(context.admin_access)


def _admin(admin: AdminAccess) -> Iterator[list[str]]:
    telnet = any(TELNET in service.protocols for service in admin.services)
    yield ["set", "net-access", "telnet", "on" if telnet else "off"]
    if admin.session_timeout_minutes is not None:
        yield ["set", "inactivity-timeout", str(admin.session_timeout_minutes)]
    if admin.banner:
        yield from (
            ["set", "message", "banner", "on", "line", "msgvalue", line]
            for line in admin.banner.split("\n")
        )
    else:
        yield ["set", "message", "banner", "off"]
    yield ["set", "ntp", "active", "on" if admin.ntp_servers else "off"]
    for index, server in enumerate(admin.ntp_servers):
        rank = "primary" if index == 0 else "secondary"
        yield ["set", "ntp", "server", rank, server, "version", "4"]
    for server in admin.syslog_servers:
        yield ["add", "syslog", "log-remote-address", server, "level", "info"]
    for index, server in enumerate(admin.aaa_servers, start=1):
        yield ["add", "aaa", "radius-servers", "priority", str(index), "host", server]
    yield from _snmp(admin)
    for account in admin.local_accounts:
        yield ["add", "user", account.name, "uid", "0"]
        if account.password is not None:
            yield ["set", "user", account.name, "password-hash", marker(account.password)]
        if account.role:
            yield ["add", "rba", "user", account.name, "roles", account.role]


def _snmp(admin: AdminAccess) -> Iterator[list[str]]:
    yield ["set", "snmp", "agent", "on" if admin.snmp_versions else "off"]
    if admin.snmp_versions:
        only_v3 = admin.snmp_versions == SNMP_V3
        yield ["set", "snmp", "agent-version", "v3-Only" if only_v3 else "any"]
    for reference in admin.snmp_communities:
        yield ["set", "snmp", "community", marker(reference), "read-only"]
