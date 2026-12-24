"""Interfaces, routes statiques et administration ASA/FTD vers le NIR (ADR-0018)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import Interface, SecretRef, Zone
from fwaudit.model.policy import AdminAccess, AdminService, LocalAccount, Route
from fwaudit.model.report import Severity
from fwaudit.model.secrets import make_secret_ref
from fwaudit.parsers.cisco.blocks import Block
from fwaudit.parsers.cisco.builder import ContextBuilder, source_ext
from fwaudit.parsers.cisco.objects import ObjectReader
from fwaudit.vendors.cisco import (
    EXT_ADMIN_ANY,
    EXT_EXTRA,
    EXT_IMPLICIT_PERMIT,
    EXT_SECURITY_LEVEL,
    EXT_SHARED_ADMIN,
    LOG_LEVELS,
)

DEFAULT_SSH_TIMEOUT: Final = 5
MAX_SECURITY_LEVEL: Final = 100
_AAA_HOST: Final = re.compile(r"^aaa-server \S+ (?:\(\S+\) )?host (\S+)")


# --- Interfaces -------------------------------------------------------------------------------


@dataclass
class InterfaceDraft:
    """Interface en cours de lecture."""

    nameif: str | None = None
    level: int | None = None
    addresses: list[str] = field(default_factory=list)
    enabled: bool = True
    comment: str | None = None
    extra: list[JsonValue] = field(default_factory=list)


def _read_interface(block: Block, objects: ObjectReader) -> InterfaceDraft:
    """Lit les sous-commandes ; ce qui n'est pas compris est gardé tel quel."""
    draft = InterfaceDraft()
    for child in block.children:
        words = child.split()
        match words:
            case ["nameif", name]:
                draft.nameif = name
            case ["security-level", level] if level.isdigit():
                draft.level = min(int(level), MAX_SECURITY_LEVEL)
            case ["shutdown"]:
                draft.enabled = False
            case ["description", *_]:
                draft.comment = child.strip().removeprefix("description").strip() or None
            case ["no", "nameif" | "security-level" | "ip", *_]:
                pass  # valeurs par défaut affichées par l'équipement
            case _ if not _read_address(draft, words, objects):
                draft.extra.append(child)
    return draft


def _read_address(draft: InterfaceDraft, words: list[str], objects: ObjectReader) -> bool:
    """Adresse d'interface ; faux si la ligne porte autre chose, ou plus (adresse de secours)."""
    match words:
        case ["ip", "address", address, mask, *rest]:
            text = f"{objects.aliases.get(address, address)}/{mask}"
        case ["ipv6", "address", text, *rest]:
            pass
        case _:
            return False
    return _add_address(draft, text) and not rest


def _add_address(draft: InterfaceDraft, text: str) -> bool:
    try:
        value = str(ipaddress.ip_interface(text))
    except ValueError:
        return False
    if value not in draft.addresses:
        draft.addresses.append(value)
    return True


def read_interfaces(ctx: ContextBuilder, objects: ObjectReader, blocks: list[Block]) -> None:
    """Interfaces ; chaque interface nommée (``nameif``) devient aussi une zone."""
    names: set[str] = set()
    for block in blocks:
        words = block.words
        if words[0] != "interface" or len(words) != 2 or words[1] in names:  # noqa: PLR2004
            continue
        names.add(words[1])
        draft = _read_interface(block, objects)
        interface_id = ctx.make("interface", words[1])
        zone_id = None
        if draft.nameif is not None and draft.nameif not in ctx.zones:
            zone_id = ctx.make("zone", draft.nameif)
            ctx.zones[draft.nameif] = Zone(
                id=zone_id,
                name=draft.nameif,
                interface_ids=(interface_id,),
                source_ref=ctx.state.source([block]),
            )
            hosts = [a for a in draft.addresses if ":" not in a] or draft.addresses
            if hosts:
                objects.interface_hosts[draft.nameif] = hosts[0].split("/")[0]
        extensions = source_ext([block])
        if draft.extra:
            extensions[EXT_EXTRA] = draft.extra
        if draft.level is not None:
            extensions[EXT_SECURITY_LEVEL] = draft.level
        ctx.interfaces.append(
            Interface(
                id=interface_id,
                name=words[1],
                addresses=tuple(draft.addresses),
                enabled=draft.enabled,
                zone_id=zone_id,
                comment=draft.comment,
                source_ref=ctx.state.source([block]),
                vendor_extensions=extensions,
            )
        )


def report_implicit_permits(ctx: ContextBuilder, blocks: list[Block]) -> None:
    """Signale le trafic permis par le seul niveau de sécurité.

    Sans access-list entrante ni globale, un ASA laisse passer les connexions vers les interfaces
    de niveau inférieur (et de même niveau avec ``same-security-traffic``). Aucune règle ne le
    montre : le contexte porte la liste, reprise par l'audit et par les conversions.
    """
    heads = {b.head for b in blocks}
    filtered = {b.words[4] for b in blocks if _is_inbound(b)}
    if any(h.startswith("access-group ") and h.endswith(" global") for h in heads):
        return
    same = "same-security-traffic permit inter-interface" in heads
    zones = {zone.id: zone.name for zone in ctx.zones.values()}
    active = [i for i in ctx.interfaces if i.zone_id and i.enabled]
    levels = {zones[i.zone_id or ""]: _level(i) for i in active}
    found: list[JsonValue] = []
    for name, level in levels.items():
        lower = [
            other
            for other, value in levels.items()
            if other != name and (value < level or (same and value == level))
        ]
        if name not in filtered and lower:
            found.append(f"{name} → {', '.join(lower)}")
    if found:
        ctx.extensions[EXT_IMPLICIT_PERMIT] = found
        ctx.state.issue(
            Severity.WARNING,
            "policy.security_level",
            "Trafic permis sans aucune règle, par le seul niveau de sécurité : "
            f"{' ; '.join(map(str, found))}.",
        )


def _is_inbound(block: Block) -> bool:
    words = block.words
    return (
        words[0] == "access-group"
        and words[2:4] == ["in", "interface"]
        and len(words) > 4  # noqa: PLR2004 - access-group <acl> in interface <nom>
        and "control-plane" not in words
    )


def _level(interface: Interface) -> int:
    value = interface.vendor_extensions.get(EXT_SECURITY_LEVEL)
    return value if isinstance(value, int) else 0


def _interface_of(ctx: ContextBuilder, nameif: str) -> str | None:
    zone = ctx.zones.get(nameif)
    return zone.interface_ids[0] if zone and zone.interface_ids else None


# --- Routes -----------------------------------------------------------------------------------


def read_routes(ctx: ContextBuilder, objects: ObjectReader, blocks: list[Block]) -> None:
    """Routes statiques IPv4 et IPv6 ; ``tunneled`` et ``Null0`` sont conservées."""
    for block in blocks:
        words = block.words
        ipv6 = words[:2] == ["ipv6", "route"]
        if words[0] != "route" and not ipv6:
            continue
        try:
            destination, rest = _destination(words[2:] if ipv6 else words[1:], objects)
            interface_id = _interface_of(ctx, words[2] if ipv6 else words[1])
            if interface_id is None or (len(rest) > 1 and not rest[1].isdigit()):
                continue
            gateway = str(ipaddress.ip_address(objects.aliases.get(rest[0], rest[0])))
        except ValueError, IndexError:
            continue  # conservée telle quelle
        extensions = source_ext([block])
        if rest[2:]:  # suivi (track <n>)
            extensions[EXT_EXTRA] = " ".join(rest[2:])
        ctx.routes.append(
            Route(
                id=ctx.make("route", str(block.rank)),
                name=destination,
                destination=destination,
                gateway=gateway,
                interface_id=interface_id,
                metric=int(rest[1]) if len(rest) > 1 else 1,
                source_ref=ctx.state.source([block]),
                vendor_extensions=extensions,
            )
        )


def _destination(words: list[str], objects: ObjectReader) -> tuple[str, list[str]]:
    """Réseau de destination et mots restants (passerelle, métrique, options)."""
    target = objects.aliases.get(words[1], words[1])
    if "/" in target:
        return str(ipaddress.IPv6Network(target, strict=True)), words[2:]
    return str(ipaddress.IPv4Network(f"{target}/{words[2]}", strict=True)), words[3:]


# --- Administration ---------------------------------------------------------------------------


@dataclass
class AdminFacts:
    """Faits d'administration lus."""

    services: dict[str, set[str]] = field(default_factory=dict)
    banner: list[str] = field(default_factory=list)
    aaa: list[str] = field(default_factory=list)
    ntp: list[str] = field(default_factory=list)
    syslog: list[str] = field(default_factory=list)
    versions: set[str] = field(default_factory=set)
    communities: list[SecretRef] = field(default_factory=list)
    accounts: dict[str, LocalAccount] = field(default_factory=dict)
    timeout: int | None = None
    from_any: list[str] = field(default_factory=list)
    log_level: int | None = None
    logging: bool = False
    https: bool = False
    snmp: bool = True
    blocks: list[Block] = field(default_factory=list)


class AdminReader:
    """Lecture des commandes d'administration, dispersées dans la configuration."""

    def __init__(self, ctx: ContextBuilder, objects: ObjectReader) -> None:
        """Prépare la lecture du contexte ``ctx``."""
        self.ctx = ctx
        self.objects = objects
        self.facts = AdminFacts()

    def read(self, blocks: list[Block]) -> AdminFacts:
        """Lit les commandes d'administration et construit l'accès d'administration."""
        readers: dict[str, Callable[[list[str], Block], bool]] = {
            "ssh": self._remote,
            "telnet": self._remote,
            "http": self._remote,
            "username": self._account,
            "enable": self._enable,
            "banner": self._banner,
            "ntp": self._ntp,
            "logging": self._logging,
            "snmp-server": self._snmp,
            "aaa-server": self._aaa,
        }
        for block in blocks:
            reader = readers.get(block.words[0])
            if reader is not None and reader(block.words, block):
                self.facts.blocks.append(block)
        if self.facts.blocks:
            self.ctx.admin_access = self._access()
        if self.facts.from_any:
            opened: list[JsonValue] = [*dict.fromkeys(self.facts.from_any)]
            self.ctx.extensions[EXT_ADMIN_ANY] = opened
        return self.facts

    def _access(self) -> AdminAccess:
        facts = self.facts
        services = {
            name: sorted(p for p in protocols if p != "https" or facts.https)
            for name, protocols in facts.services.items()
        }
        timeout = facts.timeout
        if timeout is None and any("ssh" in protocols for protocols in services.values()):
            timeout = DEFAULT_SSH_TIMEOUT
        return AdminAccess(
            id=self.ctx.make("admin", "admin"),
            name="administration",
            services=tuple(
                AdminService(interface_id=interface_id, protocols=tuple(protocols))
                for name, protocols in services.items()
                if protocols and (interface_id := _interface_of(self.ctx, name)) is not None
            ),
            banner="\n".join(facts.banner) or None,
            aaa_servers=_distinct(facts.aaa),
            ntp_servers=_distinct(facts.ntp),
            syslog_servers=_distinct(facts.syslog) if facts.logging else (),
            snmp_versions=tuple(sorted(facts.versions)) if facts.snmp else (),
            snmp_communities=tuple({ref.fingerprint: ref for ref in facts.communities}.values()),
            local_accounts=tuple(facts.accounts.values()),
            session_timeout_minutes=timeout,
            source_ref=self.ctx.state.source(facts.blocks),
            vendor_extensions={
                **source_ext(facts.blocks),
                **({EXT_SHARED_ADMIN: True} if self.ctx.kind == "context" else {}),
            },
        )

    def _secret(self, kind: str, location: str, value: str) -> SecretRef | None:
        """Référence d'un secret déjà masqué ; aucune si l'équipement affiche des astérisques."""
        if set(value) <= {"*"}:
            return None
        return make_secret_ref(self.ctx.state.key, kind, location, value)

    def _remote(self, words: list[str], _block: Block) -> bool:
        """``ssh|telnet|http <adresse> <masque> <interface>``, délai et serveur HTTP."""
        protocol = "https" if words[0] == "http" else words[0]
        match words:
            case ["http", "server", "enable", *_]:
                self.facts.https = True
                return True
            case ["ssh", "timeout", minutes] if minutes.isdigit():
                self.facts.timeout = int(minutes)
                return True
            case [_, address, _, interface] | [_, address, interface]:
                if _interface_of(self.ctx, interface) is None:
                    return False
                source = self._management_source(address, words[2])
                if source is None:
                    return False
                self.facts.services.setdefault(interface, set()).add(protocol)
                if source.prefixlen == 0:
                    self.facts.from_any.append(f"{protocol} {interface}")
                return True
        return False

    def _management_source(
        self, address: str, mask: str
    ) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
        """Réseau autorisé à administrer l'équipement."""
        text = self.objects.aliases.get(address, address)
        try:
            return ipaddress.ip_network(text if "/" in text else f"{text}/{mask}", strict=False)
        except ValueError:
            return None

    def _account(self, words: list[str], _block: Block) -> bool:
        """``username X password <empreinte> <type> privilege <n>`` (ou ``nopassword``)."""
        if len(words) < 3 or words[2] == "attributes":  # noqa: PLR2004
            return False
        name = words[1]
        password = None
        if words[2] == "password" and len(words) > 3:  # noqa: PLR2004
            password = self._secret("password", f"username {name}", words[3])
        role = words[words.index("privilege") + 1] if "privilege" in words[:-1] else None
        self.facts.accounts[name] = LocalAccount(
            name=name, role=f"privilege {role}" if role else None, password=password
        )
        return True

    def _enable(self, words: list[str], _block: Block) -> bool:
        """``enable password`` : compte d'élévation, partagé par nature."""
        if len(words) < 3 or words[1] != "password":  # noqa: PLR2004
            return False
        level = words[words.index("level") + 1] if "level" in words[:-1] else "15"
        name = "enable" if level == "15" else f"enable level {level}"
        self.facts.accounts[name] = LocalAccount(
            name=name,
            role=f"privilege {level}",
            password=self._secret("password", name, words[2]),
        )
        return True

    def _banner(self, words: list[str], block: Block) -> bool:
        if len(words) < 2 or words[1] not in {"login", "motd", "exec"}:  # noqa: PLR2004
            return False
        self.facts.banner.append(block.head.split(None, 2)[2] if len(words) > 2 else "")  # noqa: PLR2004
        return True

    def _ntp(self, words: list[str], _block: Block) -> bool:
        if len(words) < 3 or words[1] != "server":  # noqa: PLR2004
            return False
        self.facts.ntp.append(self.objects.aliases.get(words[2], words[2]))
        return True

    def _logging(self, words: list[str], _block: Block) -> bool:
        match words:
            case ["logging", "enable"]:
                self.facts.logging = True
            case ["logging", "trap", level]:
                if level not in LOG_LEVELS and not level.isdigit():
                    return False
                self.facts.log_level = (
                    LOG_LEVELS.index(level) if level in LOG_LEVELS else int(level)
                )
            case ["logging", "host", _, server, *_]:
                self.facts.syslog.append(self.objects.aliases.get(server, server))
            case _:
                return False
        return True

    def _snmp(self, words: list[str], _block: Block) -> bool:
        """Communautés (v1, v2c), utilisateurs et hôtes v3."""
        match words[1:]:
            case ["enable"]:
                return True
            case ["community", community, *_]:
                self._community(community)
            case ["user", _, _, version, *_] | ["group", _, version, *_]:
                self.facts.versions.add(version)
            case ["host", _, _, *rest]:
                self._snmp_host(rest)
            case _:
                return False
        return True

    def _snmp_host(self, rest: list[str]) -> None:
        if "community" in rest[:-1]:
            self._community(rest[rest.index("community") + 1])
        version = rest[rest.index("version") + 1] if "version" in rest[:-1] else "1"
        self.facts.versions.add({"1": "v1", "2c": "v2c", "3": "v3"}.get(version, version))

    def _community(self, value: str) -> None:
        reference = self._secret("snmp_community", "snmp-server", value)
        if reference is not None:
            self.facts.communities.append(reference)

    def _aaa(self, _words: list[str], block: Block) -> bool:
        match = _AAA_HOST.match(block.head)
        if match is None:
            return False
        self.facts.aaa.append(self.objects.aliases.get(match[1], match[1]))
        return True


def _distinct(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def effective_log_level(facts: AdminFacts) -> int | None:
    """Niveau des messages envoyés à un serveur syslog, ``None`` si rien n'est envoyé."""
    return facts.log_level if facts.logging and facts.syslog else None
