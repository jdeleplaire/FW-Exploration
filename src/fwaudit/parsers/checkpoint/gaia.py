"""Parseur du système Gaia : ``show configuration`` (clish) vers NIR (ADR-0017).

L'export de politique ne dit rien de l'administration des serveurs et passerelles : comptes, NTP,
SNMP, syslog, délais de session. Ces réglages se lisent dans la configuration Gaia, importée à
part. Une commande non interprétée est conservée telle quelle, secrets masqués.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue
from pydantic import ValidationError as PydanticError

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import SourceRef, Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.objects import Interface, SecretRef
from fwaudit.model.policy import (
    AdminAccess,
    AdminService,
    Context,
    Device,
    ImportMeta,
    LocalAccount,
    Route,
    UnparsedBlock,
)
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.model.secrets import make_secret_ref, marker
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.vendors.checkpoint import (
    EXT_DIGEST,
    EXT_LINE,
    EXT_LINES,
    EXT_SYSTEM,
    GAIA_PARSER_NAME,
    GAIA_PARSER_VERSION,
    SYSTEM_GAIA,
    join_words,
)
from fwaudit.vendors.checkpoint_gaia import (
    SNMP_ALL,
    SNMP_V3,
    TELNET,
    facts_digest,
    secret_positions,
    split_words,
)

_DETECT: Final = re.compile(
    rb"^(?:# Configuration of \S|# Language version:|set installer policy |set inactivity-timeout "
    rb"|set interface \S+ (?:state|ipv4-address|link-speed|mtu) |set ntp active )",
    re.MULTILINE,
)
DETECT_BYTES: Final = 256 * 1024
DEFAULT_NAME: Final = "gaia"
SCOPE: Final = "checkpoint/gaia"


@dataclass
class InterfaceDraft:
    """Interface en cours de lecture."""

    addresses: list[str] = field(default_factory=list)
    enabled: bool = True
    comment: str | None = None


@dataclass
class AccountDraft:
    """Compte en cours de lecture."""

    role: str | None = None
    password: SecretRef | None = None


class GaiaParser:
    """Parseur de la configuration système Gaia."""

    name = GAIA_PARSER_NAME
    version = GAIA_PARSER_VERSION
    vendor = Vendor.CHECKPOINT
    label = "Check Point — système Gaia (show configuration)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît des commandes propres à Gaia."""
        return _DETECT.search(data[:DETECT_BYTES]) is not None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse la configuration et produit le NIR.

        Raises:
            ValidationError: texte illisible ou NIR incohérent.
        """
        try:
            text = request.data.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            msg = "configuration Gaia illisible : UTF-8 attendu"
            raise ValidationError(msg) from error
        reader = GaiaReader(request.filename, request.fingerprint_key)
        reader.read(text)
        meta = ImportMeta(
            file_sha256=hashlib.sha256(request.data).hexdigest(),
            imported_at=request.imported_at,
            parser=self.name,
            parser_version=self.version,
            detected_vendor=self.vendor,
        )
        try:
            document = NirDocument(meta=meta, devices=(reader.device(),))
        except PydanticError as error:
            msg = "configuration Gaia incohérente : le NIR produit est invalide"
            raise ValidationError(msg) from error
        return ParseResult(document, ConversionReport(issues=tuple(reader.issues)))


@dataclass
class GaiaReader:
    """Lecture séquentielle des commandes."""

    filename: str
    key: bytes
    hostname: str | None = None
    interfaces: dict[str, InterfaceDraft] = field(default_factory=dict)
    routes: list[tuple[str, str | None, str | None, int]] = field(default_factory=list)
    accounts: dict[str, AccountDraft] = field(default_factory=dict)
    communities: list[SecretRef] = field(default_factory=list)
    ntp: list[str] = field(default_factory=list)
    syslog: list[str] = field(default_factory=list)
    aaa: list[str] = field(default_factory=list)
    flags: dict[str, str] = field(default_factory=dict)
    banner: list[str] = field(default_factory=list)
    timeout: int | None = None
    lines: list[JsonValue] = field(default_factory=list)
    unread: list[tuple[int, str]] = field(default_factory=list)
    issues: list[ConversionIssue] = field(default_factory=list)

    def read(self, text: str) -> None:
        """Lit toutes les commandes."""
        for number, raw in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
            line = raw.strip()
            if not line:
                continue
            words, clean = self._masked(split_words(line), line)
            if line.startswith("#") or self._command(words):
                entry: list[JsonValue] = [number, clean]
                self.lines.append(entry)
            else:
                self.unread.append((number, clean))

    def _masked(self, words: list[str], line: str) -> tuple[list[str], str]:
        """Mots de la commande, secrets remplacés par un marqueur."""
        positions = [] if line.startswith("#") else secret_positions(words)
        for position in positions:
            words[position] = marker(
                make_secret_ref(
                    self.key, "gaia_secret", " ".join(words[: position - 1]), words[position]
                )
            )
        return words, join_words(words) if positions else line

    def _command(self, words: list[str]) -> bool:
        """Interprète une commande ; faux si elle n'est pas modélisée."""
        handlers: tuple[tuple[tuple[str, ...], Callable[[list[str]], bool]], ...] = (
            (("set", "hostname"), self._hostname),
            (("set", "interface"), self._interface),
            (("set", "static-route"), self._route),
            (("set", "ipv6", "static-route"), lambda rest: self._route(rest, ipv6=True)),
            (("set", "ntp"), self._ntp),
            (("set", "inactivity-timeout"), self._timeout),
            (("set", "message", "banner"), self._banner),
            (("set", "snmp"), self._snmp),
            (("add", "snmp"), self._snmp),
            (("add", "syslog", "log-remote-address"), lambda rest: _append(self.syslog, rest, 0)),
            (("set", "net-access", "telnet"), lambda rest: self._flag("telnet", rest)),
            (("add", "aaa", "radius-servers"), lambda rest: self._aaa(rest, "host")),
            (("add", "aaa", "tacacs-servers"), lambda rest: self._aaa(rest, "server")),
            (("add", "user"), self._user),
            (("set", "user"), self._user),
            (("add", "rba", "user"), self._role),
        )
        for prefix, handler in handlers:
            if tuple(words[: len(prefix)]) == prefix:
                try:
                    return handler(words[len(prefix) :])
                except ValueError:
                    return False
        return False

    # --- Commandes -----------------------------------------------------------------------------

    def _hostname(self, rest: list[str]) -> bool:
        if len(rest) != 1 or not rest[0]:
            return False
        self.hostname = rest[0][:1024]
        return True

    def _interface(self, rest: list[str]) -> bool:
        match rest:
            case [name, "state", "on" | "off" as state] if name:
                self._draft(name).enabled = state == "on"
            case [name, "comments", comment] if name:
                self._draft(name).comment = comment or None
            case [name, "ipv4-address", address, "mask-length" | "subnet-mask", mask] if name:
                value = str(ipaddress.IPv4Interface(f"{address}/{mask}"))
                self._draft(name).addresses.append(value)
            case [name, "ipv6-address", address, "mask-length", mask] if name:
                value = str(ipaddress.IPv6Interface(f"{address}/{mask}"))
                self._draft(name).addresses.append(value)
            case _:
                return False
        return True

    def _draft(self, name: str) -> InterfaceDraft:
        return self.interfaces.setdefault(name[:1024], InterfaceDraft())

    def _route(self, rest: list[str], *, ipv6: bool = False) -> bool:
        """``D nexthop gateway address A [priority N] on`` ou ``… gateway logical I … on``."""
        if len(rest) < 5 or rest[1:3] != ["nexthop", "gateway"] or rest[-1] != "on":  # noqa: PLR2004
            return False
        default = "::/0" if ipv6 else "0.0.0.0/0"
        network = ipaddress.ip_network(default if rest[0] == "default" else rest[0], strict=True)
        options = rest[3:-1]
        if options[0] not in {"address", "logical"}:
            options = ["address", *options]
        kind, target, *priority = options
        if priority and (len(priority) != 2 or priority[0] != "priority"):  # noqa: PLR2004
            return False
        metric = int(priority[1]) if priority else 0
        if metric < 0 or network.version != (6 if ipv6 else 4):
            return False
        if kind == "address":
            self.routes.append((str(network), str(ipaddress.ip_address(target)), None, metric))
        else:
            self._draft(target)
            self.routes.append((str(network), None, target[:1024], metric))
        return True

    def _ntp(self, rest: list[str]) -> bool:
        match rest:
            case ["active", "on" | "off" as state]:
                self.flags["ntp"] = state
            case ["server", "primary" | "secondary", server, "version", _]:
                self.ntp.append(server)
            case _:
                return False
        return True

    def _timeout(self, rest: list[str]) -> bool:
        if len(rest) != 1 or not rest[0].isdecimal():
            return False
        self.timeout = int(rest[0])
        return True

    def _banner(self, rest: list[str]) -> bool:
        match rest:
            case ["on" | "off" as state]:
                self.flags["banner"] = state
            case ["on", "msgvalue", text] | ["on", "line", "msgvalue", text]:
                self.flags["banner"] = "on"
                self.banner.append(text)
            case _:
                return False
        return True

    def _snmp(self, rest: list[str]) -> bool:
        match rest:
            case ["agent", "on" | "off" as state]:
                self.flags["snmp"] = state
            case ["agent-version", version] if version.lower() in {"any", "v3-only"}:
                self.flags["snmp-version"] = version.lower()
            case ["community", community, "read-only" | "read-write"]:
                self.communities.append(
                    make_secret_ref(self.key, "snmp_community", "snmp community", community)
                )
            case _:
                return False
        return True

    def _flag(self, name: str, rest: list[str]) -> bool:
        if rest not in (["on"], ["off"]):
            return False
        self.flags[name] = rest[0]
        return True

    def _aaa(self, rest: list[str], keyword: str) -> bool:
        return keyword in rest and _append(self.aaa, rest, rest.index(keyword) + 1)

    def _user(self, rest: list[str]) -> bool:
        """Déclaration d'un compte ou empreinte de son mot de passe."""
        if len(rest) < 2 or not rest[0]:  # noqa: PLR2004
            return False
        account = self.accounts.setdefault(rest[0], AccountDraft())
        if rest[1] == "password-hash" and len(rest) == 3:  # noqa: PLR2004
            account.password = make_secret_ref(
                self.key, "password_hash", f"user {rest[0]}", rest[2]
            )
            return True
        return rest[1] == "uid"

    def _role(self, rest: list[str]) -> bool:
        match rest:
            case [name, "roles", role] if name:
                self.accounts.setdefault(name, AccountDraft()).role = role
                return True
        return False

    # --- Production du NIR ---------------------------------------------------------------------

    def device(self) -> Device:
        """Équipement NIR, avec l'empreinte de ses faits."""
        name = self.hostname or DEFAULT_NAME
        source = SourceRef(file=self.filename)
        interfaces = [
            Interface(
                id=make_id("interface", SCOPE, key),
                name=key,
                addresses=tuple(dict.fromkeys(draft.addresses)),
                enabled=draft.enabled,
                comment=draft.comment,
                source_ref=source,
            )
            for key, draft in self.interfaces.items()
        ]
        context = Context(
            id=make_id("context", SCOPE, "system"),
            name="système",
            kind="system",
            interfaces=tuple(interfaces),
            routes=self._routes(source),
            admin_access=self._admin(interfaces, source),
            unparsed=self._unparsed(),
            vendor_extensions={EXT_LINES: self.lines},
        )
        device = Device(
            id=make_id("device", SCOPE, "system"),
            name=name,
            vendor=Vendor.CHECKPOINT,
            contexts=(context,),
            source_ref=source,
            vendor_extensions={EXT_SYSTEM: SYSTEM_GAIA},
        )
        device.vendor_extensions[EXT_DIGEST] = facts_digest(device, context)
        return device

    def _routes(self, source: SourceRef) -> tuple[Route, ...]:
        return tuple(
            Route(
                id=make_id("route", SCOPE, f"{destination}\x1f{gateway or interface}\x1f{metric}"),
                name=destination,
                destination=destination,
                gateway=gateway,
                interface_id=make_id("interface", SCOPE, interface) if interface else None,
                metric=metric,
                source_ref=source,
            )
            for destination, gateway, interface, metric in dict.fromkeys(self.routes)
        )

    def _admin(self, interfaces: list[Interface], source: SourceRef) -> AdminAccess:
        services: tuple[AdminService, ...] = ()
        if self.flags.get("telnet") == "on":
            services = tuple(
                AdminService(interface_id=i.id, protocols=(TELNET,)) for i in interfaces
            )
        versions: tuple[str, ...] = ()
        if self.flags.get("snmp") == "on":
            versions = SNMP_V3 if self.flags.get("snmp-version") == "v3-only" else SNMP_ALL
        banner = "\n".join(self.banner) if self.flags.get("banner") == "on" else None
        return AdminAccess(
            id=make_id("admin", SCOPE, "system"),
            name="administration Gaia",
            services=services,
            banner=banner or None,
            aaa_servers=tuple(self.aaa),
            ntp_servers=() if self.flags.get("ntp") == "off" else tuple(self.ntp),
            syslog_servers=tuple(self.syslog),
            snmp_versions=versions,
            snmp_communities=tuple(self.communities),
            local_accounts=tuple(
                LocalAccount(name=name, role=draft.role, password=draft.password)
                for name, draft in self.accounts.items()
            ),
            session_timeout_minutes=self.timeout,
            source_ref=source,
        )

    def _unparsed(self) -> tuple[UnparsedBlock, ...]:
        """Un bloc par suite de lignes consécutives non interprétées."""
        runs: list[list[tuple[int, str]]] = []
        for number, line in self.unread:
            if runs and runs[-1][-1][0] == number - 1:
                runs[-1].append((number, line))
            else:
                runs.append([(number, line)])
        if self.unread:
            self.issues.append(
                ConversionIssue(
                    feature="unparsed",
                    severity=Severity.INFO,
                    explanation=f"{len(self.unread)} commande(s) Gaia conservée(s) telle(s) "
                    "quelle(s), non analysée(s).",
                )
            )
        return tuple(
            UnparsedBlock(
                id=make_id("unparsed", SCOPE, str(run[0][0])),
                name=" ".join(run[0][1].split()[:2])[:1024],
                text="\n".join(line for _, line in run),
                reason="commande Gaia non interprétée",
                source_ref=SourceRef(file=self.filename, line_start=run[0][0], line_end=run[-1][0]),
                vendor_extensions={EXT_LINE: run[0][0]},
            )
            for run in runs
        )


def _append(target: list[str], rest: list[str], position: int) -> bool:
    """Ajoute le mot de rang ``position`` à une liste ; faux s'il manque."""
    if len(rest) <= position or not rest[position]:
        return False
    target.append(rest[position])
    return True
