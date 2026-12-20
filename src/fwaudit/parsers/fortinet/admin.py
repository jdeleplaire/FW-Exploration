"""Administration FortiOS vers le NIR (ADR-0016).

Les faits d'administration (comptes, délai d'inactivité, bannière, NTP, syslog, SNMP, serveurs
AAA) sont lus dans leurs sections d'origine, puis ces sections sont conservées **telles
quelles** dans l'accès d'administration, avec une empreinte des faits lus. Le renderer réécrit
les sections d'origine tant que les faits n'ont pas changé, et ne synthétise une configuration
minimale qu'en cas de modification : l'aller-retour reste fidèle sans modéliser chaque réglage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.model.base import make_id
from fwaudit.model.objects import SecretRef
from fwaudit.model.policy import AdminAccess, AdminService, LocalAccount
from fwaudit.parsers.fortinet.builder import ParseState
from fwaudit.parsers.fortinet.objects import find
from fwaudit.parsers.fortinet.secrets import secret_ref
from fwaudit.vendors.fortinet import DISABLE, ENABLE, EXT_DIGEST, EXT_SECTIONS
from fwaudit.vendors.fortinet_admin import (
    BANNER_SECTION,
    DEFAULT_ADMIN_TIMEOUT,
    DEFAULT_BANNER,
    FORTIGUARD_NTP,
    SYSLOG_SECTIONS,
    digest,
    facts_of,
)
from fwaudit.vendors.fortinet_cli import Node, dump

AAA_SECTIONS: Final = ("user radius", "user tacacs+", "user ldap")
GLOBAL_SECTIONS: Final = (
    "system global",
    "system admin",
    "system ntp",
    "system snmp sysinfo",
    "system snmp community",
    "system snmp user",
    *SYSLOG_SECTIONS,
    BANNER_SECTION,
)


@dataclass
class AdminFacts:
    """Faits d'administration lus, et sections d'origine conservées."""

    hostname: str | None = None
    banner: str | None = None
    timeout: int | None = None
    aaa: list[str] = field(default_factory=list)
    ntp: list[str] = field(default_factory=list)
    syslog: list[str] = field(default_factory=list)
    snmp_versions: list[str] = field(default_factory=list)
    communities: list[SecretRef] = field(default_factory=list)
    accounts: list[LocalAccount] = field(default_factory=list)
    sections: list[JsonValue] = field(default_factory=list)


class AdminReader:
    """Lecture des sections d'administration (globales, et AAA du VDOM d'administration)."""

    def __init__(self, state: ParseState, global_containers: list[Node], vdom: list[Node]) -> None:
        """Prépare la lecture (sections globales, puis sections du VDOM d'administration)."""
        self.state = state
        self.global_containers = global_containers
        self.vdom = vdom
        self.facts = AdminFacts()

    def read(self) -> AdminFacts:
        """Lit toutes les sections et les conserve telles quelles."""
        readers = {
            "system global": self._global,
            "system admin": self._accounts,
            "system ntp": self._ntp,
            "system snmp community": self._communities,
            BANNER_SECTION: self._banner,
        }
        snmp_enabled = False
        users: list[Node] = []
        for name in GLOBAL_SECTIONS:
            for node in find(self.global_containers, name):
                if name in readers:
                    readers[name](node)
                elif name == "system snmp sysinfo":
                    snmp_enabled = node.value("status") == ENABLE
                elif name == "system snmp user":
                    users.extend(node.entries())
                else:
                    self._syslog(node)
                self._keep(node, "global")
        for name in AAA_SECTIONS:
            for node in find(self.vdom, name):
                self.facts.aaa.extend(s for e in node.entries() if (s := e.value("server")))
                self._keep(node, "vdom")
        if snmp_enabled:
            self._snmp_versions(users)
        else:
            self.facts.snmp_versions.clear()
        return self.facts

    def _keep(self, node: Node, scope: str) -> None:
        self.facts.sections.append({"scope": scope, "text": dump(node)})
        node.consume()

    def _global(self, node: Node) -> None:
        self.facts.hostname = node.value("hostname")
        timeout = node.value("admintimeout")
        valid = timeout is not None and timeout.isdigit()
        self.facts.timeout = (
            int(timeout) if timeout is not None and valid else DEFAULT_ADMIN_TIMEOUT
        )
        if node.value("pre-login-banner") == ENABLE and self.facts.banner is None:
            self.facts.banner = DEFAULT_BANNER

    def _banner(self, node: Node) -> None:
        text = node.text("buffer")
        if text:
            self.facts.banner = text

    def _accounts(self, node: Node) -> None:
        for entry in node.entries():
            password = entry.get("password")
            self.facts.accounts.append(
                LocalAccount(
                    name=entry.name,
                    role=entry.value("accprofile"),
                    password=secret_ref(self.state.fingerprint_key, entry, password)
                    if password is not None and password.texts
                    else None,
                )
            )

    def _ntp(self, node: Node) -> None:
        if node.value("ntpsync", ENABLE) != ENABLE:
            return
        if node.value("type", FORTIGUARD_NTP) == FORTIGUARD_NTP:
            self.facts.ntp.append(FORTIGUARD_NTP)
            return
        servers = node.config("ntpserver")
        for entry in servers.entries() if servers is not None else []:
            server = entry.value("server")
            if server:
                self.facts.ntp.append(server)

    def _syslog(self, node: Node) -> None:
        server = node.value("server")
        if node.value("status") == ENABLE and server:
            self.facts.syslog.append(server)

    def _communities(self, node: Node) -> None:
        versions: set[str] = set()
        for entry in node.entries():
            name = entry.get("name")
            if name is not None and name.texts:
                ref = secret_ref(self.state.fingerprint_key, entry, name)
                self.facts.communities.append(ref)
            if entry.value("status") == DISABLE:
                continue
            for version in ("v1", "v2c"):
                if entry.value(f"query-{version}-status", ENABLE) != DISABLE:
                    versions.add(version)
        self.facts.snmp_versions.extend(sorted(versions))

    def _snmp_versions(self, users: list[Node]) -> None:
        if any(user.value("status") != DISABLE for user in users):
            self.facts.snmp_versions.append("v3")


def build_admin(context_id: str, facts: AdminFacts, services: list[AdminService]) -> AdminAccess:
    """Accès d'administration du contexte d'administration."""
    access = AdminAccess(
        id=make_id("admin", context_id, "admin"),
        name="administration",
        services=tuple(services),
        banner=facts.banner,
        aaa_servers=tuple(facts.aaa),
        ntp_servers=tuple(facts.ntp),
        syslog_servers=tuple(facts.syslog),
        snmp_versions=tuple(facts.snmp_versions),
        snmp_communities=tuple(facts.communities),
        local_accounts=tuple(facts.accounts),
        session_timeout_minutes=facts.timeout,
    )
    extensions: dict[str, JsonValue] = {
        EXT_SECTIONS: list(facts.sections),
        EXT_DIGEST: digest(facts_of(access, facts.hostname)),
    }
    return access.model_copy(update={"vendor_extensions": extensions})
