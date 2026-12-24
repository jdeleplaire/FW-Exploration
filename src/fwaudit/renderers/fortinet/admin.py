"""Rendu FortiOS de l'administration (ADR-0016).

Les sections d'origine sont réécrites telles quelles tant que les faits d'administration n'ont
pas changé depuis l'import (empreinte identique). Sinon, ou pour un document issu d'un autre
constructeur, une configuration minimale est synthétisée à partir des faits, et le rapport le
signale.
"""

from __future__ import annotations

from fwaudit.model import secrets
from fwaudit.model.policy import AdminAccess
from fwaudit.model.report import Severity
from fwaudit.renderers.fortinet.state import RenderState
from fwaudit.vendors import fortinet_cli as cli
from fwaudit.vendors.fortinet import ENABLE, EXT_DIGEST, EXT_SECTIONS
from fwaudit.vendors.fortinet_admin import (
    BANNER_SECTION,
    DEFAULT_BANNER,
    FORTIGUARD_NTP,
    SYSLOG_SECTIONS,
    digest,
    facts_of,
)
from fwaudit.vendors.fortinet_cli import Node, new_config, new_entry, put


def stored_sections(
    access: AdminAccess | None, hostname: str | None
) -> list[dict[str, str]] | None:
    """Sections d'origine réutilisables (faits inchangés, liste éventuellement vide).

    Returns:
        Les sections conservées, ou ``None`` si elles sont absentes ou si les faits du NIR ont
        changé depuis l'import (l'administration est alors synthétisée).
    """
    if access is None:
        return None
    sections = access.vendor_extensions.get(EXT_SECTIONS)
    expected = access.vendor_extensions.get(EXT_DIGEST)
    if not isinstance(sections, list) or expected != digest(facts_of(access, hostname)):
        return None
    return [
        {"scope": str(item.get("scope")), "text": str(item.get("text"))}
        for item in sections
        if isinstance(item, dict)
    ]


def insert_sections(parent: Node, sections: list[dict[str, str]], scope: str) -> None:
    """Ajoute à ``parent`` les sections conservées de la portée ``scope`` (``global``/``vdom``)."""
    for item in sections:
        if item["scope"] == scope:
            for child in cli.parse_fragment(item["text"]):
                child.parent = parent
                parent.children.append(child)


def synthesize(parent: Node, access: AdminAccess, hostname: str | None, state: RenderState) -> None:
    """Configuration d'administration minimale à partir des faits du NIR."""
    if hostname or access.session_timeout_minutes is not None or access.banner:
        system = new_config(parent, "system global")
        put(system, "hostname", [hostname] if hostname else [], quoted=True)
        if access.session_timeout_minutes is not None:
            put(system, "admintimeout", [str(access.session_timeout_minutes)])
    if access.banner:
        put(new_config(parent, "system global"), "pre-login-banner", [ENABLE])
        if access.banner != DEFAULT_BANNER:
            put(new_config(parent, f"{BANNER_SECTION}"), "buffer", [access.banner], quoted=True)
    _accounts(parent, access)
    _ntp(parent, access)
    _snmp(parent, access, state)
    for section, server in zip(SYSLOG_SECTIONS, access.syslog_servers, strict=False):
        node = new_config(parent, section)
        put(node, "status", [ENABLE])
        put(node, "server", [server], quoted=True)
    if access.aaa_servers:
        state.issue(
            Severity.LOSS,
            "admin.aaa",
            "Serveurs AAA : leurs définitions (type, secret) ne sont pas dans le NIR ; à recréer "
            "dans « user radius », « user tacacs+ » ou « user ldap ».",
            access.id,
        )
    state.issue(
        Severity.WARNING,
        "admin.synthesized",
        "Administration réécrite à partir des faits du NIR (sections d'origine absentes ou "
        "modifiées) : vérifier les réglages non modélisés.",
        access.id,
    )


def _accounts(parent: Node, access: AdminAccess) -> None:
    if not access.local_accounts:
        return
    admins = new_config(parent, "system admin")
    for account in access.local_accounts:
        node = new_entry(admins, account.name)
        put(node, "accprofile", [account.role] if account.role else [], quoted=True)
        if account.password is not None:
            put(node, "password", [secrets.marker(account.password)])


def _ntp(parent: Node, access: AdminAccess) -> None:
    if not access.ntp_servers:
        return
    node = new_config(parent, "system ntp")
    put(node, "ntpsync", [ENABLE])
    if list(access.ntp_servers) == [FORTIGUARD_NTP]:
        put(node, "type", [FORTIGUARD_NTP])
        return
    put(node, "type", ["custom"])
    servers = new_config(node, "ntpserver")
    for index, server in enumerate(access.ntp_servers, start=1):
        put(new_entry(servers, str(index)), "server", [server], quoted=True)


def _snmp(parent: Node, access: AdminAccess, state: RenderState) -> None:
    versions = {version.lower() for version in access.snmp_versions}
    if not versions:
        return
    put(new_config(parent, "system snmp sysinfo"), "status", [ENABLE])
    if access.snmp_communities:
        communities = new_config(parent, "system snmp community")
        for index, community in enumerate(access.snmp_communities, start=1):
            node = new_entry(communities, str(index))
            put(node, "name", [secrets.marker(community)])
            for version in ("v1", "v2c"):
                if version not in versions:
                    put(node, f"query-{version}-status", ["disable"])
    if "v3" in versions:
        state.issue(
            Severity.LOSS,
            "admin.snmpv3",
            "SNMPv3 : les utilisateurs ne sont pas dans le NIR ; à recréer dans « system snmp "
            "user ».",
            access.id,
        )
