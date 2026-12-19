"""Rendu PAN-OS de l'administration : comptes locaux, bannière, NTP, SNMP, délai de session."""

from __future__ import annotations

from fwaudit.core import xml
from fwaudit.core.xml import Element
from fwaudit.model import secrets
from fwaudit.model.policy import AdminAccess
from fwaudit.renderers.paloalto.tree import child, path, text
from fwaudit.vendors.paloalto import YES

#: Rôles PAN-OS exprimés par une simple feuille ``<rôle>yes</rôle>``.
LEAF_ROLES = ("superuser", "superreader")
NTP_TAGS = ("primary-ntp-server", "secondary-ntp-server")


def render_accounts(root: Element, admin: AdminAccess) -> None:
    """Écrit ``mgt-config/users`` ; les hash de mots de passe deviennent des marqueurs."""
    if not admin.local_accounts:
        return
    users = path(root, "mgt-config", "users")
    for account in admin.local_accounts:
        node = xml.sub_element(users, "entry", name=account.name)
        if account.password is not None:
            text(node, "phash", secrets.marker(account.password))
        if account.role in LEAF_ROLES:
            xml.sub_element(path(node, "permissions", "role-based"), str(account.role), YES)


def render_system(device: Element, admin: AdminAccess, hostname: str | None) -> None:
    """Écrit ``deviceconfig`` : nom d'hôte, bannière, NTP, SNMP et délai d'inactivité."""
    has_system = hostname or admin.banner or admin.ntp_servers or admin.snmp_versions
    if has_system:
        system = path(device, "deviceconfig", "system")
        text(system, "hostname", hostname)
        text(system, "login-banner", admin.banner)
        for tag, server in zip(NTP_TAGS, admin.ntp_servers, strict=False):
            text(path(system, "ntp-servers", tag), "ntp-server-address", server)
        _snmp(system, admin)
    if admin.session_timeout_minutes is not None:
        management = path(device, "deviceconfig", "setting", "management")
        text(management, "idle-timeout", str(admin.session_timeout_minutes))


def _snmp(system: Element, admin: AdminAccess) -> None:
    """Versions SNMP ; la communauté v2c est écrite sous forme de marqueur."""
    if not admin.snmp_versions:
        return
    version = path(system, "snmp-setting", "access-setting", "version")
    communities = list(admin.snmp_communities)
    for name in admin.snmp_versions:
        node = child(version, name)
        if name == "v2c" and communities:
            text(node, "snmp-community-string", secrets.marker(communities.pop(0)))
