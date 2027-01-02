"""Administration PAN-OS : comptes locaux, bannière, NTP, SNMP, délai de session."""

from __future__ import annotations

from typing import Final

from fwaudit.core.xml import Element
from fwaudit.model import secrets
from fwaudit.model.base import make_id
from fwaudit.model.objects import SecretRef
from fwaudit.model.policy import AdminAccess, AdminService, LocalAccount
from fwaudit.parsers.paloalto.builder import ParseState
from fwaudit.parsers.paloalto.secrets import SECRET_TAGS, location
from fwaudit.parsers.paloalto.walker import Walker

#: Rôles PAN-OS exprimés par une simple feuille ``<rôle>yes</rôle>``.
LEAF_ROLES: Final = ("superuser", "superreader")
NTP_TAGS: Final = ("primary-ntp-server", "secondary-ntp-server")


def _secret(state: ParseState, element: Element) -> SecretRef:
    """Référence d'un secret déjà masqué par :func:`mask_secrets`."""
    secret_type = SECRET_TAGS.get(str(element.tag), str(element.tag))
    value = state.walker.consume(element).text or ""
    return secrets.make_secret_ref(state.fingerprint_key, secret_type, location(element), value)


def _account(state: ParseState, entry: Element) -> LocalAccount:
    """Compte local : nom, rôle et référence du hash de mot de passe."""
    walker = state.walker
    phash = entry.find("phash")
    role_based = walker.path(entry, "permissions", "role-based")
    role = None
    if role_based is not None and len(role_based):
        node = role_based[0]
        role = str(node.tag)
        if role in LEAF_ROLES:
            walker.consume(node)
    return LocalAccount(
        name=entry.get("name", ""),
        role=role,
        password=_secret(state, phash) if phash is not None else None,
        origin=state.provenance(entry),
    )


def _ntp_readable(servers: Element) -> bool:
    """Vrai si chaque serveur NTP présent est unique et lisible, primaire compris.

    Le rang compte : un secondaire sans primaire ne doit pas passer au premier rang.
    """
    present: list[bool] = []
    for tag in NTP_TAGS:
        found = servers.findall(tag)
        if len(found) > 1 or (found and found[0].attrib):
            return False
        address = Walker.single(found[0], "ntp-server-address") if found else None
        if found and (address is None or address.attrib or not (address.text or "").strip()):
            return False
        present.append(bool(found))
    return present[0] or not present[1]


def _ntp(state: ParseState, system: Element) -> tuple[str, ...]:
    """Serveurs NTP primaire et secondaire, lus seulement si la section est lisible en entier."""
    walker = state.walker
    node = Walker.single(system, "ntp-servers")
    if node is None or node.attrib or not _ntp_readable(node):
        return ()
    servers = walker.visit(node)
    found: list[str] = []
    for tag in NTP_TAGS:
        child = walker.child(servers, tag)
        address = walker.text(child, "ntp-server-address") if child is not None else None
        if address:
            found.append(address)
    return tuple(found)


def _snmp(state: ParseState, system: Element) -> tuple[tuple[str, ...], tuple[SecretRef, ...]]:
    """Versions SNMP déclarées et communautés SNMPv2c."""
    walker = state.walker
    version = walker.path(system, "snmp-setting", "access-setting", "version")
    if version is None:
        return (), ()
    tags = [str(node.tag) for node in version]
    if len(set(tags)) != len(tags):
        walker.release(version)  # versions répétées : section conservée telle quelle
        return (), ()
    versions: list[str] = []
    communities: list[SecretRef] = []
    for node in version:
        walker.visit(node)
        versions.append(str(node.tag))
        community = node.find("snmp-community-string")
        if community is not None:
            communities.append(_secret(state, community))
    return tuple(versions), tuple(communities)


def _value_paths(device: Element) -> dict[str, str]:
    """Chemin des valeurs d'administration depuis la racine, pour en donner la provenance."""
    # Un nom contenant un guillemet simple n'est pas exprimable ici : premier équipement alors.
    name = device.get("name", "")
    entry = "devices/entry" if "'" in name else f"devices/entry[@name='{name}']"
    config = f"{entry}/deviceconfig"
    return {
        "local_accounts": "mgt-config/users",
        "hostname": f"{config}/system/hostname",
        "banner": f"{config}/system/login-banner",
        "ntp_servers": f"{config}/system/ntp-servers",
        "snmp_versions": f"{config}/system/snmp-setting",
        "session_timeout_minutes": f"{config}/setting/management/idle-timeout",
    }


def parse_admin(
    state: ParseState,
    root: Element,
    device: Element,
    device_id: str,
    services: tuple[AdminService, ...],
) -> tuple[AdminAccess, str | None]:
    """Paramètres d'administration ; retourne aussi le nom d'hôte s'il est déclaré."""
    walker = state.walker
    accounts = tuple(
        _account(state, e) for e in walker.entries(walker.child(root, "mgt-config"), "users")
    )
    system = walker.path(device, "deviceconfig", "system")
    hostname = banner = None
    ntp: tuple[str, ...] = ()
    versions: tuple[str, ...] = ()
    communities: tuple[SecretRef, ...] = ()
    if system is not None:
        hostname = walker.text(system, "hostname")
        banner = walker.text(system, "login-banner")
        ntp = _ntp(state, system)
        versions, communities = _snmp(state, system)
    management = walker.path(device, "deviceconfig", "setting", "management")
    node = management.find("idle-timeout") if management is not None else None
    timeout = walker.text(management, "idle-timeout") if management is not None else None
    if node is not None and timeout is not None and not timeout.isdigit():
        walker.release(node)  # valeur illisible : conservée telle quelle
        timeout = None
    admin = AdminAccess(
        id=make_id("admin", device_id, "admin"),
        name="administration",
        services=services,
        banner=banner,
        ntp_servers=ntp,
        snmp_versions=versions,
        snmp_communities=communities,
        local_accounts=accounts,
        session_timeout_minutes=int(timeout) if timeout else None,
    )
    origins = {
        name: origin
        for name, origin in state.value_origins(root, _value_paths(device), None).items()
        if (hostname if name == "hostname" else getattr(admin, name))
    }
    return admin.model_copy(update={"value_origins": origins}), hostname
