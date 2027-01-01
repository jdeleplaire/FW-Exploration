"""Vues des onglets Sécurité et Système : natures d'éléments et colonnes de chaque tableau.

Tout est déclaratif : une vue dit quels éléments de l'index elle montre, une colonne dit quel
champ du modèle neutre elle affiche et comment elle se filtre. Les libellés sont dans le catalogue
de l'interface (``view.<clé>`` et ``field.<clé>``).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Final


class Tab(StrEnum):
    """Onglets d'une configuration servis par ce module (valeur : segment d'URL)."""

    SECURITY = "security"
    SYSTEM = "system"


class Filter(StrEnum):
    """Manière de filtrer une colonne."""

    NONE = "none"
    NAME = "name"
    CONTEXT = "context"
    TEXT = "text"
    ADDRESS = "address"
    REFS = "refs"
    CHOICE = "choice"
    FLAG = "flag"


@dataclass(frozen=True, slots=True)
class Column:
    """Colonne d'un tableau.

    Attributes:
        key: clé, unique dans la vue ; champ du modèle neutre sauf si ``field`` est donné.
        kind: manière de filtrer.
        field: champ du modèle affiché et filtré.
        choices: valeurs proposées (``CHOICE``).
    """

    key: str
    kind: Filter = Filter.TEXT
    field: str = ""
    choices: tuple[str, ...] = ()

    @property
    def path(self) -> str:
        """Champ du modèle neutre."""
        return self.field or self.key


@dataclass(frozen=True, slots=True)
class View:
    """Tableau d'un onglet.

    Attributes:
        key: clé, utilisée dans l'URL.
        tab: onglet.
        kinds: natures d'éléments montrées (préfixes d'identifiant).
        columns: colonnes.
        sections: parmi les sections de configuration, celles de cette vue (préfixes de nom).
        ordered: éléments dans l'ordre d'évaluation, numérotés ; sinon par nom.
    """

    key: str
    tab: Tab
    kinds: tuple[str, ...]
    columns: tuple[Column, ...]
    sections: tuple[str, ...] = ()
    ordered: bool = False

    def column(self, key: str) -> Column | None:
        """Colonne ``key``, si elle existe."""
        return next((c for c in self.columns if c.key == key), None)


_CONTEXT = Column("context", Filter.CONTEXT)
_NAME = Column("name", Filter.NAME)
_ENABLED = Column("enabled", Filter.FLAG)
_TAGS = Column("tags")
_COMMENT = Column("comment")
_KIND = Column("kind", Filter.NONE)
_ORIGIN = Column(
    "origin",
    Filter.CHOICE,
    choices=(
        "vsys",
        "shared",
        "device_group",
        "panorama",
        "device",
        "template",
        "template_stack",
        "predefined",
    ),
)
_STAGE = Column("stage", Filter.CHOICE, choices=("pre", "main", "post", "default"))


def _refs(key: str) -> Column:
    return Column(key, Filter.REFS)


def _plain(key: str) -> Column:
    return Column(key, Filter.NONE)


_RULE_COLUMNS = (
    _NAME,
    _CONTEXT,
    _STAGE,
    _ENABLED,
    _refs("source_zones"),
    _refs("sources"),
    _refs("users"),
    _refs("destination_zones"),
    _refs("destinations"),
    _refs("applications"),
    _refs("services"),
    _refs("url_categories"),
    Column("action", Filter.CHOICE, choices=("allow", "deny", "reject")),
    _refs("profile_ids"),
    Column("log", Filter.CHOICE, choices=("start", "end", "none")),
    Column("hits", Filter.CHOICE, choices=("used", "unused", "unknown")),
    _TAGS,
    _ORIGIN,
    _COMMENT,
)
_NAT_COLUMNS = (
    _NAME,
    _CONTEXT,
    _STAGE,
    _ENABLED,
    Column(
        "nat_type",
        Filter.CHOICE,
        choices=("static", "dynamic", "source", "destination", "bidirectional"),
    ),
    _refs("source_zones"),
    _refs("original_sources"),
    _refs("destination_zones"),
    _refs("original_destinations"),
    _refs("original_services"),
    _refs("translated_source_id"),
    _refs("translated_destination_id"),
    _refs("translated_service_id"),
    _TAGS,
    _ORIGIN,
    _COMMENT,
)
_SECTION_COLUMNS = (_NAME, _CONTEXT, Column("settings", Filter.NONE), _ORIGIN)
_ADMIN_SECTIONS = ("mgt-config", "admin-role", "authentication-", "deviceconfig/setting", "local-")
_SERVICE_SECTIONS = ("deviceconfig/system", "log-settings", "server-profile", "email-", "network/d")
_POLICY_SECTIONS = ("rulebase/", "pre-rulebase/", "post-rulebase/")

VIEWS: Final[tuple[View, ...]] = (
    View("rules", Tab.SECURITY, ("rule",), _RULE_COLUMNS, ordered=True),
    View("nat", Tab.SECURITY, ("nat_rule",), _NAT_COLUMNS, ordered=True),
    View(
        "objects",
        Tab.SECURITY,
        ("address", "external"),
        (_NAME, _CONTEXT, _KIND, Column("value", Filter.ADDRESS), _TAGS, _ORIGIN, _COMMENT),
    ),
    View(
        "groups",
        Tab.SECURITY,
        ("address_group", "service_group"),
        (
            _NAME,
            _CONTEXT,
            _KIND,
            _refs("member_ids"),
            Column("dynamic_filter"),
            _TAGS,
            _ORIGIN,
            _COMMENT,
        ),
    ),
    View(
        "services",
        Tab.SECURITY,
        ("service",),
        (_NAME, _CONTEXT, _plain("ports"), _TAGS, _ORIGIN, _COMMENT),
    ),
    View(
        "applications",
        Tab.SECURITY,
        ("application",),
        (_NAME, _CONTEXT, _KIND, _refs("member_ids"), _ORIGIN, _COMMENT),
    ),
    View(
        "urls",
        Tab.SECURITY,
        ("url",),
        (_NAME, _CONTEXT, _KIND, Column("entries"), _ORIGIN, _COMMENT),
    ),
    View(
        "profiles",
        Tab.SECURITY,
        ("profile", "log"),
        (
            _NAME,
            _CONTEXT,
            Column("profile_type"),
            _plain("defined"),
            _refs("member_ids"),
            _plain("settings"),
            _ORIGIN,
            _COMMENT,
        ),
    ),
    View(
        "identities",
        Tab.SECURITY,
        ("user_group", "schedule"),
        (_NAME, _CONTEXT, _KIND, Column("members"), Column("recurrence"), _ORIGIN),
    ),
    View("policies", Tab.SECURITY, ("section",), _SECTION_COLUMNS, sections=_POLICY_SECTIONS),
    View(
        "interfaces",
        Tab.SYSTEM,
        ("interface",),
        (_NAME, _CONTEXT, Column("addresses"), _ENABLED, _refs("zone_id"), _ORIGIN, _COMMENT),
    ),
    View("zones", Tab.SYSTEM, ("zone",), (_NAME, _CONTEXT, _refs("interface_ids"), _ORIGIN)),
    View(
        "routes",
        Tab.SYSTEM,
        ("route",),
        (
            _NAME,
            _CONTEXT,
            Column("destination"),
            Column("gateway"),
            _refs("interface_id"),
            _plain("metric"),
            _ORIGIN,
        ),
    ),
    View(
        "routing",
        Tab.SYSTEM,
        ("routing",),
        (_NAME, _CONTEXT, Column("protocol"), Column("router"), _ENABLED, _ORIGIN),
    ),
    View(
        "admin",
        Tab.SYSTEM,
        ("admin", "section"),
        (
            _NAME,
            _CONTEXT,
            _plain("local_accounts"),
            _plain("session_timeout_minutes"),
            _plain("banner"),
            _plain("settings"),
            _ORIGIN,
        ),
        sections=_ADMIN_SECTIONS,
    ),
    View(
        "system_services",
        Tab.SYSTEM,
        ("admin", "section"),
        (
            _NAME,
            _CONTEXT,
            Column("services", Filter.NONE, "services"),
            _plain("ntp_servers"),
            _plain("syslog_servers"),
            _plain("aaa_servers"),
            _plain("snmp_versions"),
            _plain("snmp_communities"),
            _plain("settings"),
            _ORIGIN,
        ),
        sections=_SERVICE_SECTIONS,
    ),
    View(
        "ha",
        Tab.SYSTEM,
        ("ha", "section"),
        (
            _NAME,
            _CONTEXT,
            _plain("enabled"),
            _plain("mode"),
            _plain("group_id"),
            _plain("peer_address"),
            _plain("encrypted"),
            _plain("settings"),
            _ORIGIN,
        ),
        sections=("deviceconfig/high-availability",),
    ),
    View(
        "vpn",
        Tab.SYSTEM,
        ("gateway", "tunnel"),
        (
            _NAME,
            _CONTEXT,
            _KIND,
            _ENABLED,
            Column("version"),
            Column("peer"),
            Column("authentication"),
            Column("local_interface"),
            Column("tunnel_interface"),
            _refs("gateway_ids"),
            Column("crypto", Filter.NONE),
            _ORIGIN,
        ),
    ),
    View(
        "crypto",
        Tab.SYSTEM,
        ("crypto",),
        (
            _NAME,
            _CONTEXT,
            Column("protocol", Filter.CHOICE, choices=("ike", "ipsec")),
            Column("encryption"),
            Column("authentication"),
            Column("dh_groups"),
            _plain("lifetime_seconds"),
            _ORIGIN,
        ),
    ),
    # Le reste de la configuration : toute section qui n'est dans aucune autre vue.
    View("settings", Tab.SYSTEM, ("section",), _SECTION_COLUMNS),
    View(
        "unparsed",
        Tab.SYSTEM,
        ("unparsed",),
        (_NAME, _CONTEXT, Column("text"), _plain("reason")),
    ),
)
_BY_KEY: Final = {(view.tab, view.key): view for view in VIEWS}
#: Sections réclamées par une vue ; les autres vont dans « settings ».
CLAIMED_SECTIONS: Final = tuple(prefix for view in VIEWS for prefix in view.sections)


def tab_views(tab: Tab) -> tuple[View, ...]:
    """Vues d'un onglet, la première étant celle par défaut."""
    return tuple(view for view in VIEWS if view.tab is tab)


def find_view(tab: Tab, key: str) -> View | None:
    """Vue ``key`` de l'onglet, ou ``None``."""
    return _BY_KEY.get((tab, key))


def view_of(kind: str, name: str) -> View:
    """Vue où figure un élément de nature ``kind`` nommé ``name``."""
    if kind == "section":
        found = next((v for v in VIEWS if name.startswith(v.sections or ("\0",))), None)
        return found or _BY_KEY[Tab.SYSTEM, "settings"]
    return next((v for v in VIEWS if kind in v.kinds), _BY_KEY[Tab.SYSTEM, "unparsed"])
