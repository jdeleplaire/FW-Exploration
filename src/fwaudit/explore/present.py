"""Présentation des valeurs du modèle neutre : texte, liens vers les éléments, secrets masqués.

Une valeur devient une suite d':class:`Item` ; le gabarit ne fait que les afficher (échappés).
L'information n'est jamais portée par la couleur : négation, désactivation et origine sont du texte.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

from fwaudit.audit import vendor_hints
from fwaudit.db.models import ElementRow
from fwaudit.explore.views import Column
from fwaudit.model.secrets import MARKER_PREFIX

MASKED: Final = "•••••• (secret masqué)"
_MARKER: Final = re.compile(re.escape(MARKER_PREFIX) + r"[0-9a-f]*")
CELL_MAX: Final = 12
TEXT_MAX: Final = 300
_PROTOCOLS: Final = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 132: "sctp"}
_LEVELS: Final = {
    "device": "équipement",
    "vsys": "vsys",
    "shared": "partagé",
    "device_group": "device group",
    "template": "template",
    "template_stack": "pile de templates",
    "panorama": "Panorama",
    "predefined": "prédéfini",
}
_KINDS: Final = {
    "address_group": "groupe d'adresses",
    "service_group": "groupe de services",
    "external": "liste externe",
    "gateway": "passerelle IKE",
    "tunnel": "tunnel IPsec",
    "user_group": "utilisateur ou groupe",
    "schedule": "plage horaire",
    "host": "hôte",
    "network": "réseau",
    "range": "plage",
    "fqdn": "nom de domaine",
    "wildcard": "masque générique",
    "any": "tout",
    "catalog": "catalogue (supposé)",
    "custom": "personnalisée",
    "group": "groupe",
    "filter": "filtre",
    "url_list": "liste d'URL",
    "category_match": "combinaison de catégories",
    "external_list": "liste externe",
}
#: Valeurs codées du modèle, par champ.
_WORDS: Final[dict[str, dict[str, str]]] = {
    "stage": {"pre": "pré-règle", "main": "locale", "post": "post-règle", "default": "par défaut"},
    "action": {"allow": "autoriser", "deny": "refuser", "reject": "rejeter"},
    "nat_type": {
        "static": "statique",
        "dynamic": "dynamique",
        "source": "source",
        "destination": "destination",
        "bidirectional": "bidirectionnelle",
    },
    "rule_type": {
        "universal": "universelle",
        "intrazone": "intra-zone",
        "interzone": "inter-zones",
    },
    "address_space": {"pre_nat": "avant NAT", "post_nat": "après NAT"},
    "enabled": {"True": "active", "False": "désactivée"},
    "origin": _LEVELS,
    "kind": _KINDS,
    "log": {"start": "début", "end": "fin", "none": "aucun log"},
    "hits": {"used": "utilisée", "unused": "jamais utilisée", "unknown": "indéterminé"},
}
_PROVENANCE: Final = {
    "unresolved": "référence non résolue : cité mais absent ou illisible dans la configuration",
    "implicit": "sans définition dans la configuration : prédéfini, catalogue ou annuaire",
    "literal": "valeur saisie directement dans une règle",
    "predefined": "prédéfini par le constructeur",
}
#: Champs d'administration de la fiche, traités à part ou sans intérêt pour le lecteur.
HIDDEN_FIELDS: Final = frozenset(
    {
        "id",
        "name",
        "source_ref",
        "config_path",
        "vendor_extensions",
        "settings",
        "origin",
        "overridden_by",
        "value_origins",
    }
)


@dataclass(frozen=True, slots=True)
class Item:
    """Fragment affichable.

    Attributes:
        text: texte.
        ref: identifiant de l'élément à lier, le cas échéant.
    """

    text: str
    ref: str | None = None


def word(field: str, value: str) -> str:
    """Libellé d'une valeur codée."""
    return _WORDS.get(field, {}).get(value, value)


def mask(text: str) -> str:
    """Texte dont les références de secret sont masquées."""
    return _MARKER.sub(MASKED, text)


def origin_text(origin: dict[str, Any] | None) -> str:
    """Provenance lisible : niveau, nom, et « poussé » pour un élément venu de Panorama."""
    if origin is None:
        return ""
    parts = [_LEVELS.get(origin["level"], origin["level"])]
    if origin.get("name"):
        parts.append(f"« {origin['name']} »")
    if origin.get("pushed"):
        parts.append("(poussé par Panorama)")
    return " ".join(parts)


def _ports(ranges: list[dict[str, int]]) -> str:
    return ",".join(
        str(r["start"]) if r["start"] == r["end"] else f"{r['start']}-{r['end']}" for r in ranges
    )


def service_text(data: dict[str, Any]) -> str:
    """Protocole et ports d'un service."""
    number = int(data["protocol"])
    text = _PROTOCOLS.get(number, f"protocole IP {number}")
    if data["destination_ports"]:
        text += f"/{_ports(data['destination_ports'])}"
    if data["source_ports"]:
        text += f" (ports source {_ports(data['source_ports'])})"
    for key, label in (("icmp_type", "type"), ("icmp_code", "code")):
        if data[key] is not None:
            text += f" {label} {data[key]}"
    return text


def address_text(data: dict[str, Any]) -> str:
    """Valeur d'un objet adresse ou d'une liste externe."""
    if "list_type" in data:
        return mask(f"{data['list_type']} : {data['source'] or 'source non déclarée'}")
    separator = " masque " if data["kind"] == "wildcard" else " - "
    return separator.join(v for v in (data["value"], data["value_end"]) if v)


def setting_path(path: list[list[str | None]]) -> str:
    """Chemin lisible d'une valeur de configuration."""
    return "/".join(tag or "" if name is None else f"{tag}[{name}]" for tag, name in path)


def items(value: Any, names: dict[str, str], field: str = "") -> list[Item]:
    """Fragments d'une valeur JSON quelconque du modèle."""
    if value is None or value in ([], ""):
        return []
    if isinstance(value, list):
        return [item for part in value for item in items(part, names, field)]
    if isinstance(value, dict):
        return [Item(_record(value, names))]
    if isinstance(value, bool):
        return [Item(word(field, str(value)) if field in _WORDS else "oui" if value else "non")]
    text = str(value)
    if text in names:
        return [Item(names[text], text)]
    return [Item(mask(word(field, text)))]


def _record(value: dict[str, Any], names: dict[str, str]) -> str:
    """Valeur composée, sur une ligne ; un secret n'y montre que sa nature."""
    if "fingerprint" in value:
        return MASKED
    parts = []
    for key, part in value.items():
        text = ", ".join(i.text for i in items(part, names, key))
        if text:
            parts.append(f"{key.removesuffix('_id')} : {text}")
    return " ; ".join(parts)


def _log(data: dict[str, Any], names: dict[str, str]) -> list[Item]:
    moments = [word("log", k) for k in ("start", "end") if data["log"][f"at_{k}"]]
    found = [Item(" et ".join(moments) or word("log", "none"))]
    return found + items(data.get("log_profile_id"), names)


def _hits(data: dict[str, Any], _names: dict[str, str]) -> list[Item]:
    hits = data["hits"]
    if hits is None:
        return [Item(word("hits", "unknown"))]
    last = f", dernier : {hits['last_hit']}" if hits["last_hit"] else ""
    return [Item(f"{hits['count']}{last}")]


def _services(data: dict[str, Any], names: dict[str, str]) -> list[Item]:
    if data.get("application_default"):
        return [Item("application-default")]
    return items(data.get("services"), names)


def _settings(data: dict[str, Any], _names: dict[str, str]) -> list[Item]:
    count = len(data.get("settings", ()))
    return [Item(f"{count} valeur(s), voir la fiche")] if count else []


def _kind(data: dict[str, Any], _names: dict[str, str]) -> list[Item]:
    own = data.get("kind")
    prefix = str(data["id"]).rpartition("-")[0]
    return [Item(_KINDS.get(str(own or prefix), str(own or prefix)))]


def _crypto(data: dict[str, Any], names: dict[str, str]) -> list[Item]:
    return items(data.get("crypto_profile_ids", data.get("crypto_profile_id")), names)


def _origin(data: dict[str, Any], _names: dict[str, str]) -> list[Item]:
    text = origin_text(data["origin"])
    return [Item(text)] if text else []


_SPECIAL: Final[dict[str, Callable[[dict[str, Any], dict[str, str]], list[Item]]]] = {
    "log": _log,
    "hits": _hits,
    "services": _services,
    "settings": _settings,
    "kind": _kind,
    "crypto": _crypto,
    "origin": _origin,
    "ports": lambda data, _names: [Item(service_text(data))],
    "value": lambda data, _names: [Item(address_text(data))],
}
_NEGATED: Final = {"sources": "negate_source", "destinations": "negate_destination"}


def cell(row: ElementRow, column: Column, names: dict[str, str]) -> list[Item]:
    """Contenu d'une cellule."""
    data = row.data
    if column.key == "context":
        return [Item(f"{row.device} / {row.context}")]
    special = _SPECIAL.get(column.key)
    if special is not None:
        return special(data, names)
    found = items(data.get(column.path), names, column.path)
    negated = _NEGATED.get(column.key)
    if negated is not None and data.get(negated):
        found.insert(0, Item("tout SAUF :"))
    return [Item(i.text[:TEXT_MAX] + ("…" if len(i.text) > TEXT_MAX else ""), i.ref) for i in found]


def remarks(data: dict[str, Any]) -> list[str]:
    """Mises en garde à lire avec l'élément."""
    found = []
    provenance = _PROVENANCE.get(vendor_hints.origin(data.get("vendor_extensions", {})))
    if provenance:
        found.append(provenance)
    if data.get("unmodeled"):
        found.append(f"critères non interprétés : {', '.join(data['unmodeled'])}")
    if data.get("schedule_id"):
        found.append("limitée à une plage horaire")
    if data.get("source_hip") or data.get("destination_hip"):
        found.append("limitée à un état de poste (HIP)")
    if data.get("rule_type") not in {None, "universal"}:
        found.append(f"règle {word('rule_type', data['rule_type'])}")
    if data.get("overridden_by"):
        found.append(f"remplacé par celui de {origin_text(data['overridden_by'])}")
    return found


@dataclass(frozen=True, slots=True)
class Line:
    """Ligne d'une fiche.

    Attributes:
        field: champ du modèle.
        items: valeur.
        origin: origine, si elle diffère de celle de l'élément.
    """

    field: str
    items: list[Item]
    origin: str = ""


def details(data: dict[str, Any], names: dict[str, str]) -> list[Line]:
    """Champs renseignés d'un élément, pour sa fiche."""
    origins = data.get("value_origins", {})
    column = {"log", "hits", "services"} if "log" in data else set()
    found = []
    for field, value in data.items():
        if field in HIDDEN_FIELDS:
            continue
        shown = _SPECIAL[field](data, names) if field in column else items(value, names, field)
        if shown:
            found.append(Line(field, shown, origin_text(origins.get(field))))
    return found


def settings(data: dict[str, Any]) -> list[Line]:
    """Valeurs de configuration conservées d'un élément."""
    return [
        Line(
            mask(setting_path(s["path"])),
            [Item(mask(v)) for v in s["values"]],
            origin_text(s["origin"]),
        )
        for s in data.get("settings", ())
    ]
