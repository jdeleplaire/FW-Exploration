"""Tri des documents Check Point **par leur contenu** : objets, couches, NAT, paquets (ADR-0017).

Les noms de fichiers d'une archive dépendent de la version de l'outil d'export ; la forme des
objets de la Management API, elle, est stable. Chaque document est donc parcouru en entier et
chaque élément rangé d'après son ``type``. Le nom de fichier ne sert qu'à rattacher une liste de
règles livrée sans en-tête à sa couche ou à son paquet.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Final

from fwaudit.parsers.checkpoint.archive import JsonFile
from fwaudit.vendors.checkpoint import (
    ACCESS_TYPES,
    BLOCK_OTHER,
    DEFAULT_DOMAIN,
    NAT_TYPES,
    PRESERVED_KEY,
    SECTION_TYPES,
    VOLATILE_KEYS,
    Json,
    derived_uid,
)

MAX_NAME: Final = 1024
MAX_DEPTH: Final = 100
RULE_TYPES: Final = ACCESS_TYPES | NAT_TYPES
# Attributs d'une réponse paginée qui ne décrivent pas la couche elle-même.
PAGE_KEYS: Final = frozenset(
    {"rulebase", "objects-dictionary", "from", "to", "total", "uid", "name", "type", "domain"}
)
# L'index de l'archive nomme ses champs autrement que la Management API.
INDEX_NAMES: Final = {
    "packageName": "name",
    "accessLayers": "access-layers",
    "installedOn": "installation-targets",
}


@dataclass
class Row:
    """Règle d'une couche, avec sa section.

    Attributes:
        rule: règle telle que lue.
        section: identifiant et titre de la section, le cas échéant.
        position: rang dans la couche.
    """

    rule: Json
    section: list[str] | None = None
    position: int = 0

    @property
    def uid(self) -> str:
        """Identifiant de la règle."""
        return str(self.rule["uid"])


@dataclass
class Layer:
    """Couche d'accès ou base NAT, pages réunies.

    Attributes:
        uid: identifiant.
        name: nom.
        domain: domaine.
        meta: autres attributs (action de fin de couche…).
        rows: règles dans l'ordre d'évaluation.
        named: vrai si le document donne le nom de la couche, faux s'il vient du nom de fichier.
    """

    uid: str
    name: str
    domain: str
    meta: Json = field(default_factory=dict)
    rows: list[Row] = field(default_factory=list)
    named: bool = True


@dataclass
class Bag:
    """Éléments triés d'un import.

    Attributes:
        objects: objets par identifiant.
        packages: paquets de politique.
        layers: couches d'accès par identifiant.
        nat: bases NAT.
        blocks: éléments conservés sans analyse : (nature, valeur).
        notes: remarques destinées au rapport.
    """

    objects: dict[str, Json] = field(default_factory=dict)
    packages: list[Json] = field(default_factory=list)
    layers: dict[str, Layer] = field(default_factory=dict)
    nat: list[Layer] = field(default_factory=list)
    blocks: list[tuple[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    _names: dict[str, list[str]] = field(default_factory=dict)
    _pages: list[tuple[int, int, Layer, list[Any], bool]] = field(default_factory=list)

    # --- Résolution ----------------------------------------------------------------------------

    def resolve(self, ref: object, domain: str = "") -> Json | None:
        """Objet désigné par un identifiant, un nom ou un objet en ligne.

        À nom égal dans plusieurs domaines, celui de ``domain`` l'emporte.
        """
        if isinstance(ref, dict):
            ref = ref.get("uid") or ref.get("name")
        if not isinstance(ref, str):
            return None
        if ref in self.objects:
            return self.objects[ref]
        found = [self.objects[uid] for uid in self._names.get(ref, ())]
        same = [item for item in found if domain_of(item) == domain]
        return next(iter(same or found), None)

    def discard(self, uid: str) -> None:
        """Retire un objet, et son nom de l'index."""
        self._names[str(self.objects.pop(uid)["name"])].remove(uid)

    # --- Remplissage ---------------------------------------------------------------------------

    def fill(self, files: list[JsonFile]) -> None:
        """Range tous les documents, puis réunit les pages des couches."""
        for file in files:
            if not self._visit(file.value, PurePosixPath(file.name).stem, 0):
                self.blocks.append((BLOCK_OTHER, file.value))
                self.notes.append(f"document non reconnu, conservé tel quel : {file.name[:200]}")
        for uid, item in self.objects.items():
            self._names.setdefault(str(item["name"]), []).append(uid)
        self._pages.sort(key=lambda page: page[:2])
        for _, _, layer, items, is_nat in self._pages:
            merged = self._target(layer, is_nat)
            merged.meta = {**layer.meta, **merged.meta}
            merged.rows.extend(_rows(items))
        for layer in (*self.layers.values(), *self.nat):
            self._deduplicate(layer)

    def _target(self, layer: Layer, is_nat: bool) -> Layer:
        """Couche où ranger une page (celle déjà vue du même identifiant)."""
        if not is_nat:
            return self.layers.setdefault(layer.uid, layer)
        known = next((item for item in self.nat if item.uid == layer.uid), None)
        if known is None:
            self.nat.append(layer)
        return known or layer

    def _deduplicate(self, layer: Layer) -> None:
        """Retire les règles répétées d'une page à l'autre et numérote les autres."""
        seen: dict[str, Json] = {}
        kept: list[Row] = []
        for index, row in enumerate(layer.rows):
            uid = row.rule.get("uid")
            if not isinstance(uid, str) or not uid:
                row.rule["uid"] = derived_uid(layer.uid, str(index))
            elif uid in seen and seen[uid] == row.rule:
                continue
            elif uid in seen:
                self.notes.append(f"couche « {layer.name} » : identifiant de règle répété ({uid})")
                row.rule["uid"] = derived_uid(layer.uid, uid, str(index))
            seen[row.uid] = row.rule
            row.position = len(kept)
            kept.append(row)
        layer.rows = kept

    def _visit(self, value: Any, stem: str, depth: int) -> bool:
        """Range ``value`` et son contenu ; vrai si au moins un élément est reconnu."""
        if depth > MAX_DEPTH:
            self.notes.append("structure trop profonde : contenu ignoré au-delà de la limite")
            return True
        if isinstance(value, list):
            return self._visit_list(value, stem, depth)
        return isinstance(value, dict) and self._visit_dict(value, stem, depth)

    def _visit_list(self, items: list[Any], stem: str, depth: int) -> bool:
        kinds = {kind_of(item) for item in items if isinstance(item, dict)}
        if kinds & RULE_TYPES:
            is_nat = bool(kinds & NAT_TYPES)
            uid = derived_uid("nat" if is_nat else "layer", stem)
            layer = Layer(uid, stem, DEFAULT_DOMAIN, named=False)
            self._pages.append((0, len(self._pages), layer, items, is_nat))
            self._visit_rules(items, stem, depth)
            return True
        # Pas de court-circuit : chaque élément doit être rangé.
        return any([self._visit(item, stem, depth + 1) for item in items])

    def _visit_rules(self, items: list[Any], stem: str, depth: int) -> None:
        """Range les objets donnés en ligne dans les colonnes des règles."""
        for item in items:
            if isinstance(item, dict):
                for key, inner in item.items():
                    if key != "rulebase":  # contenu de section : déjà mis à plat
                        self._visit(inner, stem, depth + 1)

    def _visit_dict(self, value: Json, stem: str, depth: int) -> bool:
        if isinstance(value.get("rulebase"), list):
            return self._visit_rulebase(value, stem, depth)
        if kind_of(value) in RULE_TYPES:
            self._visit_rules([value], stem, depth)
            return True
        preserved = value.get(PRESERVED_KEY)
        for item in preserved if isinstance(preserved, list) else []:
            if not self._visit(item, stem, depth + 1):
                self.blocks.append((BLOCK_OTHER, item))
        package = _as_package(value)
        if package is not None:
            self.packages.append(package)
        else:
            self._register(value)
        inner = [
            self._visit(item, stem, depth + 1) for k, item in value.items() if k != PRESERVED_KEY
        ]
        return package is not None or _is_object(value) or any(inner) or "objects" in value

    def _visit_rulebase(self, value: Json, stem: str, depth: int) -> bool:
        """Réponse ``show access-rulebase`` ou ``show nat-rulebase`` (une page)."""
        items = value["rulebase"]
        kinds = {kind_of(item) for item in _flatten(items)}
        is_nat = bool(kinds & NAT_TYPES) or (not kinds and "package" in value)
        self._visit(value.get("objects-dictionary", []), stem, depth + 1)
        if kinds and not kinds & RULE_TYPES:
            preserved = {k: v for k, v in value.items() if k != "objects-dictionary"}
            self.blocks.append((BLOCK_OTHER, preserved))
            self.notes.append(f"base de règles non analysée : {str(value.get('name', stem))[:200]}")
            return True
        name = _name(value.get("name"))
        uid = value.get("uid")
        layer = Layer(
            uid
            if isinstance(uid, str) and uid
            else derived_uid("nat" if is_nat else "layer", stem),
            name or stem or "couche",
            domain_of(value),
            {k: v for k, v in value.items() if k not in PAGE_KEYS | VOLATILE_KEYS},
            named=name is not None,
        )
        start = value.get("from")
        rank = start if isinstance(start, int) else 0
        self._pages.append((rank, len(self._pages), layer, items, is_nat))
        self._visit_rules(_flatten(items), stem, depth)
        return True

    def _register(self, value: Json) -> None:
        """Range un objet ; une forme abrégée est complétée par une forme détaillée."""
        if not _is_object(value):
            return
        uid = str(value["uid"])
        known = self.objects.get(uid)
        details = {k: v for k, v in value.items() if k not in VOLATILE_KEYS}
        if known is None:
            details["name"] = _name(value.get("name")) or uid
            self.objects[uid] = details
        else:
            for key, item in details.items():
                known.setdefault(key, item)


def kind_of(value: Json) -> str:
    """Type d'un élément (chaîne vide s'il est absent ou mal formé)."""
    kind = value.get("type")
    return kind if isinstance(kind, str) else ""


def _name(value: object) -> str | None:
    """Nom exploitable, sinon ``None``."""
    return value if isinstance(value, str) and 0 < len(value) <= MAX_NAME else None


def _is_object(value: Json) -> bool:
    return all(isinstance(value.get(key), str) and value[key] for key in ("uid", "type"))


def domain_of(value: Json) -> str:
    """Nom du domaine d'un élément (domaine par défaut s'il n'est pas précisé)."""
    raw = value.get("domain")
    name = raw.get("name") if isinstance(raw, dict) else raw
    return _name(name) or DEFAULT_DOMAIN


def _as_package(value: Json) -> Json | None:
    """Paquet de politique (``show package`` ou entrée de l'index), sinon ``None``."""
    named = {INDEX_NAMES.get(key, key): item for key, item in value.items()}
    if value.get("type") != "package" and not (
        isinstance(named.get("access-layers"), list) and "type" not in value
    ):
        return None
    name = _name(named.get("name"))
    if name is None:
        return None
    package = {k: v for k, v in named.items() if k not in VOLATILE_KEYS}
    package["type"] = "package"
    if not isinstance(package.get("uid"), str) or not package["uid"]:
        package["uid"] = derived_uid("package", domain_of(value), name)
    return package


def _flatten(items: list[Any]) -> list[Json]:
    """Sections et règles, à plat."""
    found: list[Json] = []
    for item in items:
        if isinstance(item, dict):
            found.append(item)
            nested = item.get("rulebase")
            if isinstance(nested, list):
                found.extend(child for child in nested if isinstance(child, dict))
    return found


def _rows(items: list[Any]) -> Iterator[Row]:
    """Règles d'une page, avec leur section (imbriquée ou en simple titre)."""
    current: list[str] | None = None
    for item in items:
        if not isinstance(item, dict):
            continue
        if kind_of(item) not in SECTION_TYPES:
            yield Row(dict(item), current)
            continue
        name = str(item.get("name") or "")
        section = [str(item.get("uid") or derived_uid("section", name)), name]
        nested = item.get("rulebase")
        if isinstance(nested, list):
            for child in nested:
                if isinstance(child, dict):
                    yield Row(dict(child), section)
            current = None
        else:
            current = section
