"""Document NIR, version, sérialisation canonique et migrations.

Un :class:`NirDocument` ne peut exister que **valide** : identifiants uniques, références
résolues vers des éléments du bon type, groupes sans cycle. Toute anomalie lève une erreur de
validation explicite à la construction (import ou désérialisation).

Sérialisation : JSON canonique (clés triées, séparateurs compacts, UTF-8), donc stable et
comparable par empreinte. Un document persisté dans une version antérieure passe par la chaîne
de migrations pures :data:`MIGRATIONS` avant validation.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterator
from typing import Any, Final, Literal, Self

from pydantic import model_validator

from fwaudit.model.base import NirElement, NirModel
from fwaudit.model.index import ContextIndex
from fwaudit.model.policy import Context, Device, ImportMeta
from fwaudit.model.scope import ConfigScope

NIR_VERSION: Final = "1.2.0"
"""Version courante du schéma NIR (semver : MAJEUR rupture, MINEUR ajout rétrocompatible)."""

Migration = Callable[[dict[str, Any]], dict[str, Any]]
MIGRATIONS: dict[str, tuple[str, Migration]] = {
    "1.0.0": ("1.1.0", dict),
    "1.1.0": ("1.2.0", dict),
}
"""Migrations pures : version source → (version cible, fonction).

1.1.0 n'ajoute que des champs facultatifs : origines, catégories d'URL, système, sections. 1.2.0 :
niveaux de configuration d'une console centrale, provenance des comptes et services
d'administration."""


class NirDocument(NirModel):
    """Document NIR complet.

    Attributes:
        nir_version: version du schéma.
        meta: métadonnées d'import.
        devices: équipements.
        scopes: niveaux d'une console centrale, parents avant enfants ; vide sans console, ou pour
            un import antérieur à la version 1.2.0.
    """

    nir_version: Literal["1.2.0"] = NIR_VERSION
    meta: ImportMeta
    devices: tuple[Device, ...] = ()
    scopes: tuple[ConfigScope, ...] = ()

    @model_validator(mode="after")
    def _check_integrity(self) -> Self:
        problems = integrity_problems(self)
        if problems:
            raise ValueError("NIR invalide : " + " ; ".join(problems))
        return self

    def contexts(self) -> Iterator[Context]:
        """Parcourt tous les contextes de tous les équipements."""
        for device in self.devices:
            yield from device.contexts


def iter_elements(value: object) -> Iterator[NirElement]:
    """Parcourt récursivement tous les éléments identifiables d'un modèle."""
    if isinstance(value, NirElement):
        yield value
    if isinstance(value, NirModel):
        for name in type(value).model_fields:
            yield from iter_elements(getattr(value, name))
    elif isinstance(value, tuple):
        for item in value:
            yield from iter_elements(item)


def integrity_problems(document: NirDocument) -> list[str]:
    """Anomalies d'intégrité : identifiants dupliqués, références invalides, cycles."""
    counts = Counter(element.id for element in iter_elements(document))
    problems = [f"identifiant dupliqué : {ident}" for ident, count in counts.items() if count > 1]
    for context in document.contexts():
        problems.extend(ContextIndex(context).problems())
    problems.extend(_scope_problems(document))
    return problems


def _scope_problems(document: NirDocument) -> list[str]:
    """Niveaux en double, hérités sans être décrits, ou citant un contexte inconnu."""
    refs = Counter(scope.ref for scope in document.scopes)
    known = {context.id for context in document.contexts()}
    problems = [f"niveau dupliqué : {ref.name}" for ref, count in refs.items() if count > 1]
    for scope in document.scopes:
        problems.extend(f"niveau inconnu : {ref.name}" for ref in scope.inherits if ref not in refs)
        unknown = {*scope.contexts, *scope.assigned} - known
        problems.extend(f"contexte inconnu : {ident}" for ident in sorted(unknown))
    return problems


def to_json(document: NirDocument) -> str:
    """Sérialise en JSON canonique (clés triées, compact, déterministe)."""
    data = document.model_dump(mode="json")
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def migrate(data: dict[str, Any]) -> dict[str, Any]:
    """Applique la chaîne de migrations jusqu'à la version courante.

    Raises:
        ValueError: version absente ou inconnue.
    """
    version = data.get("nir_version")
    seen: set[str] = set()
    while version != NIR_VERSION:
        if not isinstance(version, str) or version not in MIGRATIONS or version in seen:
            raise ValueError(f"version de NIR non prise en charge : {version!r}")
        seen.add(version)
        version, step = MIGRATIONS[version]
        data = step(data)
        data["nir_version"] = version
    return data


def from_json(text: str) -> NirDocument:
    """Désérialise, migre si nécessaire et valide un document.

    Raises:
        ValueError: JSON invalide, version inconnue ou document invalide.
    """
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("un document NIR est un objet JSON")
    return NirDocument.model_validate(migrate(data))


def json_schema() -> dict[str, Any]:
    """Schéma JSON du document NIR (mode validation), exporté dans ``docs/nir/``."""
    schema = NirDocument.model_json_schema(mode="validation")
    schema["$id"] = f"urn:fwaudit:nir:{NIR_VERSION}"
    schema["title"] = f"NIR fwaudit {NIR_VERSION}"
    return schema


def json_schema_text() -> str:
    """Schéma JSON sérialisé de façon stable (indenté, clés triées, fin de ligne finale)."""
    return json.dumps(json_schema(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
