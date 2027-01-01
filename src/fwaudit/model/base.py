"""Éléments communs du NIR : identité, traçabilité, extensions constructeur.

Tout élément du NIR hérite de :class:`NirElement`. Les modèles sont **immuables** et refusent les
champs inconnus : un parseur ne peut pas glisser silencieusement un attribut non prévu ; ce qui
n'est pas modélisé va dans ``vendor_extensions`` (espace de noms du constructeur obligatoire) ou
dans un ``UnparsedBlock``.
"""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints

ID_HEX_LENGTH = 24
ElementId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z_]*-[0-9a-f]{24}$")]
VendorKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9]*\.[a-z0-9_.-]+$")]
Name = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Vendor(StrEnum):
    """Constructeurs pris en charge."""

    PALOALTO = "paloalto"


class NirModel(BaseModel):
    """Base de tous les modèles du NIR : immuable, champs inconnus refusés."""

    model_config = ConfigDict(frozen=True, extra="forbid", use_enum_values=False)


class SourceRef(NirModel):
    """Emplacement d'origine d'un élément dans le fichier importé.

    Attributes:
        file: nom du fichier importé (sans chemin).
        line_start: première ligne (formats texte).
        line_end: dernière ligne (formats texte).
        xpath: chemin XPath (formats XML).
        fragment_sha256: empreinte du fragment d'origine.
    """

    file: Name
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    xpath: str | None = None
    fragment_sha256: Sha256 | None = None


class OriginLevel(StrEnum):
    """Niveau de configuration qui définit un élément ou une valeur."""

    DEVICE = "device"
    VSYS = "vsys"
    SHARED = "shared"
    DEVICE_GROUP = "device_group"
    TEMPLATE = "template"
    TEMPLATE_STACK = "template_stack"
    PANORAMA = "panorama"
    PREDEFINED = "predefined"


class Origin(NirModel):
    """Provenance d'un élément ou d'une valeur.

    Attributes:
        level: niveau de configuration.
        name: nom du vsys, du device group, du template ou de la pile, le cas échéant.
        pushed: élément poussé par Panorama.
    """

    level: OriginLevel
    name: str | None = None
    pushed: bool = False


class NirElement(NirModel):
    """Élément identifiable du NIR.

    Attributes:
        id: identifiant stable et déterministe (voir :func:`make_id`).
        name: nom d'origine, conservé à l'identique.
        source_ref: emplacement d'origine (ignoré par l'équivalence sémantique).
        vendor_extensions: attributs non modélisés, clés préfixées par le constructeur.
        comment: commentaire d'origine.
        tags: étiquettes d'origine.
        origin: niveau qui définit l'élément.
        overridden_by: niveau dont un élément de même nom remplace celui-ci.
        value_origins: origine des champs définis à un autre niveau que l'élément.
    """

    id: ElementId
    name: Name
    source_ref: SourceRef | None = None
    vendor_extensions: dict[VendorKey, JsonValue] = Field(default_factory=dict)
    comment: str | None = None
    tags: tuple[str, ...] = ()
    origin: Origin | None = None
    overridden_by: Origin | None = None
    value_origins: dict[str, Origin] = Field(default_factory=dict)


def make_id(kind: str, scope: str, name: str) -> str:
    """Identifiant déterministe d'un élément.

    Deux imports d'une même configuration produisent les mêmes identifiants, ce qui permet de
    comparer des versions et de rattacher des logs.

    Args:
        kind: type d'élément en minuscules (``address``, ``rule``…).
        scope: portée qui rend le nom unique (identifiant du contexte, de la base de règles…).
        name: nom d'origine.

    Returns:
        ``<kind>-<24 chiffres hexadécimaux>``.

    Raises:
        ValueError: type d'élément mal formé.
    """
    if not kind or not all(char.islower() or char == "_" for char in kind):
        raise ValueError(f"type d'élément invalide : {kind!r}")
    digest = hashlib.sha256("\x1f".join((kind, scope, name)).encode()).hexdigest()
    return f"{kind}-{digest[:ID_HEX_LENGTH]}"


Path = tuple[tuple[str, str | None], ...]
"""Chemin structuré : suite de (balise, nom de l'entrée ou ``None``)."""


class Setting(NirModel):
    """Valeur de configuration conservée avec son chemin, sans interprétation.

    Attributes:
        path: chemin relatif à l'élément porteur.
        values: valeur unique, ou membres d'une liste (vide : élément présent sans valeur).
        is_list: la valeur est une liste de membres.
        origin: niveau qui définit la valeur, s'il diffère de celui de l'élément porteur.
    """

    path: Path
    values: tuple[str, ...] = ()
    is_list: bool = False
    origin: Origin | None = None


class ConfiguredElement(NirElement):
    """Élément dont toutes les valeurs de configuration sont conservées.

    Attributes:
        config_path: chemin de l'élément dans le fichier importé.
        settings: valeurs, dans l'ordre du document.
    """

    config_path: Path = ()
    settings: tuple[Setting, ...] = ()
