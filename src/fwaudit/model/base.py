"""Éléments communs du NIR : identité, traçabilité, extensions constructeur (ADR-0004 §2).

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
VendorKey = Annotated[
    str, StringConstraints(pattern=r"^(paloalto|fortinet|checkpoint|cisco|juniper)\.[a-z0-9_.-]+$")
]
Name = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Vendor(StrEnum):
    """Constructeurs pris en charge."""

    PALOALTO = "paloalto"
    FORTINET = "fortinet"
    CHECKPOINT = "checkpoint"
    CISCO = "cisco"
    JUNIPER = "juniper"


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


class NirElement(NirModel):
    """Élément identifiable du NIR.

    Attributes:
        id: identifiant stable et déterministe (voir :func:`make_id`).
        name: nom d'origine, conservé à l'identique.
        source_ref: emplacement d'origine (ignoré par l'équivalence sémantique).
        vendor_extensions: attributs non modélisés, clés préfixées par le constructeur.
        comment: commentaire d'origine.
        tags: étiquettes d'origine.
    """

    id: ElementId
    name: Name
    source_ref: SourceRef | None = None
    vendor_extensions: dict[VendorKey, JsonValue] = Field(default_factory=dict)
    comment: str | None = None
    tags: tuple[str, ...] = ()


def make_id(kind: str, scope: str, name: str) -> str:
    """Identifiant déterministe d'un élément (ADR-0004 §2).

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
