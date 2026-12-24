"""Registre des renderers, par constructeur."""

from __future__ import annotations

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor
from fwaudit.renderers.base import Renderer
from fwaudit.renderers.checkpoint import CheckpointRenderer
from fwaudit.renderers.cisco import AsaRenderer
from fwaudit.renderers.fortinet import FortiosRenderer
from fwaudit.renderers.juniper import JunosRenderer
from fwaudit.renderers.paloalto import PanosRenderer

RENDERERS: tuple[Renderer, ...] = (
    PanosRenderer(),
    FortiosRenderer(),
    CheckpointRenderer(),
    AsaRenderer(),
    JunosRenderer(),
)


def get_renderer(vendor: Vendor) -> Renderer:
    """Renderer du constructeur ``vendor``.

    Raises:
        ValidationError: aucun renderer pour ce constructeur.
    """
    for renderer in RENDERERS:
        if renderer.vendor == vendor:
            return renderer
    msg = f"aucun renderer disponible pour {vendor.value}"
    raise ValidationError(msg)
