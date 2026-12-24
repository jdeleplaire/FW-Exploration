"""Renderer ASA : NIR vers une configuration texte (ADR-0018).

Les lignes d'origine d'un élément inchangé sont réécrites à leur place ; un élément modifié, ou
venu d'un autre constructeur, est régénéré. Un document à plusieurs contextes produit leurs
configurations bout à bout, comme le parseur les accepte.
"""

from __future__ import annotations

from typing import Final

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Context, Device
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.model.secrets import MARKER_PREFIX
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.cisco.objects import ObjectWriter
from fwaudit.renderers.cisco.policy import NatWriter, PolicyWriter
from fwaudit.renderers.cisco.state import Chunk, Output, RenderState, clean_name
from fwaudit.renderers.cisco.system import write_admin, write_interfaces, write_routes
from fwaudit.vendors.cisco import (
    EXT_HOSTNAME,
    EXT_PLATFORM,
    EXT_SOURCE,
    EXT_VERSION,
    FMC_PARSER_NAME,
    PLATFORM_FTD,
    SINGLE_CONTEXT,
)

DEFAULT_VERSION: Final = "ASA Version 9.16(4)"
MAX_HOSTNAME: Final = 63


class AsaRenderer:
    """Renderer de configuration ASA."""

    name = "cisco.asa"
    vendor = Vendor.CISCO

    def render(self, document: NirDocument) -> RenderResult:
        """Produit la configuration du document.

        Raises:
            ValidationError: document sans équipement, ou issu d'un FMC.
        """
        if not document.devices:
            msg = "document NIR sans équipement"
            raise ValidationError(msg)
        if document.meta.parser == FMC_PARSER_NAME:
            msg = (
                "export natif d'un import FMC non disponible : une politique FTD se modifie dans "
                "le FMC, elle ne se charge pas depuis un fichier texte (ADR-0018)"
            )
            raise ValidationError(msg)
        state = RenderState()
        parts = [
            _render_context(device, context, state)
            for device in document.devices
            for context in device.contexts
        ]
        text = "\n".join(parts)
        if document.devices[0].vendor_extensions.get(EXT_PLATFORM) == PLATFORM_FTD:
            state.issue(
                Severity.WARNING,
                "ftd.read_only",
                "Configuration FTD : ce texte sert à la revue. La politique d'un FTD se déploie "
                "depuis son FMC ou son gestionnaire local.",
            )
        if MARKER_PREFIX in text:
            state.issue(
                Severity.WARNING,
                "secret.marker",
                "Des secrets sont remplacés par un marqueur « FWAUDIT-SECRET-REF » : à ressaisir "
                "avant tout chargement.",
            )
        return RenderResult(
            text=text + "\n",
            filename="running-config.txt",
            media_type="text/plain",
            report=ConversionReport(issues=tuple(dict.fromkeys(state.issues))),
        )


def _render_context(device: Device, context: Context, state: RenderState) -> str:
    """Configuration d'un contexte."""
    ftd = device.vendor_extensions.get(EXT_PLATFORM) == PLATFORM_FTD
    native = EXT_PLATFORM in device.vendor_extensions
    output = Output(context, state, ftd=ftd, native=native)
    output.assign_nameifs()
    output.assign_names()
    objects = ObjectWriter(output)
    write_interfaces(output)
    objects.write()
    PolicyWriter(output, objects).write()
    NatWriter(output, objects).write()
    write_routes(output)
    write_admin(output)
    _write_kept(output)
    output.original(context, None)
    header = [": Saved", ":"]
    if device.model and context is device.contexts[0] and native:
        header.append(f": Hardware:   {device.model},")
    version = context.vendor_extensions.get(EXT_VERSION)
    if isinstance(version, str) or not native:
        header.append(str(version or DEFAULT_VERSION))
    header.append("!")
    rank = context.vendor_extensions.get(EXT_HOSTNAME)
    if isinstance(rank, int):
        name = device.name if context.name == SINGLE_CONTEXT else context.name
        if len(name.split()) != 1:  # nom modifié depuis l'import
            name = clean_name(name, MAX_HOSTNAME)
        output.chunks.append(Chunk(f"hostname {name}", rank))
    elif not native:
        single = len(device.contexts) == 1
        name = device.name if single else f"{device.name}-{context.name}"
        header.append(f"hostname {clean_name(name, MAX_HOSTNAME)}")
    return "\n".join([*header, output.text(), ": end"])


def _write_kept(output: Output) -> None:
    """Blocs conservés : remis à leur place, ou signalés s'ils viennent d'un autre format."""
    for block in output.context.unparsed:
        if block.id in output.claimed:
            continue
        if EXT_SOURCE in block.vendor_extensions:
            output.original(block, None)
        else:
            output.state.issue(
                Severity.LOSS,
                "unparsed",
                f"Bloc « {block.name} » d'un autre format : non rendu.",
                block.id,
            )
