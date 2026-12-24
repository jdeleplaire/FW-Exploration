"""Renderer Junos : NIR vers des commandes ``set`` (ADR-0019).

Les instructions d'origine d'un élément inchangé sont réécrites à leur place ; un élément modifié,
ou venu d'un autre constructeur, est régénéré. Les désactivations sont écrites en dernier : elles
exigent que leur cible existe.
"""

from __future__ import annotations

from typing import Final

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Context, Device
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.model.secrets import MARKER_PREFIX
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.juniper.nat import NatWriter
from fwaudit.renderers.juniper.objects import ObjectWriter
from fwaudit.renderers.juniper.policy import PolicyWriter
from fwaudit.renderers.juniper.state import Output, RenderState, Section, Words, clean_name
from fwaudit.renderers.juniper.system import (
    assign_interfaces,
    write_admin,
    write_interfaces,
    write_routes,
    write_zones,
)
from fwaudit.vendors.juniper import (
    EXT_DEVICE_NAME,
    EXT_PREFIX,
    EXT_SOURCE,
    PARSER_NAME,
    source_lines,
    split_command,
)
from fwaudit.vendors.provenance import as_strings

_HOST_NAME: Final = ("system", "host-name")


class JunosRenderer:
    """Renderer de configuration Junos (pare-feu SRX)."""

    name = PARSER_NAME
    vendor = Vendor.JUNIPER

    def render(self, document: NirDocument) -> RenderResult:
        """Produit la configuration du document.

        Raises:
            ValidationError: document sans équipement.
        """
        if not document.devices:
            msg = "document NIR sans équipement"
            raise ValidationError(msg)
        native = document.meta.parser == PARSER_NAME
        issues: list[ConversionIssue] = []
        # Une console décrit aussi des équipements sans configuration propre : rien à écrire.
        devices = [d for d in document.devices if any(map(_has_content, d.contexts))]
        devices = devices or list(document.devices[:1])
        parts = [_render_device(device, issues, native=native) for device in devices]
        if len(devices) > 1:
            parts = [
                f"# ===== Équipement {number} : {clean_name(device.name)} =====\n{part}"
                for number, (device, part) in enumerate(zip(devices, parts, strict=True), 1)
            ]
            issues.append(
                ConversionIssue(
                    feature="device.several",
                    severity=Severity.BLOCKING,
                    explanation=f"Le fichier contient {len(devices)} équipements, séparés par une "
                    "ligne « # ===== ». Le découper : chargé d'un bloc, il mélangerait leurs "
                    "politiques.",
                )
            )
        text = "\n".join(parts)
        if MARKER_PREFIX in text:
            issues.append(
                ConversionIssue(
                    feature="secret.marker",
                    severity=Severity.WARNING,
                    explanation="Des secrets sont remplacés par un marqueur "
                    "« FWAUDIT-SECRET-REF » : à ressaisir avant tout chargement.",
                )
            )
        return RenderResult(
            text=text + "\n",
            filename="junos.set",
            media_type="text/plain",
            report=ConversionReport(issues=tuple(dict.fromkeys(issues))),
        )


def _has_content(context: Context) -> bool:
    return bool(
        context.rulebases or context.interfaces or context.addresses or context.admin_access
    )


def _render_device(device: Device, issues: list[ConversionIssue], *, native: bool) -> str:
    """Instructions d'un équipement."""
    state = RenderState(issues)
    for context in device.contexts:
        _render_context(device, context, state, native=native)
    if not native and len(device.contexts) > 1:
        state.issue(
            Severity.WARNING,
            "context.logical_systems",
            "Chaque contexte devient un système logique : vérifier que le modèle SRX et sa "
            "licence le permettent, et relier les systèmes entre eux au besoin.",
        )
    return state.text()


def _render_context(device: Device, context: Context, state: RenderState, *, native: bool) -> None:
    """Instructions d'un contexte."""
    output = Output(context, state, prefix=_prefix(device, context, native=native), native=native)
    output.assign_names()
    assign_interfaces(output)
    objects = ObjectWriter(output)
    write_interfaces(output)
    write_zones(output)
    objects.write()
    PolicyWriter(output, objects).write()
    NatWriter(output).write()
    write_routes(output)
    write_admin(output)
    for block in context.unparsed:
        if EXT_SOURCE in block.vendor_extensions:
            output.original(block, Section.SYSTEM)
        else:
            state.issue(
                Severity.LOSS,
                "unparsed",
                f"Bloc « {block.name} » d'un autre format : non rendu.",
                block.id,
            )
    if context is device.contexts[0]:
        _write_header(device, output)
    else:
        output.original(context, Section.SYSTEM)


def _prefix(device: Device, context: Context, *, native: bool) -> Words:
    """Chemin du système logique qui porte un contexte."""
    if native:
        return tuple(as_strings(context.vendor_extensions.get(EXT_PREFIX)))
    if len(device.contexts) == 1:
        return ()
    return ("logical-systems", clean_name(context.name))


def _write_header(device: Device, output: Output) -> None:
    """Version, nom de l'équipement et rattachement des carnets d'adresses."""
    kept = output.context.vendor_extensions.get(EXT_DEVICE_NAME) == device.name
    named = kept
    for rank, text in source_lines(output.context):
        words = split_command(text)[1:]
        if kept or words[:2] != _HOST_NAME:
            output.state.original([(rank, text)], Section.SYSTEM)
            continue
        if named:
            continue
        named = True
        output.line((*_HOST_NAME, device.name), Section.SYSTEM, rank, main=True)
    if not named:
        output.line((*_HOST_NAME, clean_name(device.name)), Section.SYSTEM, main=True)
