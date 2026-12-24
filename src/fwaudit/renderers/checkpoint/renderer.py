"""Renderer Check Point : NIR vers JSON de la Management API ou commandes Gaia (ADR-0017).

Le JSON produit a la forme des réponses de la Management API : il se relit par l'application et
sert de référence pour une revue. Il ne se charge pas tel quel dans SmartConsole. Rien n'est
jamais envoyé à un serveur de management ni à une passerelle.
"""

from __future__ import annotations

import json
from typing import Final

from fwaudit.core.errors import ValidationError
from fwaudit.model import secrets
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import AddressSpace, Context, Device, UnparsedBlock
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.renderers.base import RenderResult, foreign_policy_issues
from fwaudit.renderers.checkpoint import gaia
from fwaudit.renderers.checkpoint.objects import ObjectWriter
from fwaudit.renderers.checkpoint.policy import PolicyWriter
from fwaudit.renderers.checkpoint.state import RenderState
from fwaudit.vendors.checkpoint import (
    BLOCK_LAYER,
    BLOCK_NAT,
    BLOCK_OBJECT,
    BLOCK_RULE,
    EXT_BLOCK,
    EXT_PACKAGE,
    EXT_ROLE,
    EXT_SYSTEM,
    PARSER_NAME,
    PRESERVED_KEY,
    ROLE_MANAGEMENT,
    SYSTEM_GAIA,
    Json,
    derived_uid,
)

FILENAME: Final = "checkpoint-policy.json"


class CheckpointRenderer:
    """Renderer Check Point (politique ou système Gaia, selon le document)."""

    name = PARSER_NAME
    vendor = Vendor.CHECKPOINT

    def render(self, document: NirDocument) -> RenderResult:
        """Produit l'export natif du document.

        Raises:
            ValidationError: document sans équipement.
        """
        if not document.devices:
            msg = "document NIR sans équipement"
            raise ValidationError(msg)
        state = RenderState()
        if document.devices[0].vendor_extensions.get(EXT_SYSTEM) == SYSTEM_GAIA:
            text = gaia.render(document.devices[0], state)
            filename, media_type = gaia.FILENAME, "text/plain"
        else:
            value = DocumentWriter(state).write(document)
            text = json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
            filename, media_type = FILENAME, "application/json"
        count = text.count(secrets.MARKER_PREFIX)
        if count:
            state.issue(
                Severity.WARNING,
                "secrets.markers",
                f"{count} secret(s) remplacé(s) par un marqueur : à ressaisir.",
            )
        return RenderResult(
            text, filename, media_type, ConversionReport(issues=tuple(state.issues))
        )


class DocumentWriter:
    """Assemble paquets, couches, NAT et objets de tous les équipements."""

    def __init__(self, state: RenderState) -> None:
        """Prépare un export vide."""
        self.state = state
        self.policy = PolicyWriter(state)
        self.packages: dict[str, Json] = {}
        self.preserved: list[object] = []

    def write(self, document: NirDocument) -> Json:
        """Export complet, objets triés pour un rendu stable."""
        for device in document.devices:
            for context in device.contexts:
                self._context(device, context)
        self._report_names()
        rendered = sorted(self.policy.layers.values(), key=lambda layer: layer.uid)
        objects = sorted(self.state.objects.values(), key=lambda o: (str(o["type"]), str(o["uid"])))
        return {
            "packages": list(self.packages.values()),
            "access-rulebases": [layer.render() for layer in rendered if not layer.is_nat],
            "nat-rulebases": [layer.render() for layer in rendered if layer.is_nat],
            "objects": objects,
            PRESERVED_KEY: self.preserved,
        }

    def _context(self, device: Device, context: Context) -> None:
        writer = ObjectWriter(context, self.state)
        writer.write_all()
        package = context.vendor_extensions.get(EXT_PACKAGE)
        if isinstance(package, dict):
            self.policy.access(context, writer)
            self.packages.setdefault(str(package["uid"]), dict(package))
            self.policy.nat(context, writer, str(package["uid"]))
        elif device.vendor_extensions.get(EXT_ROLE) != ROLE_MANAGEMENT:
            self._foreign(device, context, writer)
        for block in context.unparsed:
            self._block(block)

    def _foreign(self, device: Device, context: Context, writer: ObjectWriter) -> None:
        """Contexte d'un autre constructeur : passerelle, paquet et couche créés pour lui."""
        name = device.name if len(device.contexts) == 1 else f"{device.name}-{context.name}"
        uid = derived_uid("package", context.id)
        self.state.issues.extend(
            foreign_policy_issues(context, AddressSpace.PRE_NAT, Vendor.CHECKPOINT)
        )
        layers = self.policy.access(context, writer)
        self.packages[uid] = {
            "uid": uid,
            "name": f"Politique {name}"[:1024],
            "type": "package",
            "access-layers": layers,
        }
        self.policy.nat(context, writer, uid)
        self.state.emit(
            {
                "uid": derived_uid("gateway", context.id),
                "name": name[:1024],
                "type": "simple-gateway",
                "policy": {"access-policy-name": f"Politique {name}"[:1024]},
            }
        )
        if context.interfaces or context.routes or context.admin_access is not None:
            self.state.issue(
                Severity.LOSS,
                "system",
                f"« {name} » : interfaces, routes et administration se configurent dans Gaia, "
                "hors de la politique ; elles ne figurent pas dans cet export.",
            )

    def _block(self, block: UnparsedBlock) -> None:
        """Remet à sa place un élément conservé tel quel."""
        kind = block.vendor_extensions.get(EXT_BLOCK)
        if kind is None:
            self.state.issue(
                Severity.LOSS,
                "unparsed",
                f"Bloc « {block.name} » d'un autre format : non rendu.",
                block.id,
            )
            return
        value = json.loads(block.text)
        if kind == BLOCK_OBJECT:
            self.state.emit(value)
        elif kind == BLOCK_RULE:
            self.policy.preserved(value)
        elif kind in {BLOCK_LAYER, BLOCK_NAT}:
            self.policy.draft(str(value["uid"]), dict(value["meta"]), is_nat=kind == BLOCK_NAT)
            for entry in value["rows"]:
                self.policy.preserved(entry)
        else:
            self.preserved.append(value)

    def _report_names(self) -> None:
        """Signale les noms portés par plusieurs objets créés (interdit par Check Point)."""
        names: dict[tuple[str, str], int] = {}
        for item in self.state.objects.values():
            key = (json.dumps(item.get("domain"), sort_keys=True), str(item["name"]))
            names[key] = names.get(key, 0) + 1
        repeated = sorted(name for (_, name), count in names.items() if count > 1)
        if repeated:
            self.state.issue(
                Severity.WARNING,
                "object.names",
                f"{len(repeated)} nom(s) d'objet en double dans un même domaine, à renommer : "
                + ", ".join(f"« {name[:60]} »" for name in repeated[:5]),
            )
