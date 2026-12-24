"""Parseur de la politique Check Point : export de la Management API vers NIR (ADR-0017).

Entrée : archive ``.tar.gz`` de l'outil d'export de paquet de politique, ou document JSON réunissant
des réponses de la Management API. Sortie : un équipement par passerelle, avec sa politique
effective, et un équipement « management » portant ce qu'aucune passerelle n'utilise, un contexte
par domaine (serveur multi-domaine compris).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Final

from pydantic import JsonValue
from pydantic import ValidationError as PydanticError

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.objects import Interface
from fwaudit.model.policy import Context, Device, ImportMeta, UnparsedBlock
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.parsers import archive
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.checkpoint.bag import Bag, Layer, Row, domain_of, kind_of
from fwaudit.parsers.checkpoint.builder import ContextBuilder, ParseState
from fwaudit.parsers.checkpoint.objects import ObjectConverter, is_any
from fwaudit.parsers.checkpoint.policy import PolicyBuilder, Usage, clean_rule, parent_entry
from fwaudit.vendors.checkpoint import (
    ADDRESS_TYPES,
    APPLICATION_TYPES,
    BLOCK_LAYER,
    BLOCK_NAT,
    BLOCK_OBJECT,
    BLOCK_RULE,
    CONSTANT_TYPES,
    EXT_BLOCK,
    EXT_DOMAIN,
    EXT_GATEWAY,
    EXT_IMPLICIT,
    EXT_PACKAGE,
    EXT_REFERENCED,
    EXT_ROLE,
    EXT_UID,
    GATEWAY_TYPES,
    HOST_TYPES,
    PARSER_NAME,
    PARSER_VERSION,
    PREDEFINED_DOMAIN,
    ROLE_GATEWAY,
    ROLE_MANAGEMENT,
    ROLE_PACKAGE,
    ROLE_TYPE,
    SECRET_KEYS,
    SERVICE_PREFIX,
    TIME_TYPES,
    ZONE_TYPE,
    Json,
    derived_uid,
)

_MARKERS: Final = re.compile(
    rb'"(?:access-rule|access-section|nat-rule|access-layers|objects-dictionary|CpmiAnyObject'
    rb'|simple-gateway|CpmiGatewayCluster|policyPackages)"'
)
# Attributs d'un objet qui n'en désignent pas un autre.
_DESCRIPTIVE: Final = frozenset({"uid", "name", "type", "domain", "comments", "color"})
_LAYER_TYPE: Final = "access-layer"
_CONVERTIBLE: Final = ADDRESS_TYPES | APPLICATION_TYPES | TIME_TYPES | {ZONE_TYPE, ROLE_TYPE}


class CheckpointParser:
    """Parseur d'un export de politique Check Point."""

    name = PARSER_NAME
    version = PARSER_VERSION
    vendor = Vendor.CHECKPOINT
    label = "Check Point — export de politique (Management API)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît une archive, ou un JSON portant des types de la Management API."""
        if archive.is_archive(data):
            return True
        head = data[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
        return head[:1] in (b"{", b"[") and _MARKERS.search(data) is not None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse l'export et produit le NIR.

        Raises:
            ValidationError: fichier illisible, piégé, ou sans politique ni objet.
        """
        bundle = archive.load(request.data, request.filename, request.fingerprint_key, SECRET_KEYS)
        bag = Bag()
        bag.fill(bundle.files)
        if not bag.layers and not bag.packages and not bag.objects:
            msg = "aucune politique ni aucun objet Check Point reconnu dans le fichier"
            raise ValidationError(msg)
        state = ParseState(request.filename, bag)
        if bundle.ignored:
            state.issue(
                Severity.INFO,
                "archive.ignored",
                f"{len(bundle.ignored)} fichier(s) non JSON de l'archive ignoré(s) "
                "(pages HTML, journaux).",
            )
        for note in bag.notes:
            state.issue(Severity.WARNING, "import.note", note)
        devices = DocumentBuilder(state).build()
        meta = ImportMeta(
            file_sha256=hashlib.sha256(request.data).hexdigest(),
            imported_at=request.imported_at,
            parser=self.name,
            parser_version=self.version,
            detected_vendor=self.vendor,
        )
        try:
            document = NirDocument(meta=meta, devices=tuple(devices))
        except PydanticError as error:
            msg = "export Check Point incohérent : le NIR produit est invalide"
            raise ValidationError(msg) from error
        return ParseResult(document, ConversionReport(issues=tuple(state.issues)))


@dataclass
class DocumentBuilder:
    """Assemble les équipements d'un export."""

    state: ParseState
    usage: Usage = field(default_factory=Usage)
    nat_of: dict[str, list[Layer]] = field(default_factory=dict)
    referenced: set[str] = field(default_factory=set)

    @property
    def bag(self) -> Bag:
        """Éléments triés de l'export."""
        return self.state.bag

    def build(self) -> list[Device]:
        """Un équipement par passerelle, puis le serveur de management."""
        self._complete_layers()
        packages = self._packages()
        self._attach_nat(packages)
        self.referenced = self._references()
        gateways = [item for item in self.bag.objects.values() if kind_of(item) in GATEWAY_TYPES]
        devices: list[Device] = []
        served: set[str] = set()
        for gateway, candidates in ((g, _packages_of(self.bag, g, packages)) for g in gateways):
            if len(candidates) > 1:
                self.state.issue(
                    Severity.WARNING,
                    "policy.targets",
                    f"Passerelle « {gateway['name']} » : {len(candidates)} paquets possibles et "
                    "politique installée inconnue ; chacun est analysé séparément.",
                )
            for package in candidates:
                served.add(str(package["uid"]))
                devices.append(self._device(package, gateway, alone=len(candidates) == 1))
        for package in packages:
            if package["uid"] not in served:
                self.state.issue(
                    Severity.INFO,
                    "policy.no_gateway",
                    f"Paquet « {package['name']} » : aucune passerelle cible dans l'export ; "
                    "la politique est analysée telle quelle.",
                )
                devices.append(self._device(package, None, alone=True))
        self.state.issue(
            Severity.INFO,
            "policy.implied_rules",
            "Les règles implicites des propriétés globales (connexions de contrôle, etc.) ne "
            "figurent pas dans l'export : elles ne sont pas auditées.",
        )
        return [*devices, *self._management()]

    # --- Couches et paquets --------------------------------------------------------------------

    def _complete_layers(self) -> None:
        """Rattache les règles livrées sans en-tête et complète les attributs des couches."""
        described = [o for o in self.bag.objects.values() if kind_of(o) == _LAYER_TYPE]
        for item in described:
            uid = str(item["uid"])
            if uid not in self.bag.layers:
                self._adopt(item)
            layer = self.bag.layers.setdefault(uid, Layer(uid, item["name"], domain_of(item)))
            ignored = {"uid", "name", "type", "domain"}
            for key, value in item.items():
                if key not in ignored:
                    layer.meta.setdefault(key, value)
        for uid in [str(item["uid"]) for item in described]:
            self.bag.discard(uid)

    def _adopt(self, item: Json) -> None:
        """Donne son identité à une couche dont seul le nom de fichier est connu."""
        name = str(item["name"])
        found = [la for la in self.bag.layers.values() if not la.named and _matches(la.name, name)]
        if not found:
            return
        layer = min(found, key=lambda candidate: len(candidate.name))
        del self.bag.layers[layer.uid]
        layer.uid, layer.name, layer.domain = str(item["uid"]), name, domain_of(item)
        layer.named = True
        self.bag.layers[layer.uid] = layer

    def _packages(self) -> list[Json]:
        """Paquets de l'export, sans doublon ; à défaut, un paquet par couche principale."""
        found: dict[str, Json] = {}
        for package in self.bag.packages:
            known = found.setdefault(str(package["uid"]), package)
            for key, value in package.items():
                known.setdefault(key, value)
        if found:
            return list(found.values())
        inline = {_reference(row.rule.get("inline-layer")) for row in self._all_rows()}
        layers = [
            la for la in self.bag.layers.values() if la.uid not in inline and la.name not in inline
        ]
        if layers:
            self.state.issue(
                Severity.WARNING,
                "policy.package",
                "Aucun paquet de politique dans l'export : chaque couche est analysée comme une "
                "politique distincte.",
            )
        return [
            {
                "uid": derived_uid("package", layer.uid),
                "name": layer.name,
                "type": "package",
                "domain": layer.domain,
                "access-layers": [{"uid": layer.uid, "name": layer.name}],
            }
            for layer in layers
        ]

    def _all_rows(self) -> Iterator[Row]:
        for layer in self.bag.layers.values():
            yield from layer.rows

    def _package_layers(self, package: Json) -> list[Layer]:
        """Couches ordonnées d'un paquet."""
        layers: list[Layer] = []
        raw = package.get("access-layers")
        for item in raw if isinstance(raw, list) else []:
            reference = _reference(item)
            layer = self.bag.layers.get(reference) or self._layer_named(
                _reference(item, "name"), domain_of(package)
            )
            if layer is None or (not layer.rows and layer.uid not in self._with_rules()):
                self.state.issue(
                    Severity.BLOCKING,
                    "policy.layer_missing",
                    f"Paquet « {package['name']} » : règles de la couche "
                    f"« {_reference(item, 'name')[:200]} » absentes de l'export.",
                )
            if layer is not None:
                layers.append(layer)
        return layers

    def _with_rules(self) -> set[str]:
        return {layer.uid for layer in self.bag.layers.values() if layer.rows}

    def _layer_named(self, name: str, domain: str) -> Layer | None:
        named = [la for la in self.bag.layers.values() if la.name == name]
        named.sort(key=lambda layer: layer.domain != domain)
        if named:
            return named[0]
        # Fichier de couche sans en-tête : rapproché par son nom.
        files = [la for la in self.bag.layers.values() if not la.named and _matches(la.name, name)]
        if not name or not files:
            return None
        layer = min(files, key=lambda candidate: len(candidate.name))
        layer.name, layer.domain, layer.named = name, domain, True
        return layer

    # --- Équipements ---------------------------------------------------------------------------

    def _device(self, package: Json, gateway: Json | None, *, alone: bool) -> Device:
        """Équipement portant la politique effective d'une passerelle (ou d'un paquet seul)."""
        gateway_uid = str(gateway["uid"]) if gateway is not None else ""
        key = f"{gateway_uid}\x1f{package['uid']}"
        role = ROLE_GATEWAY if gateway is not None else ROLE_PACKAGE
        ctx = ContextBuilder(
            make_id("context", "checkpoint", key),
            str(package["name"]),
            role,
            domain_of(package),
            self.state,
        )
        objects = ObjectConverter(ctx)
        targets = None if gateway is None else self._gateway_ids(gateway)
        policy = PolicyBuilder(ctx, objects, self.usage, targets)
        layers = self._package_layers(package)
        policy.access(layers)
        for layer in self.nat_of.get(str(package["uid"]), []):
            policy.nat(layer, str(package["uid"]))
        self._mark(ctx)
        if gateway is not None:
            ctx.interfaces.extend(_interfaces(ctx, gateway))
        kept = {k: v for k, v in package.items() if k != "nat-layer"}
        references: list[JsonValue] = [{"uid": la.uid, "name": la.name} for la in layers]
        kept["access-layers"] = references
        ctx.extensions[EXT_PACKAGE] = kept
        name = str(gateway["name"] if gateway is not None else package["name"])
        return Device(
            id=make_id("device", "checkpoint", key),
            name=name if alone else f"{name} ({package['name']})"[:1024],
            vendor=Vendor.CHECKPOINT,
            model=_optional(gateway, "hardware"),
            os_version=_optional(gateway, "version"),
            contexts=(ctx.build(),),
            source_ref=self.state.source(),
            vendor_extensions={
                EXT_ROLE: role,
                EXT_DOMAIN: domain_of(package),
                EXT_GATEWAY: gateway_uid,
            },
        )

    def _mark(self, ctx: ContextBuilder) -> None:
        """Marque les objets cités quelque part dans l'export : ils ne sont pas « inutilisés »."""
        for element in (*ctx.addresses, *ctx.address_groups, *ctx.services, *ctx.service_groups):
            if element.vendor_extensions.get(EXT_UID) in self.referenced:
                element.vendor_extensions[EXT_REFERENCED] = True

    def _references(self) -> set[str]:
        """Objets cités par une règle, une passerelle ou un élément non analysé, membres compris."""
        layers = (*self.bag.layers.values(), *self.bag.nat)
        # Valeurs à parcourir, chacune avec le domaine où ses noms se résolvent.
        pending: list[tuple[Any, str]] = [
            (row.rule, layer.domain) for layer in layers for row in layer.rows
        ]
        pending.extend((value, _block_domain(value)) for _, value in self.bag.blocks)
        for uid, item in self.bag.objects.items():
            kind = kind_of(item)
            convertible = kind in _CONVERTIBLE or kind.startswith(SERVICE_PREFIX)
            if kind in HOST_TYPES - {"host"} or not convertible:
                pending.append((uid, domain_of(item)))
        found: set[str] = set()
        while pending:
            value, domain = pending.pop()
            if isinstance(value, dict):
                pending.extend((item, domain) for item in value.values())
            elif isinstance(value, list):
                # « Any » rend sans effet les autres valeurs : elles ne comptent pas comme citées.
                everything = [i for i in value if is_any(self.bag.resolve(i, domain), i)]
                pending.extend((item, domain) for item in everything or value)
            elif isinstance(value, str):
                target = self.bag.resolve(value, domain)
                if target is not None and target["uid"] not in found:
                    found.add(str(target["uid"]))
                    fields = [v for k, v in target.items() if k not in _DESCRIPTIVE]
                    pending.append((fields, domain_of(target)))
        return found

    def _gateway_ids(self, gateway: Json) -> frozenset[str]:
        """Identifiants désignant la passerelle : le sien et ceux des membres du cluster."""
        ids = {str(gateway["uid"])}
        members = gateway.get("cluster-members")
        for member in members if isinstance(members, list) else []:
            found = self.bag.resolve(member, domain_of(gateway))
            if found is not None:
                ids.add(str(found["uid"]))
        return frozenset(ids)

    def _attach_nat(self, packages: list[Json]) -> None:
        """Rattache chaque base NAT : référence explicite, nom de fichier, ou paquet unique."""
        for layer in self.bag.nat:
            reference = _reference(layer.meta.get("package"))
            found = [p for p in packages if reference and reference in (p["uid"], p["name"])]
            if not reference:
                found = [p for p in packages if _matches(layer.name, str(p["name"]))]
                found.sort(key=lambda package: -len(str(package["name"])))
            if not found and not reference and len(packages) == 1:
                found = packages
            if found:
                self.nat_of.setdefault(str(found[0]["uid"]), []).append(layer)

    # --- Management ----------------------------------------------------------------------------

    def _management(self) -> list[Device]:
        """Serveur de management : objets, règles et couches qu'aucune politique n'utilise."""
        contexts: dict[str, ContextBuilder] = {}
        self._leftover_objects(contexts)
        self._leftover_policy(contexts)
        for kind, value in self.bag.blocks:
            self._block(self._domain(contexts, _block_domain(value)), kind, value)
        for ctx in contexts.values():
            _report_blocks(ctx)
            self._mark(ctx)
        built: list[Context] = [ctx.build() for _, ctx in sorted(contexts.items())]
        if not built:
            return []
        return [
            Device(
                id=make_id("device", "checkpoint", ROLE_MANAGEMENT),
                name="Serveur de management Check Point",
                vendor=Vendor.CHECKPOINT,
                contexts=tuple(built),
                source_ref=self.state.source(),
                vendor_extensions={EXT_ROLE: ROLE_MANAGEMENT},
            )
        ]

    def _domain(self, contexts: dict[str, ContextBuilder], domain: str) -> ContextBuilder:
        if domain not in contexts:
            context_id = make_id("context", "checkpoint/management", domain)
            contexts[domain] = ContextBuilder(context_id, domain, "domain", domain, self.state)
            contexts[domain].extensions[EXT_DOMAIN] = domain
        return contexts[domain]

    def _leftover_objects(self, contexts: dict[str, ContextBuilder]) -> None:
        predefined = 0
        used = frozenset(self.state.converted)
        for uid, item in self.bag.objects.items():
            kind = kind_of(item)
            if kind in CONSTANT_TYPES or uid in used:
                continue
            predefined_kind = domain_of(item) == PREDEFINED_DOMAIN and kind not in GATEWAY_TYPES
            if predefined_kind and uid not in self.referenced:
                predefined += 1
                continue
            ctx = self._domain(contexts, domain_of(item))
            if kind in _CONVERTIBLE or kind.startswith(SERVICE_PREFIX):
                ObjectConverter(ctx).ref(uid, "address")
            else:
                self._block(ctx, BLOCK_OBJECT, item)
        if predefined:
            self.state.issue(
                Severity.INFO,
                "object.predefined",
                f"{predefined} objet(s) prédéfini(s) Check Point non utilisé(s) : non repris.",
            )

    def _leftover_policy(self, contexts: dict[str, ContextBuilder]) -> None:
        for kind, layers in (
            (BLOCK_LAYER, list(self.bag.layers.values())),
            (BLOCK_NAT, self.bag.nat),
        ):
            for layer in layers:
                ctx = self._domain(contexts, layer.domain) if self._has_leftovers(layer) else None
                if ctx is None:
                    continue
                entries = [
                    parent_entry(layer.uid, row, clean_rule(ctx, row.rule))
                    for row in layer.rows
                    if (layer.uid, row.uid) not in self.usage.rows
                ]
                if layer.uid in self.usage.layers:
                    for entry in entries:
                        self._block(ctx, BLOCK_RULE, {"nat": kind == BLOCK_NAT, **entry})
                    continue
                meta = {**layer.meta, "name": layer.name, "domain": layer.domain}
                self._block(ctx, kind, {"uid": layer.uid, "meta": meta, "rows": entries})

    def _has_leftovers(self, layer: Layer) -> bool:
        if layer.uid not in self.usage.layers:
            return True
        return any((layer.uid, row.uid) not in self.usage.rows for row in layer.rows)

    def _block(self, ctx: ContextBuilder, kind: str, value: Any) -> None:
        """Conserve un élément tel quel (texte JSON)."""
        text = json.dumps(value, sort_keys=True, ensure_ascii=False)
        element_id = ctx.make("unparsed", kind, text)
        if any(block.id == element_id for block in ctx.unparsed):
            return
        label = value.get("name") if isinstance(value, dict) else None
        reasons = {
            BLOCK_OBJECT: "type d'objet non interprété",
            BLOCK_RULE: "règle installée sur aucune passerelle de l'export",
            BLOCK_LAYER: "couche utilisée par aucun paquet de l'export",
            BLOCK_NAT: "base NAT non rattachée à un paquet",
        }
        ctx.unparsed.append(
            UnparsedBlock(
                id=element_id,
                name=label if isinstance(label, str) and 0 < len(label) <= 1024 else kind,  # noqa: PLR2004
                text=text,
                reason=reasons.get(kind, "document non interprété"),
                source_ref=self.state.source(),
                vendor_extensions={EXT_BLOCK: kind},
            )
        )


def _block_domain(value: Any) -> str:
    return domain_of(value if isinstance(value, dict) else {})


def _report_blocks(ctx: ContextBuilder) -> None:
    """Un point de rapport par nature de bloc conservé."""
    counts: dict[str, int] = {}
    for block in ctx.unparsed:
        counts[block.reason] = counts.get(block.reason, 0) + 1
    for reason, count in sorted(counts.items()):
        ctx.state.issue(
            Severity.INFO,
            "unparsed",
            f"Domaine « {ctx.name} » : {count} élément(s) conservé(s) tel(s) quel(s) — {reason}.",
        )


def _reference(value: object, first: str = "uid") -> str:
    """Identifiant (ou nom) d'une référence donnée en ligne ou par une chaîne."""
    if isinstance(value, dict):
        second = "name" if first == "uid" else "uid"
        value = value.get(first) or value.get(second)
    return value if isinstance(value, str) else ""


def _matches(stem: str, name: str) -> bool:
    """Vrai si un nom de fichier commence par un nom de couche ou de paquet, ou le contient."""
    normal, wanted = (re.sub(r"[^0-9a-z]+", " ", t.lower()).strip() for t in (stem, name))
    return bool(wanted) and f" {wanted} " in f" {normal} "


def _packages_of(bag: Bag, gateway: Json, packages: list[Json]) -> list[Json]:
    """Paquets d'une passerelle : celui qui est installé, sinon ceux qui la ciblent."""
    domain = domain_of(gateway)
    policy = gateway.get("policy")
    installed = policy.get("access-policy-name") if isinstance(policy, dict) else None
    if isinstance(installed, str) and installed:
        found = [p for p in packages if p["name"] == installed]
        found.sort(key=lambda package: domain_of(package) != domain)
        if found:
            return found[:1]
    targeted = []
    for package in packages:
        targets = package.get("installation-targets", [])
        items = targets if isinstance(targets, list) else [targets]
        resolved = [bag.resolve(item, domain_of(package)) for item in items]
        if any(item is not None and item["uid"] == gateway["uid"] for item in resolved) or (
            "all" in items and domain_of(package) == domain
        ):
            targeted.append(package)
    return targeted


def _optional(item: Json | None, key: str) -> str | None:
    value = item.get(key) if item is not None else None
    return value if isinstance(value, str) and value else None


def _interfaces(ctx: ContextBuilder, gateway: Json) -> Iterator[Interface]:
    """Interfaces déclarées dans l'objet passerelle (lecture seule, réécrites avec l'objet)."""
    raw = gateway.get("interfaces")
    if isinstance(raw, dict):
        raw = raw.get("objects")
    seen: set[str] = set()
    for item in raw if isinstance(raw, list) else []:
        name = item.get("name") or item.get("interface-name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name or len(name) > 1024 or name in seen:  # noqa: PLR2004
            continue
        seen.add(name)
        addresses = []
        for family in ("ipv4", "ipv6"):
            text = f"{item.get(f'{family}-address')}/{item.get(f'{family}-mask-length')}"
            try:
                addresses.append(str(ipaddress.ip_interface(text)))
            except ValueError:
                continue
        yield Interface(
            id=ctx.make("interface", name),
            name=name,
            addresses=tuple(addresses),
            vendor_extensions={EXT_IMPLICIT: True},
        )
