"""Export FMC (JSON de l'API REST) vers le NIR : une politique effective par pare-feu (ADR-0018).

Ordre d'évaluation d'une politique et de ses parents, du plus haut au plus bas : « Mandatory » du
parent, « Mandatory » de l'enfant, « Default » de l'enfant, « Default » du parent, puis l'action
par défaut. L'import est en lecture seule : une politique FTD se modifie dans le FMC.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.objects import RefList
from fwaudit.model.policy import (
    Action,
    AddressSpace,
    Device,
    ImportMeta,
    LogSetting,
    NatEvaluation,
    NatRule,
    NatRulebase,
    NatType,
    Rulebase,
    SecurityRule,
    UnparsedBlock,
)
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.parsers import archive
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.cisco.acl import unique_names
from fwaudit.parsers.cisco.builder import ContextBuilder, ParseState
from fwaudit.parsers.cisco.fmc_bag import (
    ASSIGNMENT,
    AUTO_NAT,
    INHERITANCE,
    MANUAL_NAT,
    NAT_POLICY,
    POLICY,
    RULE,
    Bag,
    Item,
    Json,
    table,
    tables,
    text,
)
from fwaudit.parsers.cisco.fmc_objects import FmcObjects, protocol_of
from fwaudit.vendors.cisco import (
    EXT_ACTION,
    EXT_APPROXIMATED,
    EXT_FMC_ID,
    EXT_PLATFORM,
    EXT_POLICY,
    EXT_SECTION,
    FMC_ACTIONS,
    FMC_INHERIT,
    FMC_MONITOR,
    FMC_PARSER_NAME,
    FMC_PARSER_VERSION,
    FMC_SECRET_KEYS,
    FMC_SECTIONS,
    PLATFORM_FMC,
    SINGLE_CONTEXT,
)

ANY: Final = "any"
MAX_PARENTS: Final = 20
MAX_LISTED: Final = 20
_MARKERS: Final = re.compile(
    rb'"type"\s*:\s*"(?:AccessPolicy|AccessRule|PolicyAssignment|FTDNatPolicy|FTDAutoNatRule'
    rb'|FTDManualNatRule)"'
)
#: Critères d'une règle que le NIR ne porte pas.
_UNMODELED: Final = {
    "urls": "URL ou catégories d'URL",
    "vlanTags": "étiquettes VLAN",
    "sourceSecurityGroupTags": "étiquettes de sécurité (SGT) source",
    "destinationSecurityGroupTags": "étiquettes de sécurité (SGT) destination",
    "sourceDynamicObjects": "objets dynamiques source",
    "destinationDynamicObjects": "objets dynamiques destination",
    "originalClientNetworks": "réseaux du client d'origine",
    "endPointDeviceTypes": "types de terminaux",
}
_REFERENCE: Final = frozenset({"id", "name", "type", "links"})
_INTERACTIVE: Final = "INTERACTIVE"
#: Configuration propre à un équipement : conservée, à importer par « show running-config ».
_DEVICE_CONFIGURATION: Final = re.compile(r"Interface$|Route$|^VirtualRouter|^PlatformSettings")


class FmcParser:
    """Parseur des exports FMC."""

    name = FMC_PARSER_NAME
    version = FMC_PARSER_VERSION
    vendor = Vendor.CISCO
    label = "Cisco FMC (JSON de l'API REST, archive ou fichier)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît un JSON, seul ou en archive, portant des types de l'API du FMC."""
        if archive.is_archive(data):
            try:
                return _MARKERS.search(archive.content_of(data)) is not None
            except ValidationError:
                return False
        head = data[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
        return head[:1] in (b"{", b"[") and _MARKERS.search(data) is not None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse l'export et produit le NIR.

        Raises:
            ValidationError: fichier illisible ou piégé, export sans politique d'accès.
        """
        bundle = archive.load(
            request.data, request.filename, request.fingerprint_key, FMC_SECRET_KEYS
        )
        bag = Bag()
        bag.fill(bundle.files)
        state = ParseState(request.filename, request.fingerprint_key)
        export = Export(bag, state)
        if not export.policies:
            msg = "aucune politique d'accès dans l'export FMC (type AccessPolicy ou AccessRule)"
            raise ValidationError(msg)
        meta = ImportMeta(
            file_sha256=hashlib.sha256(request.data).hexdigest(),
            imported_at=request.imported_at,
            parser=self.name,
            parser_version=self.version,
            detected_vendor=self.vendor,
        )
        try:
            document = NirDocument(meta=meta, devices=export.devices())
        except ValueError as error:  # filet de sécurité : jamais de NIR incohérent
            msg = "export FMC incohérent : le NIR produit est invalide"
            raise ValidationError(msg) from error
        if bundle.ignored:
            state.issue(
                Severity.INFO,
                "archive.ignored",
                f"{len(bundle.ignored)} fichier(s) non JSON de l'archive ignoré(s).",
            )
        return ParseResult(document, ConversionReport(issues=tuple(state.issues)))


@dataclass
class Target:
    """Équipement à produire et politiques qui s'y appliquent."""

    uid: str
    name: str
    value: Json = field(default_factory=dict)
    access: str = ""
    nat: str = ""


class Export:
    """Politiques, règles et affectations d'un export."""

    def __init__(self, bag: Bag, state: ParseState) -> None:
        """Range les règles par politique."""
        self.bag = bag
        self.state = state
        found = {text(item.value["id"]): item.value for item in bag.of(POLICY)}
        # Simple référence (« id », « name », « type ») : la politique n'est pas dans l'export.
        self.policies = {uid: value for uid, value in found.items() if set(value) - _REFERENCE}
        self.cited = {uid: text(value.get("name")) or uid for uid, value in found.items()}
        nat = {text(item.value["id"]): item.value for item in bag.of(NAT_POLICY)}
        self.rules = self._grouped(bag.of(RULE), self.policies, POLICY)
        self.nat_rules = self._grouped(bag.of(AUTO_NAT, MANUAL_NAT), nat, NAT_POLICY)
        self.nat_policies = nat
        self.parents = self._parents()
        for page in bag.incomplete():
            state.issue(
                Severity.BLOCKING,
                "fmc.pagination",
                f"Export incomplet : {page[:200]}. Exporter toutes les pages (paramètres "
                "« offset » et « limit »).",
            )

    def _grouped(
        self, items: list[Item], policies: dict[str, Json], kind: str
    ) -> dict[str, list[Json]]:
        """Règles par politique ; une règle sans attache suit l'unique politique de l'export."""
        found: dict[str, list[tuple[tuple[int, int], Json]]] = {}
        orphans = 0
        indexed = all(isinstance(_index(item.value), int) for item in items)
        for item in items:
            metadata = table(item.value.get("metadata"))
            owner = text(table(metadata.get("accessPolicy")).get("id")) or item.owner
            if not owner and len(policies) <= 1:
                owner = next(iter(policies), "sans-politique")
            if not owner:
                orphans += 1
                continue
            if owner not in policies:
                policies[owner] = {"id": owner, "type": kind, "name": owner}
            position = _index(item.value) if indexed else item.order
            found.setdefault(owner, []).append(((position or 0, item.order), item.value))
        if orphans:
            self.state.issue(
                Severity.BLOCKING,
                "fmc.orphan_rules",
                f"{orphans} règle(s) sans politique identifiable : non analysée(s). Exporter les "
                "règles avec « expanded=true ».",
            )
        return {
            owner: [value for _, value in sorted(rows, key=lambda row: row[0])]
            for owner, rows in found.items()
        }

    def _parents(self) -> dict[str, str]:
        """Politique parente de chaque politique qui en a une."""
        found: dict[str, str] = {}
        for uid, policy in self.policies.items():
            metadata = table(policy.get("metadata"))
            parent = text(table(metadata.get("parentPolicy")).get("id"))
            if parent and metadata.get("inherit") is not False:
                found[uid] = parent
        for item in self.bag.of(INHERITANCE):
            uid = item.owner or text(item.value["id"])
            parent = text(table(item.value.get("basePolicy")).get("id"))
            if parent and uid in self.policies:
                found[uid] = parent
        return {uid: parent for uid, parent in found.items() if parent != uid}

    def chain(self, uid: str) -> list[str]:
        """Politique et ses parents, du plus lointain au plus proche."""
        found = [uid]
        while (parent := self.parents.get(found[-1])) is not None:
            if parent in found or len(found) > MAX_PARENTS:
                break
            found.append(parent)
            if parent not in self.policies:
                break
        return found[::-1]

    # --- Équipements ---------------------------------------------------------------------------

    def _targets(self) -> list[Target]:
        """Un équipement par pare-feu affecté, puis un par politique sans affectation."""
        found: dict[str, Target] = {}
        for item in self.bag.of("Device"):
            uid = text(table(item.value.get("accessPolicy")).get("id"))
            if self._available(uid, item.value):
                self._target(found, item.value).access = uid
        for item in self.bag.of(ASSIGNMENT):
            uid = text(table(item.value.get("policy")).get("id")) or text(item.value["id"])
            for target in tables(item.value.get("targets")):
                for device in self._members(target):
                    if self._available(uid, device):
                        self._target(found, device).access = uid
                    elif uid in self.nat_policies:
                        self._target(found, device).nat = uid
        targets = [target for target in found.values() if target.access]
        assigned = {target.access for target in targets} | set(self.parents.values())
        sole_nat = next(iter(self.nat_policies)) if len(self.nat_policies) == 1 else ""
        for uid, policy in self.policies.items():
            if uid not in assigned and uid not in {target.uid for target in targets}:
                name = text(policy.get("name")) or uid
                targets.append(Target(uid, name, access=uid, nat=sole_nat))
        return targets

    def _available(self, uid: str, device: Json) -> bool:
        """Vrai si la politique du pare-feu est dans l'export ; seulement citée : bloquant."""
        if uid in self.policies or uid not in self.cited:
            return uid in self.policies
        self.state.issue(
            Severity.BLOCKING,
            "fmc.missing_policy",
            f"Pare-feu « {text(device.get('name')) or 'sans nom'} » : sa politique "
            f"« {self.cited[uid]} » est citée sans figurer dans l'export, il n'est pas analysé.",
        )
        return False

    def _target(self, found: dict[str, Target], device: Json) -> Target:
        uid = text(device.get("id"))
        name = text(device.get("name")) or uid or "sans nom"
        return found.setdefault(uid or name, Target(uid or name, name, device))

    def _members(self, reference: Json) -> list[Json]:
        """Pare-feu d'une cible : elle-même, ou les membres d'une paire ou d'un groupe."""
        value = self.bag.get(reference)
        members = [
            *tables(value.get("members")),
            *tables(value.get("primary")),
            *tables(value.get("secondary")),
        ]
        return [self.bag.get(member) for member in members] or [value]

    def devices(self) -> tuple[Device, ...]:
        """Équipements du document."""
        found = []
        names: Counter[str] = Counter()
        used: set[str] = set()
        for position, target in enumerate(self._targets()):
            names[target.name] += 1
            suffix = f" ({names[target.name]})" if names[target.name] > 1 else ""
            device_id = make_id("device", "cisco:fmc", target.uid)
            ctx = ContextBuilder(
                make_id("context", device_id, SINGLE_CONTEXT), SINGLE_CONTEXT, "ftd", self.state
            )
            objects = FmcObjects(ctx, self.bag)
            PolicyReader(self, ctx, objects).read(target)
            used |= objects.used
            if position == 0:
                self._keep_others(ctx)
            found.append(
                Device(
                    id=device_id,
                    name=target.name + suffix,
                    vendor=Vendor.CISCO,
                    model=text(target.value.get("model")) or None,
                    os_version=text(target.value.get("sw_version")) or None,
                    contexts=(ctx.build(),),
                    vendor_extensions={EXT_PLATFORM: PLATFORM_FMC, EXT_FMC_ID: target.uid},
                )
            )
        self._report(used)
        return tuple(found)

    def _keep_others(self, ctx: ContextBuilder) -> None:
        """Configuration propre aux équipements : conservée, un bloc par type."""
        found: dict[str, list[Json]] = {}
        for item in sorted(self.bag.items.values(), key=lambda item: item.order):
            defined = set(item.value) - _REFERENCE
            if defined and _DEVICE_CONFIGURATION.search(item.kind):
                found.setdefault(item.kind, []).append(item.value)
        for kind, values in found.items():
            _keep(ctx, kind, values, "configuration d'équipement non analysée dans un export FMC")
            self.state.issue(
                Severity.INFO,
                "fmc.device_configuration",
                f"{len(values)} élément(s) « {kind} » conservé(s), non analysé(s) : importer aussi "
                "le « show running-config » du pare-feu (interfaces, routes, administration).",
            )

    def _report(self, used: set[str]) -> None:
        """Signale ce qui n'entre pas dans le NIR, et les objets à valeur par équipement."""
        overridden = sorted(
            text(value.get("name"))
            for uid, item in self.bag.items.items()
            if uid in used and (value := item.value).get("overridable") is True
        )
        if overridden:
            self.state.issue(
                Severity.WARNING,
                "fmc.overrides",
                "Objets dont la valeur peut différer selon le pare-feu (« override ») ; la valeur "
                f"par défaut est analysée : {', '.join(overridden[:MAX_LISTED])}"
                f"{'…' if len(overridden) > MAX_LISTED else ''}.",
            )
        self.state.issue(
            Severity.INFO,
            "fmc.scope",
            "Seuls les objets cités par la politique d'un pare-feu entrent dans son contexte ; "
            "ceux que rien ne cite ne sont pas repris.",
        )


def _index(value: Json) -> int | None:
    """Rang d'une règle dans sa politique."""
    metadata = table(value.get("metadata"))
    found = metadata.get("ruleIndex", metadata.get("index"))
    return found if isinstance(found, int) and not isinstance(found, bool) else None


def _keep(ctx: ContextBuilder, name: str, value: object, reason: str) -> None:
    """Conserve un élément non modélisé."""
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True)
    ctx.unparsed.append(
        UnparsedBlock(
            id=ctx.make("unparsed", str(len(ctx.unparsed)), name),
            name=name,
            text=raw,
            reason=reason,
            source_ref=ctx.state.source(),
        )
    )


class PolicyReader:
    """Politique effective d'un pare-feu."""

    def __init__(self, export: Export, ctx: ContextBuilder, objects: FmcObjects) -> None:
        """Prépare la lecture dans le contexte ``ctx``."""
        self.export = export
        self.ctx = ctx
        self.state = ctx.state
        self.objects = objects

    def read(self, target: Target) -> None:
        """Lit la politique d'accès et la politique NAT de l'équipement."""
        chain = self.export.chain(target.access)
        names = {uid: self.export.cited.get(uid, uid) for uid in chain}
        for uid in chain:
            if uid not in self.export.policies:
                self.state.issue(
                    Severity.BLOCKING,
                    "fmc.missing_parent",
                    f"« {names[target.access]} » hérite d'une politique absente de l'export "
                    f"(« {names[uid]} ») : ses règles manquent.",
                )
            elif uid not in self.export.rules:
                self.state.issue(
                    Severity.WARNING,
                    "fmc.empty_policy",
                    f"Politique « {names[uid]} » sans règle dans l'export : à vérifier (réponse "
                    "« accessrules »).",
                )
        rulebase_id = self.ctx.make("rulebase", target.access)
        rules: list[SecurityRule] = []
        for section, order in zip(FMC_SECTIONS, (chain, chain[::-1]), strict=True):
            for uid in order:
                for value in self.export.rules.get(uid, []):
                    if _section(value) == section:
                        rule = self._rule(value, rulebase_id, len(rules), names[uid], section)
                        rules.extend([rule] if rule is not None else [])
        action, logged = self._default_action(chain, names[target.access])
        self.ctx.rulebases.append(
            Rulebase(
                id=rulebase_id,
                name=names[target.access],
                implicit_action=action,
                implicit_log=logged,
                rules=tuple(unique_names(rules)),
                source_ref=self.state.source(),
                vendor_extensions={EXT_POLICY: " > ".join(names[uid] for uid in chain)},
            )
        )
        if target.nat:
            self._nat(target.nat)

    def _default_action(self, chain: list[str], name: str) -> tuple[Action, bool]:
        """Action par défaut : celle de la politique, sinon celle du parent dont elle hérite."""
        for uid in reversed(chain):
            value = table(self.export.policies.get(uid, {}).get("defaultAction"))
            value = self.export.bag.get(value) if value else value
            word = text(value.get("action"))
            if word == FMC_INHERIT:
                continue
            if word in FMC_ACTIONS:
                logged = value.get("logBegin") is True or value.get("logEnd") is True
                return FMC_ACTIONS[word], logged
            break
        self.state.issue(
            Severity.BLOCKING,
            "fmc.default_action",
            f"Politique « {name} » : action par défaut absente ou non reconnue, supposée refuser. "
            "Exporter la politique avec « expanded=true ».",
        )
        return Action.DENY, False

    # --- Règles d'accès ------------------------------------------------------------------------

    def _rule(
        self, value: Json, rulebase_id: str, position: int, policy: str, section: str
    ) -> SecurityRule | None:
        """Règle NIR ; ``None`` si elle est conservée sans être analysée."""
        name = text(value.get("name")) or text(value.get("id"))
        word = text(value.get("action"))
        if word not in FMC_ACTIONS:
            self._set_aside(value, name, word)
            return None
        if _INTERACTIVE in word:
            self.state.issue(
                Severity.WARNING,
                "fmc.interactive_block",
                f"Règle « {name} » : blocage que l'utilisateur peut contourner, lu comme un refus.",
            )
        notes = [label for key, label in _UNMODELED.items() if value.get(key)]
        ports = (value.get("sourcePorts"), value.get("destinationPorts"))
        services = self.objects.services(*ports, notes)
        applications = self.objects.applications(value.get("applications"), notes)
        schedules = [self.objects.schedule(i) for i in tables(value.get("timeRangeObjects"))]
        if len(schedules) > 1:
            notes.append("plusieurs plages horaires")
        extensions: dict[str, JsonValue] = {
            EXT_FMC_ID: text(value.get("id")),
            EXT_POLICY: policy,
            EXT_SECTION: section,
            EXT_ACTION: word,
        }
        if notes:
            extensions[EXT_APPROXIMATED] = list(dict.fromkeys(notes))
            self.state.issue(
                Severity.WARNING,
                "fmc.unmodeled_criteria",
                f"Règle « {name} » : critères non modélisés ({', '.join(dict.fromkeys(notes))}) ; "
                "l'audit de ses services est sans conclusion.",
            )
        profiles = [
            self.objects.profile(kind, reference)
            for kind, key in (("intrusion", "ipsPolicy"), ("file", "filePolicy"))
            if (reference := table(value.get(key)))
        ]
        return SecurityRule(
            id=make_id("rule", rulebase_id, text(value.get("id")) or str(position)),
            name=name,
            enabled=value.get("enabled") is not False,
            action=FMC_ACTIONS[word],
            source_zones=self.objects.zones(value.get("sourceZones")),
            destination_zones=self.objects.zones(value.get("destinationZones")),
            sources=self.objects.networks(value.get("sourceNetworks")),
            destinations=self.objects.networks(value.get("destinationNetworks")),
            services=services,
            applications=applications,
            users=self.objects.users(value.get("users")),
            schedule_id=schedules[0] if schedules else None,
            profile_ids=tuple(profiles),
            log=LogSetting(
                at_start=value.get("logBegin") is True, at_end=value.get("logEnd") is True
            ),
            address_space=AddressSpace.POST_NAT,
            comment=_comment(value),
            source_ref=self.state.source(),
            vendor_extensions=extensions,
        )

    def _set_aside(self, value: Json, name: str, word: str) -> None:
        """Conserve une règle qui ne décide rien, ou dont l'action n'est pas lisible."""
        if word == FMC_MONITOR:
            self.state.issue(
                Severity.WARNING,
                "fmc.monitor_rule",
                f"Règle « {name} » : « Monitor » journalise sans décider, les règles suivantes "
                "s'appliquent. Conservée hors de la politique.",
            )
        else:
            self.state.issue(
                Severity.BLOCKING,
                "fmc.unreadable_rule",
                f"Règle « {name} » : action « {word[:40] or 'absente'} » non reconnue, conservée "
                "sans être analysée. Exporter les règles avec « expanded=true ».",
            )
        _keep(self.ctx, f"règle {name}", value, "règle FMC non analysée")

    # --- NAT -----------------------------------------------------------------------------------

    def _nat(self, uid: str) -> None:
        """Politique NAT : règles manuelles, automatiques, puis manuelles « après auto »."""
        sections: dict[str, list[Json]] = {"manuel": [], "objet": [], "after-auto": []}
        if not self.export.nat_rules.get(uid):
            self.state.issue(
                Severity.WARNING,
                "fmc.nat_rules",
                f"Politique NAT « {text(self.export.nat_policies[uid].get('name')) or uid} » sans "
                "règle dans l'export : à vérifier (réponse « natrules »).",
            )
        for value in self.export.nat_rules.get(uid, []):
            if value.get("type") == AUTO_NAT:
                sections["objet"].append(value)
            else:
                where = text(table(value.get("metadata")).get("section")) or text(
                    value.get("section")
                )
                late = where.upper().replace(" ", "_") in {"AFTER_AUTO", "NAT_RULES_AFTER"}
                sections["after-auto" if late else "manuel"].append(value)
        for order, (section, values) in enumerate(sections.items()):
            rules = [
                rule
                for number, value in enumerate(values, start=1)
                if (rule := self._nat_rule(value, section, number)) is not None
            ]
            if rules:
                self.ctx.nat_rulebases.append(
                    NatRulebase(
                        id=self.ctx.make("nat_rulebase", section),
                        name=f"NAT {section}",
                        evaluation=NatEvaluation.BEFORE_POLICY,
                        order=order,
                        rules=tuple(rules),
                    )
                )

    def _nat_rule(self, value: Json, section: str, number: int) -> NatRule | None:
        try:
            fields = self._auto_nat(value) if section == "objet" else self._manual_nat(value)
        except ValueError as error:
            self.state.issue(
                Severity.WARNING,
                "nat.unreadable",
                f"Règle NAT {section} #{number} non comprise ({str(error)[:120]}) : conservée "
                "telle quelle.",
            )
            _keep(self.ctx, f"NAT {section} #{number}", value, "règle NAT FMC non analysée")
            return None
        return NatRule(
            id=self.ctx.make("nat_rule", section, text(value.get("id")) or str(number)),
            name=f"{section} #{number}",
            enabled=value.get("enabled") is not False,
            nat_type=_nat_type(value),
            source_zones=self._nat_zone(value.get("sourceInterface")),
            destination_zones=self._nat_zone(value.get("destinationInterface")),
            original_sources=fields.sources,
            original_destinations=fields.destinations,
            original_services=fields.services,
            translated_source_id=fields.translated_source,
            translated_destination_id=fields.translated_destination,
            translated_service_id=fields.translated_service,
            comment=text(value.get("description")) or None,
            source_ref=self.state.source(),
            vendor_extensions={EXT_FMC_ID: text(value.get("id"))},
        )

    def _nat_zone(self, value: object) -> RefList:
        return self.objects.zone_list(tables(value))

    def _pool(self, value: Json) -> str | None:
        """Pool PAT, s'il remplace l'adresse traduite."""
        pool = table(table(value.get("patOptions")).get("patPoolAddress"))
        return self.objects.address(pool) if pool else None

    def _auto_nat(self, value: Json) -> NatFields:
        """NAT automatique (« d'objet »).

        Raises:
            ValueError: réseau d'origine absent, port ou protocole illisible.
        """
        original = table(value.get("originalNetwork"))
        if not original:
            msg = "réseau d'origine absent"
            raise ValueError(msg)
        fields = NatFields(sources=(self.objects.address(original),))
        translated = table(value.get("translatedNetwork"))
        fields.translated_source = (
            self.objects.address(translated) if translated else self._pool(value)
        )
        if value.get("originalPort") and value.get("translatedPort"):
            protocol = protocol_of(value.get("serviceProtocol"))
            real, mapped = (int(str(value[key])) for key in ("originalPort", "translatedPort"))
            fields.services = (self.ctx.service(protocol, [(real, real)]),)
            fields.translated_service = self.ctx.service(protocol, [(mapped, mapped)])
        return fields

    def _manual_nat(self, value: Json) -> NatFields:
        """NAT manuel.

        Raises:
            ValueError: port absent de l'export.
        """
        fields = NatFields()
        source, destination = (table(value.get(f"original{s}")) for s in ("Source", "Destination"))
        fields.sources = (self.objects.address(source),) if source else ANY
        fields.destinations = (self.objects.address(destination),) if destination else ANY
        if value.get("interfaceInOriginalDestination") is True:
            name = text(table(value.get("sourceInterface")).get("name")) or "inconnue"
            fields.destinations = (
                self.ctx.unresolved(
                    f"interface {name}", "adresse d'interface absente d'un export FMC"
                ),
            )
        source, destination = (
            table(value.get(f"translated{s}")) for s in ("Source", "Destination")
        )
        fields.translated_source = self.objects.address(source) if source else self._pool(value)
        fields.translated_destination = self.objects.address(destination) if destination else None
        original, translated = (
            self._nat_service(value, side) for side in ("original", "translated")
        )
        fields.services = (original,) if original is not None else ANY
        fields.translated_service = translated
        return fields

    def _nat_service(self, value: Json, side: str) -> str | None:
        """Port d'origine ou traduit, destination de préférence."""
        for key in (f"{side}DestinationPort", f"{side}SourcePort"):
            port = table(value.get(key))
            if port:
                found = self.objects.service(port)
                return None if found == ANY else found
        return None


@dataclass
class NatFields:
    """Critères et traductions d'une règle NAT."""

    sources: RefList = ANY
    destinations: RefList = ANY
    services: RefList = ANY
    translated_source: str | None = None
    translated_destination: str | None = None
    translated_service: str | None = None


def _nat_type(value: Json) -> NatType:
    if text(value.get("natType")).upper() == "DYNAMIC":
        return NatType.DYNAMIC
    return NatType.STATIC if value.get("unidirectional") is True else NatType.BIDIRECTIONAL


def _section(value: Json) -> str:
    """Section d'une règle ; sans indication, la première."""
    found = text(table(value.get("metadata")).get("section")).capitalize()
    return found if found in FMC_SECTIONS else FMC_SECTIONS[0]


def _comment(value: Json) -> str | None:
    """Description et commentaires d'une règle."""
    comments = [text(item.get("comment")) for item in tables(value.get("commentHistoryList"))]
    return "\n".join(filter(None, [text(value.get("description")), *comments])) or None
