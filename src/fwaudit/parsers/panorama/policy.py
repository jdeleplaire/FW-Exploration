"""Politique effective d'un vsys géré par Panorama : pré-règles, post-règles, ciblage.

Ordre d'évaluation sur le pare-feu : pré-règles de ``shared``, pré-règles des device groups de la
racine vers la feuille, règles locales si la configuration du pare-feu est fournie, post-règles des
device groups de la feuille vers la racine, post-règles de ``shared``, puis règles par défaut. Les
règles sont rassemblées dans **une**
base, pour que l'audit puisse voir une pré-règle masquer une post-règle.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import make_id
from fwaudit.model.policy import NatRule, SecurityRule, Stage
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.parsers.paloalto.policy import (
    DefaultSource,
    add_nat_rulebase,
    add_security_rulebase,
    parse_default_rules,
    parse_nat_rule,
    parse_security_rule,
)
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.vendors.paloalto import (
    EXT_DEVICE_GROUP,
    EXT_PANORAMA,
    EXT_RULEBASE_STAGE,
    EXT_SCOPE,
    EXT_TARGETED,
    SHARED,
    YES,
)

PRE: Final = "pre"
POST: Final = "post"
MAIN: Final = "main"
#: Éléments d'un ciblage que le parseur sait lire.
_TARGET_TAGS: Final = frozenset({"devices", "negate"})


@dataclass(frozen=True)
class Layer:
    """Une section de règles : de Panorama, ou propre au pare-feu.

    Attributes:
        element: ``<shared>``, entrée de device group, ou vsys pour les règles locales.
        stage: ``pre``, ``main`` (règles locales) ou ``post``.
        device_group: nom du device group, ``None`` pour ``shared``.
        state: état d'analyse de la configuration du pare-feu, pour ses règles locales.
    """

    element: Element
    stage: str
    device_group: str | None = None
    state: ParseState | None = None

    @property
    def label(self) -> str:
        """Nom lisible de la section (pour les identifiants et le rapport)."""
        if self.stage == MAIN:
            return MAIN
        return f"{self.stage}/{self.device_group or SHARED}"

    @property
    def tag(self) -> str:
        """Balise de la base de règles."""
        return "rulebase" if self.stage == MAIN else f"{self.stage}-rulebase"

    def extensions(self) -> dict[str, JsonValue]:
        """Extensions d'origine d'une règle de cette section."""
        if self.stage == MAIN:
            return {}
        origin: dict[str, JsonValue] = (
            {EXT_DEVICE_GROUP: self.device_group} if self.device_group else {EXT_SCOPE: SHARED}
        )
        return {EXT_PANORAMA: True, EXT_RULEBASE_STAGE: self.stage, **origin}


@dataclass
class RuleTracker:
    """Règles vues et règles retenues pour au moins un pare-feu.

    Une règle qui ne s'applique à aucun pare-feu géré redevient un bloc conservé de Panorama.
    """

    seen: dict[Element, str] = field(default_factory=dict)
    applied: set[Element] = field(default_factory=set)

    def release_unapplied(self, state: ParseState) -> None:
        """Rend non analysées les règles retenues par aucun pare-feu, et le signale."""
        for entry, label in self.seen.items():
            if entry not in self.applied:
                state.walker.release(entry)
                state.issue(
                    Severity.INFO,
                    "panorama.rule-not-applied",
                    f"Règle « {entry.get('name')} » ({label}) : appliquée à aucun pare-feu géré "
                    "de l'export, conservée sans analyse.",
                )


def layers(
    shared: Element | None, groups: list[tuple[str, Element]], local: Layer | None = None
) -> list[Layer]:
    """Sections dans l'ordre d'évaluation (``groups`` : de la racine vers la feuille)."""
    ordered = [Layer(shared, PRE, None)] if shared is not None else []
    ordered.extend(Layer(element, PRE, name) for name, element in groups)
    if local is not None:
        ordered.append(local)
    ordered.extend(Layer(element, POST, name) for name, element in reversed(groups))
    if shared is not None:
        ordered.append(Layer(shared, POST, None))
    return ordered


def _readable_target(entry: Element) -> tuple[Element, list[Element]] | None:
    """Ciblage de la règle et ses équipements, ou ``None`` s'il est illisible."""
    target = Walker.single(entry, "target")
    if target is None or target.attrib or {str(c.tag) for c in target} - _TARGET_TAGS:
        return None
    devices = target.findall("devices/entry")
    if any(not device.get("name") for device in devices):
        return None
    return target, devices


def _targets(state: ParseState, entry: Element, serial: str, vsys: str) -> bool:
    """Vrai si la règle s'applique au vsys ``vsys`` du pare-feu ``serial``.

    Sans ciblage, la règle s'applique à tous les membres. Un ciblage illisible garde la règle
    (avertissement) : l'écarter pourrait masquer un constat.
    """
    if entry.find("target") is None:
        return True
    readable = _readable_target(entry)
    if readable is None:
        state.issue(
            Severity.WARNING,
            "panorama.target",
            f"Règle « {entry.get('name')} » : ciblage illisible, règle appliquée à tous les "
            "pare-feu du device group.",
        )
        return True
    target, devices = readable
    state.walker.consume(target)
    negate = (target.findtext("negate") or "").strip() == YES
    if not devices:
        return not negate
    listed = any(device.get("name") == serial and _vsys_listed(device, vsys) for device in devices)
    return listed != negate


def _vsys_listed(device: Element, vsys: str) -> bool:
    """Vrai si l'entrée de ciblage ne restreint pas les vsys, ou cite ``vsys``."""
    names = {entry.get("name") for entry in device.findall("vsys/entry")}
    return not names or vsys in names


@dataclass(frozen=True)
class EffectivePolicy:
    """Calcul de la politique effective d'un vsys géré.

    Attributes:
        state: état d'analyse de l'export Panorama.
        ctx: contexte (vsys) en construction.
        chain: sections de règles dans l'ordre d'évaluation.
        serial: numéro de série du pare-feu.
        tracker: suivi des règles appliquées.
    """

    state: ParseState
    ctx: ContextBuilder
    chain: list[Layer]
    serial: str
    tracker: RuleTracker

    def _collect[R: (SecurityRule, NatRule)](
        self,
        kind: str,
        section: str,
        parse: Callable[[ParseState, ContextBuilder, Element, str], R | None],
    ) -> list[R]:
        """Règles de la section ``section`` (``security`` ou ``nat``), dans l'ordre."""
        rules: list[R] = []
        for layer in self.chain:
            state = layer.state or self.state
            container = state.walker.path(layer.element, layer.tag, section)
            seed = make_id(kind, self.ctx.context_id, f"{section}/{layer.label}")
            for entry in state.walker.entries(container, "rules", attributes=True):
                if layer.stage != MAIN and not self._applies(entry, layer):
                    continue
                rule = parse(state, self.ctx, entry, seed)
                if rule is not None:
                    extensions = {**rule.vendor_extensions, **layer.extensions()}
                    if entry.find("target") is not None:
                        extensions[EXT_TARGETED] = True
                    update = {"vendor_extensions": extensions, "stage": Stage(layer.stage)}
                    rules.append(rule.model_copy(update=update))
        return rules

    def _applies(self, entry: Element, layer: Layer) -> bool:
        """Vrai si la règle Panorama ``entry`` concerne ce pare-feu ; en garde la trace."""
        self.tracker.seen.setdefault(entry, layer.label)
        if not _targets(self.state, entry, self.serial, self.ctx.name):
            return False
        self.tracker.applied.add(entry)
        return True

    def build(self) -> None:
        """Ajoute au contexte ses bases de sécurité, par défaut et NAT effectives."""
        ctx = self.ctx
        rulebase_id = add_security_rulebase(
            ctx, self._collect("rulebase", "security", parse_security_rule)
        )
        parse_default_rules(
            ctx,
            [
                DefaultSource(layer.state or self.state, layer.element, layer.tag)
                for layer in self.chain
                if layer.stage != PRE
            ],
        )
        add_nat_rulebase(ctx, self._collect("nat_rulebase", "nat", parse_nat_rule))
        if any(layer.stage == MAIN for layer in self.chain):
            return
        self.state.issue(
            Severity.INFO,
            "panorama.local-rules",
            f"{ctx.name} : les règles locales du pare-feu ne figurent pas dans l'export Panorama ; "
            "la politique analysée est celle que Panorama pousse. Importez l'archive « Panorama "
            "and devices config bundle » pour les prendre en compte.",
            rulebase_id,
        )
