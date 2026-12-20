"""Politique effective d'un vsys géré par Panorama : pré-règles, post-règles, ciblage (ADR-0015).

Ordre d'évaluation sur le pare-feu : pré-règles de ``shared``, pré-règles des device groups de la
racine vers la feuille, (règles locales, absentes de l'export), post-règles des device groups de
la feuille vers la racine, post-règles de ``shared``. Les règles sont rassemblées dans **une**
base, pour que l'audit puisse voir une pré-règle masquer une post-règle.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import NirElement, make_id
from fwaudit.model.policy import NatEvaluation, NatRulebase, Rulebase
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.parsers.paloalto.policy import (
    EXT_INTRAZONE,
    EXT_INTRAZONE_KEY,
    parse_nat_rule,
    parse_security_rule,
)
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.vendors.paloalto import (
    EXT_DEVICE_GROUP,
    EXT_PANORAMA,
    EXT_RULEBASE_STAGE,
    EXT_SCOPE,
    SHARED,
    YES,
)

PRE: Final = "pre"
POST: Final = "post"
#: Éléments d'un ciblage que le parseur sait lire.
_TARGET_TAGS: Final = frozenset({"devices", "negate"})


@dataclass(frozen=True)
class Layer:
    """Une section de règles Panorama.

    Attributes:
        element: ``<shared>`` ou entrée de device group.
        stage: ``pre`` ou ``post``.
        device_group: nom du device group, ``None`` pour ``shared``.
    """

    element: Element
    stage: str
    device_group: str | None

    @property
    def label(self) -> str:
        """Nom lisible de la section (pour les identifiants et le rapport)."""
        return f"{self.stage}/{self.device_group or SHARED}"

    def extensions(self) -> dict[str, JsonValue]:
        """Extensions d'origine d'une règle de cette section."""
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


def layers(shared: Element | None, groups: list[tuple[str, Element]]) -> list[Layer]:
    """Sections dans l'ordre d'évaluation (``groups`` : de la racine vers la feuille)."""
    ordered = [Layer(shared, PRE, None)] if shared is not None else []
    ordered.extend(Layer(element, PRE, name) for name, element in groups)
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

    def _collect[R: NirElement](
        self,
        kind: str,
        section: str,
        parse: Callable[[ParseState, ContextBuilder, Element, str], R | None],
    ) -> list[R]:
        """Règles de la section ``section`` (``security`` ou ``nat``), dans l'ordre."""
        walker = self.state.walker
        rules: list[R] = []
        for layer in self.chain:
            container = walker.path(layer.element, f"{layer.stage}-rulebase", section)
            seed = make_id(kind, self.ctx.context_id, f"{section}/{layer.label}")
            for entry in walker.entries(container, "rules", attributes=True):
                self.tracker.seen.setdefault(entry, layer.label)
                if not _targets(self.state, entry, self.serial, self.ctx.name):
                    continue
                rule = parse(self.state, self.ctx, entry, seed)
                self.tracker.applied.add(entry)
                if rule is not None:
                    extensions = {**rule.vendor_extensions, **layer.extensions()}
                    rules.append(rule.model_copy(update={"vendor_extensions": extensions}))
        return rules

    def build(self) -> None:
        """Ajoute au contexte ses bases de sécurité et NAT effectives."""
        ctx = self.ctx
        rulebase_id = make_id("rulebase", ctx.context_id, "security")
        security = self._collect("rulebase", "security", parse_security_rule)
        ctx.rulebases.append(
            Rulebase(
                id=rulebase_id,
                name="security",
                rules=tuple(security),
                vendor_extensions={EXT_INTRAZONE_KEY: EXT_INTRAZONE},
            )
        )
        nat = self._collect("nat_rulebase", "nat", parse_nat_rule)
        ctx.nat_rulebases.append(
            NatRulebase(
                id=make_id("nat_rulebase", ctx.context_id, "nat"),
                name="nat",
                evaluation=NatEvaluation.BEFORE_POLICY,
                rules=tuple(nat),
            )
        )
        self.state.issue(
            Severity.INFO,
            "panorama.local-rules",
            f"{ctx.name} : les règles locales du pare-feu ne figurent pas dans l'export Panorama ; "
            "la politique analysée est celle que Panorama pousse.",
            rulebase_id,
        )
