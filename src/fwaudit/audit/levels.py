"""Audit par niveau de configuration : device groups, templates, piles, pare-feu.

Une règle de device group figure dans chaque pare-feu qui en hérite. Son constat est rattaché une
seule fois au niveau qui la définit, là où elle se corrige. Chaque niveau a deux bilans : ce qu'il
définit, et ce qu'il définit avec ce dont il hérite, sur ses seuls pare-feu.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from fwaudit.audit import vendor_hints
from fwaudit.audit.facts import SubjectView
from fwaudit.audit.result import (
    AuditResult,
    Control,
    FirewallResult,
    LevelResult,
    NamedContext,
    Status,
    Tally,
)
from fwaudit.audit.rules import AuditRule, Severity, Subject
from fwaudit.audit.score import ControlState, Score, compute
from fwaudit.model.base import Origin, OriginLevel, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Device
from fwaudit.model.scope import ConfigScope, ScopeRef

#: Résultats, du plus défavorable au plus favorable.
_ORDER: Final = (
    Status.NON_COMPLIANT,
    Status.UNDETERMINED,
    Status.COMPLIANT,
    Status.NOT_APPLICABLE,
)
#: Résultats qui font un constat.
FOUND: Final = frozenset({Status.NON_COMPLIANT, Status.UNDETERMINED})
#: Faits qui dépendent des autres règles, ou du trafic, de chaque pare-feu.
CONTEXTUAL: Final = frozenset({"shadowed", "redundant", "hit_count", "has_hits"})
_RANK: Final = {status: rank for rank, status in enumerate(_ORDER)}
_LEVEL_NAMES: Final = {
    OriginLevel.SHARED: "partagé (Panorama)",
    OriginLevel.DEVICE_GROUP: "device group",
    OriginLevel.TEMPLATE: "template",
    OriginLevel.TEMPLATE_STACK: "pile de templates",
}
#: Fait d'administration → champ dont la provenance dit où il se règle.
_ADMIN_FIELDS: Final = {
    "ntp_count": "ntp_servers",
    "has_banner": "banner",
    "session_timeout": "session_timeout_minutes",
    "snmp_versions": "snmp_versions",
    "local_account_count": "local_accounts",
}


def level_name(ref: ScopeRef) -> str:
    """Niveau de Panorama en français : nature et nom."""
    label = _LEVEL_NAMES.get(ref.level, ref.level.value)
    return f"{label} « {ref.name} »" if ref.name else label


@dataclass(slots=True)
class Seen:
    """Résultat d'un exemplaire.

    Attributes:
        definer: niveau où il se corrige ; ``None`` s'il est propre à un pare-feu.
        subject: exemplaire.
        status: résultat.
        partial: voir :attr:`Group.partial`.
    """

    definer: ScopeRef | None
    subject: SubjectView
    status: Status
    partial: bool = False


@dataclass(slots=True)
class Group:
    """Élément défini une fois, avec son résultat le plus défavorable.

    Attributes:
        tracking_id: identifiant du suivi : l'élément, ou sa définition s'il est hérité.
        definer: niveau qui le définit ; ``None`` s'il est propre à un pare-feu.
        status: résultat le plus défavorable.
        subject: exemplaire qui porte ce résultat.
        affected: contextes où le résultat est celui-là.
        partial: l'élément est défini plus haut, où le constat ne vaut pas partout.
    """

    tracking_id: str
    definer: ScopeRef | None
    status: Status
    subject: SubjectView
    affected: list[str]
    partial: bool = False

    def add(self, status: Status, subject: SubjectView) -> None:
        """Ajoute un exemplaire."""
        if _RANK[status] < _RANK[self.status]:
            self.status, self.subject, self.affected = status, subject, []
        if status is self.status and subject.context_id not in self.affected[-1:]:
            self.affected.append(subject.context_id)


class Definers:
    """Retrouve le niveau qui définit un élément, et réunit ses exemplaires.

    Args:
        document: document audité ; sans niveaux, chaque élément reste seul.
    """

    def __init__(self, document: NirDocument) -> None:
        """Indexe les niveaux et le device group de chaque contexte."""
        self.active = bool(document.scopes)
        self._known = {scope.ref for scope in document.scopes}
        self._group_of = {
            context: scope.ref
            for scope in document.scopes
            if scope.ref.level is OriginLevel.DEVICE_GROUP
            for context in scope.assigned
        }

    def of(self, rule: AuditRule, subject: SubjectView) -> ScopeRef | None:
        """Niveau où se corrige un constat du contrôle sur cet élément."""
        if not self.active:
            return None
        if subject.kind is Subject.RULEBASE:
            # Le refus final d'une politique se règle dans les post-règles du device group.
            return self._group_of.get(subject.context_id)
        origin = subject.origin
        if subject.kind is Subject.ADMIN_ACCESS:
            origin = _admin_origin(rule, subject)
        if origin is None or not origin.pushed:
            return None
        ref = ScopeRef(level=origin.level, name=origin.name)
        return ref if ref in self._known else None

    def groups(self, rule: AuditRule, seen: list[Seen]) -> list[Group]:
        """Réunit les exemplaires d'un même élément, au niveau où il se corrige."""
        if self.active and not CONTEXTUAL.isdisjoint(c.fact for c in rule.condition.comparisons()):
            self._settle(seen)
        groups: dict[str, Group] = {}
        for item in seen:
            definer, subject, status = item.definer, item.subject, item.status
            if definer is None:
                affected = [subject.context_id] if self.active else []
                alone = Group(
                    subject.element_id, None, status, subject, affected, partial=item.partial
                )
                groups[f"{subject.element_id}#{len(groups)}"] = alone  # jamais réuni à un autre
                continue
            key = _definition_id(definer, subject)
            known = groups.get(key)
            if known is None:
                affected = [subject.context_id]
                groups[key] = Group(key, definer, status, subject, affected, partial=item.partial)
            else:
                known.add(status, subject)
        return list(groups.values())

    def _settle(self, seen: list[Seen]) -> None:
        """Rapproche des pare-feu un constat qui ne vaut que pour une partie d'entre eux.

        Une règle partagée que les règles d'un seul device group masquent ne se corrige pas au
        niveau partagé, où elle sert aux autres. Le constat va au device group des contextes en
        cause s'il vaut pour tous, sinon à chaque pare-feu.
        """
        for closest in (self._group_of.get, lambda _context: None):
            copies: dict[str, list[Seen]] = defaultdict(list)
            for item in seen:
                if item.definer is not None:
                    copies[_definition_id(item.definer, item.subject)].append(item)
            for items in copies.values():
                found = {i.status if i.status in FOUND else None for i in items}
                if len(found) > 1:
                    for item in items:
                        item.definer = closest(item.subject.context_id)
                        item.partial = True


def _definition_id(definer: ScopeRef, subject: SubjectView) -> str:
    """Identifiant de la définition, stable d'un import à l'autre et commun aux pare-feu."""
    origin = subject.origin
    parts = [definer.level.value, definer.name or "", subject.variant]
    if origin is not None and (origin.level, origin.name) != (definer.level, definer.name):
        parts += [origin.level.value, origin.name or ""]
    return make_id("definition", f"{subject.kind.value}/{'/'.join(parts)}", subject.name)


def _admin_origin(rule: AuditRule, subject: SubjectView) -> Origin | None:
    """Niveau des valeurs que le contrôle examine, s'il est unique."""
    fields = {_ADMIN_FIELDS.get(c.fact, "") for c in rule.condition.comparisons()}
    found = {origin for name, origin in subject.value_origins.items() if name in fields}
    return found.pop() if len(found) == 1 else None


@dataclass
class _Board:
    """Bilan en construction d'un niveau ou d'un pare-feu, par contrôle."""

    statuses: dict[str, Status] = field(default_factory=dict)
    findings: Counter[str] = field(default_factory=Counter)

    def see(self, rule_id: str, status: Status) -> None:
        current = self.statuses.get(rule_id)
        if current is None or _RANK[status] < _RANK[current]:
            self.statuses[rule_id] = status

    def tallies(self) -> dict[str, Tally]:
        """Bilan, sans les contrôles non applicables."""
        return {
            rule_id: Tally(status=status, findings=self.findings[rule_id])
            for rule_id, status in self.statuses.items()
            if status is not Status.NOT_APPLICABLE
        }


class Views:
    """Niveaux et pare-feu que concerne un élément, selon qui le définit et où il s'applique.

    Args:
        scopes: niveaux.
        firewalls: contextes de chaque équipement, par identifiant.
    """

    def __init__(
        self, scopes: Iterable[ConfigScope], firewalls: Mapping[str, Iterable[str]]
    ) -> None:
        """Indexe les niveaux par contexte, et les équipements par contexte."""
        self._device = {c: device for device, contexts in firewalls.items() for c in contexts}
        self._scopes: dict[str, list[tuple[ScopeRef, frozenset[ScopeRef]]]] = defaultdict(list)
        for scope in scopes:
            lineage = frozenset((scope.ref, *scope.inherits))
            for context in scope.contexts:
                self._scopes[context].append((scope.ref, lineage))

    def of(self, definer: ScopeRef | None, context: str) -> tuple[list[ScopeRef], str | None]:
        """Niveaux dont le bilan complet compte cet élément, et équipement concerné."""
        scopes = (
            [ref for ref, lineage in self._scopes.get(context, ()) if definer in lineage]
            if definer is not None
            else []
        )
        return scopes, self._device.get(context)

    def union(
        self, definer: ScopeRef | None, contexts: Iterable[str]
    ) -> tuple[set[ScopeRef], set[str]]:
        """Niveaux et équipements que concerne un constat."""
        scopes: set[ScopeRef] = set()
        devices: set[str] = set()
        for context in contexts:
            found, device = self.of(definer, context)
            scopes.update(found)
            if device is not None:
                devices.add(device)
        return scopes, devices


class LevelBoards:
    """Bilans par niveau et par pare-feu, alimentés contrôle par contrôle.

    Args:
        document: document audité.
    """

    def __init__(self, document: NirDocument) -> None:
        """Prépare un bilan vide par niveau et par équipement."""
        self._document = document
        self._views = Views(document.scopes, {d.id: [c.id for c in d.contexts] for d in self._all})
        self._own: dict[ScopeRef, _Board] = defaultdict(_Board)
        self._total: dict[ScopeRef, _Board] = defaultdict(_Board)
        self._devices: dict[str, _Board] = defaultdict(_Board)

    @property
    def _all(self) -> Sequence[Device]:
        return self._document.devices if self._document.scopes else ()

    def see(
        self, rule_id: str, definer: ScopeRef | None, subject: SubjectView, status: Status
    ) -> None:
        """Compte le résultat d'un exemplaire."""
        scopes, device = self._views.of(definer, subject.context_id)
        if definer is not None:
            self._own[definer].see(rule_id, status)
        for ref in scopes:
            self._total[ref].see(rule_id, status)
        if device is not None:
            self._devices[device].see(rule_id, status)

    def count(self, rule_id: str, group: Group) -> None:
        """Compte un constat non conforme, une fois par niveau et par équipement."""
        scopes, devices = self._views.union(group.definer, group.affected)
        if group.definer is not None:
            self._own[group.definer].findings[rule_id] += 1
        for ref in scopes:
            self._total[ref].findings[rule_id] += 1
        for device in devices:
            self._devices[device].findings[rule_id] += 1

    def fail(self, rule_id: str) -> None:
        """Contrôle en erreur : indéterminé partout."""
        for scope in self._document.scopes:
            if scope.contexts:
                self._own[scope.ref].see(rule_id, Status.UNDETERMINED)
                self._total[scope.ref].see(rule_id, Status.UNDETERMINED)
        for device in self._all:
            self._devices[device.id].see(rule_id, Status.UNDETERMINED)

    def levels(self) -> tuple[LevelResult, ...]:
        """Bilan de chaque niveau."""
        return tuple(
            LevelResult(
                scope=scope,
                own=self._own[scope.ref].tallies(),
                total=self._total[scope.ref].tallies(),
            )
            for scope in self._document.scopes
        )

    def firewalls(self) -> tuple[FirewallResult, ...]:
        """Bilan de chaque équipement."""
        return tuple(
            FirewallResult(
                id=device.id,
                name=device.name,
                console=vendor_hints.is_console(device.vendor_extensions),
                contexts=tuple(NamedContext(id=c.id, name=c.name) for c in device.contexts),
                controls=self._devices[device.id].tallies(),
            )
            for device in self._all
        )


# --- Scores -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Excepted:
    """Constat couvert par une exception valide.

    Attributes:
        rule_id: contrôle.
        definer: niveau qui définit l'élément.
        affected: contextes concernés.
    """

    rule_id: str
    definer: ScopeRef | None
    affected: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LevelScore:
    """Scores d'un niveau.

    Attributes:
        scope: niveau.
        own: score de ce qu'il définit.
        total: score avec ce dont il hérite.
        own_findings: constats non conformes définis à ce niveau.
        inherited_findings: constats non conformes dont il hérite.
    """

    scope: ConfigScope
    own: Score
    total: Score
    own_findings: int
    inherited_findings: int

    @property
    def audited(self) -> bool:
        """Faux si aucun pare-feu n'utilise ce niveau."""
        return bool(self.scope.contexts)


@dataclass(frozen=True, slots=True)
class FirewallScore:
    """Score d'un équipement sur sa configuration complète.

    Attributes:
        firewall: équipement.
        score: score.
        findings: constats non conformes qui le concernent.
    """

    firewall: FirewallResult
    score: Score
    findings: int


@dataclass(frozen=True, slots=True)
class LevelScores:
    """Scores par niveau d'une analyse.

    Attributes:
        levels: niveaux, parents avant enfants.
        firewalls: équipements, console comprise.
        average: moyenne simple des scores des pare-feu, arrondie vers le bas ; console exclue.
        averaged: nombre de pare-feu comptés dans la moyenne.
    """

    levels: tuple[LevelScore, ...]
    firewalls: tuple[FirewallScore, ...]
    average: int | None
    averaged: int


def level_scores(
    result: AuditResult, excepted: Iterable[Excepted], weights: Mapping[Severity, int]
) -> LevelScores:
    """Scores de chaque niveau et de chaque pare-feu, exceptions en cours déduites."""
    views = Views(
        (level.scope for level in result.levels),
        {f.id: [c.id for c in f.contexts] for f in result.firewalls},
    )
    own: Counter[tuple[ScopeRef, str]] = Counter()
    total: Counter[tuple[ScopeRef, str]] = Counter()
    devices: Counter[tuple[str, str]] = Counter()
    for item in excepted:
        scopes, concerned = views.union(item.definer, item.affected)
        if item.definer is not None:
            own[item.definer, item.rule_id] += 1
        total.update((ref, item.rule_id) for ref in scopes)
        devices.update((device, item.rule_id) for device in concerned)

    def scored[K](tallies: Mapping[str, Tally], key: K, covered: Counter[tuple[K, str]]) -> Score:
        return compute(_states(result.controls, tallies, key, covered), weights)

    levels = tuple(
        LevelScore(
            level.scope,
            scored(level.own, level.scope.ref, own),
            scored(level.total, level.scope.ref, total),
            _findings(level.own),
            _findings(level.total) - _findings(level.own),
        )
        for level in result.levels
    )
    firewalls = tuple(
        FirewallScore(f, scored(f.controls, f.id, devices), _findings(f.controls))
        for f in result.firewalls
    )
    values = [
        f.score.value for f in firewalls if not f.firewall.console and f.score.value is not None
    ]
    average = sum(values) // len(values) if values else None
    return LevelScores(levels, firewalls, average, len(values))


def _findings(tallies: Mapping[str, Tally]) -> int:
    return sum(t.findings for t in tallies.values())


def _states[K](
    controls: Iterable[Control],
    tallies: Mapping[str, Tally],
    key: K,
    covered: Counter[tuple[K, str]],
) -> Iterator[ControlState]:
    """État de chaque contrôle dans un bilan ; absent : non applicable."""
    for control in controls:
        tally = tallies.get(control.rule_id)
        yield ControlState(
            control.rule_id,
            control.severity,
            tally.status if tally is not None else Status.NOT_APPLICABLE,
            tally.findings if tally is not None else 0,
            covered[key, control.rule_id],
        )
