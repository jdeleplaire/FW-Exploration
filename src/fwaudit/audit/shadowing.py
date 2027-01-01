"""Règles masquées : tout le trafic d'une règle est-il déjà traité par des règles placées avant ?

L'ordre d'évaluation est celui du contexte entier (pré-règles, règles locales, post-règles). Les
règles par défaut, toujours dernières, ne sont pas jugées. La réponse est vraie, fausse ou
indéterminée (:mod:`fwaudit.audit.space`).

Sont comparées : chaque règle précédente, puis la réunion des règles précédentes qui ne diffèrent
que par une dimension (sources, destinations ou services). Une réunion sur plusieurs dimensions à la
fois n'est pas recherchée.

Pour rester fluide avec 10 000 règles, un index en champs de bits écarte d'abord les règles qui ne
peuvent pas couvrir la règle examinée ; seules les autres sont comparées exactement.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Hashable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Final

from fwaudit.audit.space import (
    DIMENSIONS,
    UNMODELED,
    AddressSide,
    Ids,
    RuleSpace,
    ServiceSide,
    SpaceBuilder,
)
from fwaudit.model.addresses import AddressSet, union_all
from fwaudit.model.intervals import IntervalSet
from fwaudit.model.policy import Action, Context, RuleType, SecurityRule, Stage
from fwaudit.model.services import ServiceSet

#: Au-delà, la base n'est pas analysée et c'est signalé (mémoire quadratique de l'index).
MAX_RULES: Final = 30_000
#: Comparaisons exactes par règle ; au-delà, le résultat est indéterminé.
MAX_COMPARISONS: Final = 500
#: Règles nommées dans une preuve.
MAX_NAMED: Final = 5
_V6_OFFSET: Final = 1 << 32
_PORTS: Final = 1 << 16
_FULL_PORTS: Final = (0, _PORTS - 1)


@dataclass(frozen=True, slots=True)
class Verdict:
    """Conclusion pour une règle.

    Attributes:
        shadowed: masquée ; ``None`` si indéterminé.
        by: règles masquantes, ou règles en cause dans un doute.
        same_action: toutes les règles de ``by`` ont la même action que la règle (vrai), ou toutes
            une autre (faux, comme si l'une au moins en a une autre pour un masquage certain) ;
            ``None`` sans masquage ou si cela dépend de la règle qui masque vraiment.
        doubt: raison d'une indétermination.
    """

    shadowed: bool | None
    by: tuple[SecurityRule, ...] = ()
    same_action: bool | None = None
    doubt: str | None = None


NOT_SHADOWED: Final = Verdict(shadowed=False)


def ordered_rules(context: Context) -> list[SecurityRule]:
    """Règles du contexte dans l'ordre d'évaluation, règles par défaut exclues."""
    rulebases = sorted(
        (base for base in context.rulebases if base.stage is not Stage.DEFAULT),
        key=lambda base: base.order,
    )
    return [rule for base in rulebases for rule in base.rules]


def _bits(mask: int) -> Iterator[int]:
    """Rangs des bits à 1, du plus faible au plus fort."""
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


# --- Index : règles pouvant couvrir une autre, dimension par dimension --------------------------


def _address_line(side: AddressSide) -> IntervalSet | None:
    """Adresses exactes sur un seul axe (IPv4 puis IPv6) ; ``None`` si une partie est inconnue."""
    exact = side.exact
    if exact is None:
        return None
    shifted = [(start + _V6_OFFSET, end + _V6_OFFSET) for start, end in exact.v6]
    return IntervalSet.of([*exact.v4, *shifted])


def _service_line(side: ServiceSide) -> IntervalSet | None:
    """Protocole et port de destination sur un seul axe ; ``None`` si c'est inconnu."""
    exact = side.exact
    if exact is None:
        return None
    line: list[tuple[int, int]] = []
    for (first, last), _source, ports, _icmp in exact.boxes.boxes:
        if first != last and ports != _FULL_PORTS:
            return None
        line.append((first * _PORTS + ports[0], last * _PORTS + ports[1]))
    return IntervalSet.of(line)


def _cached[K: Hashable, V](compute: Callable[[K], V]) -> Callable[[K], V]:
    """Mémorise ``compute`` le temps d'une analyse."""
    known: dict[K, V] = {}

    def get(key: K) -> V:
        if key not in known:
            known[key] = compute(key)
        return known[key]

    return get


def _stabbing(lines: Sequence[IntervalSet | None]) -> list[int]:
    """Pour chaque règle, les règles dont l'ensemble contient son dernier point.

    Condition nécessaire à la couverture. Un ensemble inconnu est toujours retenu, et une règle dont
    l'ensemble est inconnu ou vide n'écarte personne.
    """
    everyone = (1 << len(lines)) - 1
    points = sorted({line.intervals[-1][1] for line in lines if line})
    toggles: defaultdict[int, int] = defaultdict(int)
    unknown = 0
    for rank, line in enumerate(lines):
        if line is None:
            unknown |= 1 << rank
            continue
        for start, end in line:
            toggles[bisect_left(points, start)] ^= 1 << rank
            toggles[bisect_right(points, end)] ^= 1 << rank
    masks: dict[int, int] = {}
    current = 0
    for index, point in enumerate(points):
        current ^= toggles.get(index, 0)
        masks[point] = current | unknown
    return [masks[line.intervals[-1][1]] if line else everyone for line in lines]


class _Members:
    """Règles dont un critère cite un membre donné, ou « any »."""

    def __init__(self, sides: Sequence[Ids]) -> None:
        """Indexe les règles par membre."""
        self.any = 0
        self._citing: defaultdict[str, int] = defaultdict(int)
        for rank, members in enumerate(sides):
            if members is None:
                self.any |= 1 << rank
            else:
                for member in members:
                    self._citing[member] |= 1 << rank

    def citing_all(self, members: Ids) -> int:
        """Règles « any », ou qui citent tous ces membres."""
        if members is None:
            return self.any
        mask = -1
        for member in members:
            mask &= self._citing.get(member, 0) | self.any
        return mask


@dataclass(frozen=True, slots=True)
class _Candidates:
    """Règles pouvant couvrir une règle donnée, pour chaque dimension à réunir et pour le reste."""

    other: int
    sources: int
    destinations: int
    services: int


class _Index:
    """Index des règles actives d'un contexte."""

    def __init__(self, spaces: Sequence[RuleSpace]) -> None:
        """Calcule les champs de bits de chaque dimension."""
        self._spaces = spaces
        line = _cached(_address_line)
        service_line = _cached(_service_line)
        self._sources = _stabbing([line(s.sources) for s in spaces])
        self._destinations = _stabbing([line(s.destinations) for s in spaces])
        self._services = _stabbing([service_line(s.services) for s in spaces])
        self._from = _Members([s.zones.sources for s in spaces])
        self._to = _Members(
            [None if s.zones.scope is RuleType.INTRAZONE else s.zones.destinations for s in spaces]
        )
        self._any_user = _Members([s.users for s in spaces]).any
        self._any_url = _Members([s.url_categories for s in spaces]).any
        self._any_application = _Members([s.applications.names for s in spaces]).any

    def candidates(self, rank: int) -> _Candidates:
        """Règles précédentes que rien n'écarte d'emblée."""
        space = self._spaces[rank]
        other = (1 << rank) - 1
        if space.zones.scope is RuleType.UNIVERSAL:
            other &= self._from.citing_all(space.zones.sources)
            other &= self._to.citing_all(space.zones.destinations)
        if space.users is None:
            other &= self._any_user
        if space.url_categories is None:
            other &= self._any_url
        if space.applications.names is None:
            other &= self._any_application
        return _Candidates(
            other, self._sources[rank], self._destinations[rank], self._services[rank]
        )


# --- Analyse ------------------------------------------------------------------------------------


@dataclass
class _Doubt:
    """Premières règles qui pourraient masquer, et les critères en cause."""

    action: Action
    rules: list[SecurityRule] = field(default_factory=list)
    causes: dict[str, None] = field(default_factory=dict)
    truncated: bool = False

    def add(self, rule: SecurityRule, causes: list[str]) -> None:
        """Retient un doute."""
        self.rules.append(rule)
        self.causes.update(dict.fromkeys(causes))

    def verdict(self) -> Verdict:
        """Conclusion : indéterminé s'il y a un doute, sinon non masquée."""
        if not self.rules:
            return NOT_SHADOWED
        same = {rule.action is self.action for rule in self.rules}
        certain = len(same) == 1 and not self.truncated
        return Verdict(
            None,
            tuple(self.rules[:MAX_NAMED]),
            same.pop() if certain else None,
            ", ".join(self.causes),
        )


def compare(inner: RuleSpace, outer: RuleSpace, skip: str = "") -> list[str] | None:
    """Critères douteux d'une couverture de ``inner`` par ``outer`` ; ``None`` si elle est exclue.

    Une liste vide signifie que la couverture est certaine. ``skip`` ignore une dimension.
    """
    doubts: list[str] = []
    for name, covered in DIMENSIONS.items():
        if name == skip:
            continue
        found = covered(inner, outer)
        if found is False:
            return None
        if found is None:
            doubts.append(name)
    if outer.rule.unmodeled:
        doubts.append(UNMODELED)
    return doubts


def _verdict_by(inner: RuleSpace, rules: Sequence[SecurityRule]) -> Verdict:
    return Verdict(
        shadowed=True,
        by=tuple(rules),
        same_action=all(rule.action is inner.rule.action for rule in rules),
    )


def _single(spaces: Sequence[RuleSpace], inner: RuleSpace, mask: int) -> Verdict:
    """Cherche une règle précédente qui couvre tout ``inner`` à elle seule."""
    doubt = _Doubt(inner.rule.action)
    for count, rank in enumerate(_bits(mask)):
        if count >= MAX_COMPARISONS:
            doubt.add(spaces[rank].rule, [f"plus de {MAX_COMPARISONS} règles à comparer"])
            doubt.truncated = True
            break
        doubts = compare(inner, spaces[rank])
        if doubts == []:
            return _verdict_by(inner, [spaces[rank].rule])
        if doubts:
            doubt.add(spaces[rank].rule, doubts)
    return doubt.verdict()


def _address_parts(inner: AddressSet, parts: Sequence[AddressSet]) -> list[int] | None:
    """Rangs des parties qui, réunies, couvrent ``inner`` ; ``None`` si elles n'y suffisent pas."""
    useful = [rank for rank, part in enumerate(parts) if part.overlaps(inner)]
    joined = union_all(parts[rank] for rank in useful)
    return useful if inner.v4 <= joined.v4 and inner.v6 <= joined.v6 else None


def _service_parts(inner: ServiceSet, parts: Sequence[ServiceSet]) -> list[int] | None:
    useful: list[int] = []
    missing = inner
    for rank, part in enumerate(parts):
        if part.overlaps(missing):
            useful.append(rank)
            missing = missing.difference(part)
    return None if missing else useful


def _union_of[T](
    inner: T | None,
    parts: Sequence[tuple[SecurityRule, T | None]],
    cover: Callable[[T, Sequence[T]], list[int] | None],
) -> list[SecurityRule] | None:
    """Règles dont la réunion couvre ``inner`` sur une dimension."""
    known = [(rule, part) for rule, part in parts if part is not None]
    if inner is None or not known:
        return None
    ranks = cover(inner, [part for _, part in known])
    return None if ranks is None else [known[rank][0] for rank in ranks]


def _joint(
    spaces: Sequence[RuleSpace], inner: RuleSpace, found: _Candidates
) -> tuple[Verdict | None, bool]:
    """Cherche des règles qui couvrent ``inner`` à plusieurs ; indique si elle est bornée."""
    truncated = False
    for name, mask, reaching in (
        ("sources", found.other & found.destinations & found.services, found.sources),
        ("destinations", found.other & found.sources & found.services, found.destinations),
        ("services", found.other & found.sources & found.destinations, found.services),
    ):
        if not mask & reaching:
            continue  # aucune règle n'atteint un point de ``inner`` : la réunion non plus
        partial: list[RuleSpace] = []
        for count, rank in enumerate(_bits(mask)):
            if count >= MAX_COMPARISONS:
                truncated = True
                break
            if compare(inner, spaces[rank], name) == []:
                partial.append(spaces[rank])
        rules = _cover_dimension(name, inner, partial) if len(partial) > 1 else None
        if rules:
            return _verdict_by(inner, rules), truncated
    return None, truncated


def _cover_dimension(
    name: str, inner: RuleSpace, partial: Sequence[RuleSpace]
) -> list[SecurityRule] | None:
    if name == "services":
        return _union_of(
            inner.services.exact, [(s.rule, s.services.exact) for s in partial], _service_parts
        )
    side: Callable[[RuleSpace], AddressSide] = (
        (lambda s: s.sources) if name == "sources" else (lambda s: s.destinations)
    )
    return _union_of(side(inner).exact, [(s.rule, side(s).exact) for s in partial], _address_parts)


def _judge(spaces: Sequence[RuleSpace], index: _Index, rank: int) -> Verdict:
    inner, found = spaces[rank], index.candidates(rank)
    verdict = _single(
        spaces, inner, found.other & found.sources & found.destinations & found.services
    )
    if verdict.shadowed is not True:
        joint, truncated = _joint(spaces, inner, found)
        if joint is not None:
            verdict = joint
        elif truncated and verdict.shadowed is False:
            verdict = Verdict(None, (), None, "trop de règles à réunir")
    if inner.rule.unmodeled and verdict.shadowed is not None and rank:
        return Verdict(None, verdict.by[:MAX_NAMED], verdict.same_action, UNMODELED)
    return verdict


def shadowing(context: Context, builder: SpaceBuilder) -> dict[str, Verdict] | None:
    """Conclusion pour chaque règle active du contexte ; ``None`` si la base est trop grande."""
    rules = [rule for rule in ordered_rules(context) if rule.enabled]
    if len(rules) > MAX_RULES:
        return None
    spaces = [builder.space(rule) for rule in rules]
    index = _Index(spaces)
    return {rule.id: _judge(spaces, index, rank) for rank, rule in enumerate(rules)}
