"""Comparaison sémantique d'une politique d'origine et de sa version convertie (ADR-0020).

La configuration produite est relue par le parseur du constructeur cible, puis comparée ici au NIR
d'origine : adresses et services sont comparés comme **ensembles** (un objet renommé, découpé ou
remplacé par sa valeur reste identique), les zones et les listes de noms par correspondance.

Prudence : un critère qui ne peut pas être comparé donne l'état « à vérifier », jamais
« identique ». Une règle est dite *ouvrante* quand du trafic refusé à l'origine pourrait être
accepté : autorisation élargie ou ajoutée, refus réduit, inactif ou absent devant une autorisation.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum

from fwaudit.conversion.matching import keys, labels, match, resolve_name
from fwaudit.conversion.result import (
    ContextComparison,
    RuleComparison,
    RuleView,
    Status,
)
from fwaudit.model import addresses, services
from fwaudit.model.addresses import AddressSet
from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import RefList
from fwaudit.model.policy import (
    Action,
    Context,
    LogSetting,
    MatchScope,
    NatRule,
    NatType,
    Rulebase,
    SecurityRule,
)
from fwaudit.model.services import ServiceSet

#: Valeurs affichées par critère ; au-delà, le nombre restant est indiqué.
MAX_VALUES = 40
#: Préfixe des groupes dynamiques dans un ensemble d'adresses.
DYNAMIC = "dynamic:"
NO_CONTEXT = "Contexte absent de la configuration convertie."


class Gap(StrEnum):
    """Écart d'un critère converti par rapport à l'original."""

    WIDER = "wider"
    NARROWER = "narrower"
    UNKNOWN = "unknown"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class Difference:
    """Écart constaté sur un critère.

    Attributes:
        gap: nature de l'écart.
        text: explication en clair.
    """

    gap: Gap
    text: str


@dataclass
class Side:
    """Contexte d'un côté de la comparaison, avec ses noms indexés."""

    context: Context
    index: ContextIndex = field(init=False)
    names: dict[str, str] = field(init=False)
    zones: tuple[str, ...] = field(init=False)

    def __post_init__(self) -> None:
        """Indexe les éléments du contexte."""
        self.index = ContextIndex(self.context)
        self.names = {e.id: e.name for e in iter_elements(self.context)}
        self.zones = tuple(z.name for z in self.context.zones)

    def addresses(self, refs: RefList) -> AddressSet:
        """Adresses désignées ; un groupe dynamique y figure par son nom, commun aux deux côtés."""
        found = self.index.resolve_addresses(refs)
        if not any(o.startswith(DYNAMIC) for o in found.opaque):
            return found
        opaque = frozenset(
            DYNAMIC + keys(self.names[o.removeprefix(DYNAMIC)])[0] if o.startswith(DYNAMIC) else o
            for o in found.opaque
        )
        return replace(found, opaque=opaque)

    def labels(self, refs: RefList) -> tuple[str, ...]:
        """Noms désignés par une liste de références."""
        return ("any",) if refs == "any" else tuple(self.names.get(r, r) for r in refs)


# --- Critères -------------------------------------------------------------------------------------


def _sets(label: str, *, wider: bool, narrower: bool) -> list[Difference]:
    """Écart entre deux ensembles comparables."""
    if wider and narrower:
        return [Difference(Gap.WIDER, f"{label} : valeurs différentes de l'original")]
    if wider:
        return [Difference(Gap.WIDER, f"{label} : plus large que l'original")]
    if narrower:
        return [Difference(Gap.NARROWER, f"{label} : plus restreint que l'original")]
    return []


def compare_addresses(
    label: str, source: AddressSet, targets: Sequence[AddressSet]
) -> list[Difference]:
    """Compare des adresses ; les éléments opaques (FQDN…) le sont par leur valeur."""
    union = addresses.NONE
    for target in targets:
        union = union.union(target)
    dynamic = any(o.startswith(DYNAMIC) for s in (source, union) for o in s.opaque)
    if dynamic and source != union:
        return [Difference(Gap.UNKNOWN, f"{label} : groupe dynamique, contenu non comparable")]
    return _sets(label, wider=not union.issubset(source), narrower=not source.issubset(union))


def compare_services(source: ServiceSet, targets: Sequence[ServiceSet]) -> list[Difference]:
    """Compare des services (protocoles, ports, types ICMP)."""
    union = services.NO_SERVICE
    for target in targets:
        union = union.union(target)
    return _sets("Services", wider=not union.issubset(source), narrower=not source.issubset(union))


def compare_zones(
    label: str, source: RefList, targets: Sequence[RefList], before: Side, after: Side
) -> list[Difference]:
    """Compare des zones par leur nom.

    Une règle d'origine sans zone est équivalente à une règle écrite pour chaque zone du contexte
    converti (politique par interface).
    """
    if source == "any":
        if any(t == "any" for t in targets):
            return []
        covered = {z for t in targets for z in after.labels(t)}
        return _sets(label, wider=False, narrower=not set(after.zones) <= covered)
    if any(t == "any" for t in targets):
        return _sets(label, wider=True, narrower=False)
    wanted = before.labels(source)
    written = [z for t in targets for z in after.labels(t)]
    known = {name: resolve_name(name, before.zones) for name in written}
    reached = {known[name] for name in written}
    return _sets(
        label, wider=not reached <= set(wanted), narrower=not set(wanted) <= {*reached, None}
    )


def compare_names(
    label: str, source: RefList, targets: Sequence[RefList], before: Side, after: Side
) -> list[Difference]:
    """Compare des applications ou des utilisateurs, connus par leur seul nom."""
    if source == "any" and all(t == "any" for t in targets):
        return []
    if source == "any":
        return [Difference(Gap.NARROWER, f"{label} : critère ajouté")]
    if any(t == "any" for t in targets):
        return [Difference(Gap.WIDER, f"{label} : critère perdu")]
    wanted = before.labels(source)
    written = {n for t in targets for n in after.labels(t)}
    found = {resolve_name(name, wanted) for name in written}
    if None in found or found != set(wanted):
        return [Difference(Gap.UNKNOWN, f"{label} : noms différents, équivalence à vérifier")]
    return []


def _effective(side: Side, refs: RefList, *, negate: bool) -> AddressSet:
    """Adresses réellement visées, négation comprise."""
    found = side.addresses(refs)
    return addresses.ANY.difference(found) if negate else found


def _addresses(
    label: str,
    source: tuple[RefList, bool],
    targets: Sequence[tuple[RefList, bool]],
    before: Side,
    after: Side,
) -> list[Difference]:
    """Compare des listes d'adresses, chacune avec sa négation."""
    refs, negate = source
    wanted = before.addresses(refs)
    written = [after.addresses(r) for r, _ in targets]
    if negate and all(n for _, n in targets) and all(w == wanted for w in written):
        return []  # même négation : comparaison directe, exacte même avec un élément opaque
    if (negate and wanted.opaque) or any(
        n and w.opaque for w, (_, n) in zip(written, targets, strict=True)
    ):
        return [Difference(Gap.UNKNOWN, f"{label} : négation non comparable")]
    return compare_addresses(
        label,
        _effective(before, refs, negate=negate),
        [_effective(after, r, negate=n) for r, n in targets],
    )


def _schedule(source: str | None, targets: Iterable[str | None]) -> list[Difference]:
    written = list(targets)
    if source is None:
        if all(t is None for t in written):
            return []
        return [Difference(Gap.NARROWER, "Plage horaire : critère ajouté")]
    if any(t is None for t in written):
        return [Difference(Gap.WIDER, "Plage horaire : critère perdu")]
    if any(resolve_name(str(t), (source,)) is None for t in written):
        return [Difference(Gap.UNKNOWN, "Plage horaire : noms différents, à vérifier")]
    return []


# --- Règles de sécurité ---------------------------------------------------------------------------


def _logged(log: LogSetting) -> bool:
    return log.at_start or log.at_end


def _varies(rules: list[SecurityRule]) -> int:
    """Nombre de critères qui varient d'une règle convertie à l'autre."""
    return sum(len({repr(read(rule)) for rule in rules}) > 1 for read in _CRITERIA)


#: Critères dont l'union n'est exacte que si un seul varie d'une règle convertie à l'autre.
_CRITERIA: tuple[Callable[[SecurityRule], object], ...] = (
    lambda r: r.source_zones,
    lambda r: r.destination_zones,
    lambda r: (r.sources, r.negate_source),
    lambda r: (r.destinations, r.negate_destination),
    lambda r: r.services,
)


def _security_gaps(
    rule: SecurityRule, targets: list[SecurityRule], before: Side, after: Side
) -> list[Difference]:
    """Écarts sur les critères qui délimitent le trafic."""
    found = [
        *compare_zones(
            "Zones source", rule.source_zones, [t.source_zones for t in targets], before, after
        ),
        *compare_zones(
            "Zones destination",
            rule.destination_zones,
            [t.destination_zones for t in targets],
            before,
            after,
        ),
        *_addresses(
            "Sources",
            (rule.sources, rule.negate_source),
            [(t.sources, t.negate_source) for t in targets],
            before,
            after,
        ),
        *_addresses(
            "Destinations",
            (rule.destinations, rule.negate_destination),
            [(t.destinations, t.negate_destination) for t in targets],
            before,
            after,
        ),
        *compare_services(
            before.index.resolve_services(rule.services),
            [after.index.resolve_services(t.services) for t in targets],
        ),
        *compare_names(
            "Applications", rule.applications, [t.applications for t in targets], before, after
        ),
        *compare_names("Utilisateurs", rule.users, [t.users for t in targets], before, after),
        *_schedule(
            before.names.get(rule.schedule_id) if rule.schedule_id else None,
            [after.names.get(t.schedule_id) if t.schedule_id else None for t in targets],
        ),
    ]
    if _varies(targets) > 1:
        found.append(
            Difference(Gap.UNKNOWN, "Règle découpée sur plusieurs critères : réunion à vérifier")
        )
    return found


def _treatment_gaps(rule: SecurityRule, targets: list[SecurityRule]) -> list[Difference]:
    """Écarts sur le traitement du trafic : action, inspection, journalisation."""
    found: list[Difference] = []
    actions = {t.action for t in targets}
    if actions != {rule.action}:
        written = ", ".join(sorted(a.value for a in actions))
        found.append(Difference(Gap.OTHER, f"Action : {rule.action.value} devient {written}"))
    if rule.profile_ids and not all(t.profile_ids for t in targets):
        found.append(Difference(Gap.OTHER, "Profils de sécurité absents : trafic non inspecté"))
    if _logged(rule.log) != all(_logged(t.log) for t in targets):
        change = "perdue" if _logged(rule.log) else "ajoutée"
        found.append(Difference(Gap.OTHER, f"Journalisation {change}"))
    return found


def _status(gaps: set[Gap]) -> Status:
    """Devenir d'une règle active d'après ses écarts, du plus au moins grave."""
    for gap, status in (
        (Gap.WIDER, Status.WIDENED),
        (Gap.UNKNOWN, Status.UNVERIFIED),
        (Gap.NARROWER, Status.RESTRICTED),
        (Gap.OTHER, Status.MODIFIED),
    ):
        if gap in gaps:
            return status
    return Status.IDENTICAL


def _allows(rule: SecurityRule) -> bool:
    return rule.enabled and rule.action is Action.ALLOW


class _Policy:
    """Comparaison de la politique de sécurité d'un contexte."""

    def __init__(self, before: Side, after: Side | None) -> None:
        self.before = before
        self.after = after
        self.rules = [r for b in before.context.rulebases for r in b.rules]
        groups = [b.rules for b in after.context.rulebases] if after else []
        self.found, self.orphans = match(self.rules, groups)

    def compare(self) -> list[RuleComparison]:
        """Règles d'origine dans l'ordre, puis règles ajoutées."""
        rows = [self._rule(position, rule) for position, rule in enumerate(self.rules)]
        if self.after is not None:
            rows.extend(
                RuleComparison(
                    status=Status.ADDED,
                    opens=_allows(rule),
                    targets=(security_view(rule, self.after),),
                    differences=("Règle absente de l'original",),
                )
                for rule in self.orphans
                if not self._final(rule)
            )
        return rows

    def _final(self, rule: SecurityRule) -> bool:
        """Vrai pour l'action finale implicite d'origine, écrite en toutes lettres."""
        criteria = (rule.sources, rule.destinations, rule.services, rule.applications, rule.users)
        expected = Action.ALLOW if _final_allow(self.before.context) else Action.DENY
        last = any(b.rules[-1:] == (rule,) for b in self.after.context.rulebases)  # type: ignore[union-attr]
        return last and rule.action is expected and all(c == "any" for c in criteria)

    def _rule(self, position: int, rule: SecurityRule) -> RuleComparison:
        targets = self.found.get(rule.id, [])
        source = security_view(rule, self.before)
        denies = rule.enabled and rule.action is not Action.ALLOW
        if self.after is None or not targets:
            return RuleComparison(
                status=Status.MISSING,
                opens=denies and self._protects(position),
                source=source,
                differences=("Règle non écrite",),
            )
        views = tuple(security_view(t, self.after) for t in targets)
        active = [t for t in targets if t.enabled]
        if rule.enabled and not active:
            return RuleComparison(
                status=Status.DISABLED,
                opens=denies and self._protects(position),
                source=source,
                targets=views,
                differences=("Règle écrite inactive",),
            )
        compared = active if rule.enabled else targets
        limits = _security_gaps(rule, compared, self.before, self.after)
        gaps = [*limits, *_treatment_gaps(rule, compared)]
        if not rule.enabled and active:
            gaps.append(Difference(Gap.OTHER, "Règle inactive à l'origine, active après"))
        return RuleComparison(
            status=_status({g.gap for g in gaps}),
            opens=self._opens(position, compared, {g.gap for g in limits}),
            source=source,
            targets=views,
            differences=tuple(g.text for g in gaps),
        )

    def _opens(self, position: int, targets: list[SecurityRule], limits: set[Gap]) -> bool:
        """Vrai si la règle convertie peut accepter du trafic refusé à l'origine."""
        rule = self.rules[position]
        if any(_allows(t) for t in targets):
            return not _allows(rule) or bool(limits & {Gap.WIDER, Gap.UNKNOWN})
        shrunk = bool(limits & {Gap.NARROWER, Gap.UNKNOWN})
        return (
            rule.enabled and rule.action is not Action.ALLOW and shrunk and self._protects(position)
        )

    def _protects(self, position: int) -> bool:
        """Vrai si le refus en ``position`` masque une autorisation placée plus loin.

        Les zones ne sont pas prises en compte : le doute conclut à une protection.
        """
        rule, index = self.rules[position], self.before.index
        if rule.negate_source or rule.negate_destination:
            return any(_allows(r) for r in self.rules[position + 1 :])
        sources = index.resolve_addresses(rule.sources)
        destinations = index.resolve_addresses(rule.destinations)
        wanted = index.resolve_services(rule.services)
        return any(
            _allows(later)
            and _meets(sources, index, later.sources, negate=later.negate_source)
            and _meets(destinations, index, later.destinations, negate=later.negate_destination)
            and wanted.overlaps(index.resolve_services(later.services))
            for later in self.rules[position + 1 :]
        )

    def order_note(self) -> str | None:
        """Signale deux règles d'effet contraire, sur un même trafic, évaluées dans l'autre sens."""
        if self.after is None:
            return None
        ranks = {t.id: n for n, r in enumerate(self.rules) for t in self.found.get(r.id, ())}
        for chain in _chains(self.after.context):
            known = [r for r in chain if r.id in ranks and r.enabled]
            for position, rule in enumerate(known):
                later = [r for r in known[:position] if ranks[r.id] > ranks[rule.id]]
                for other in later:
                    if _allows(rule) != _allows(other) and self._same_traffic(rule, other):
                        return (
                            f"« {other.name} » est évaluée avant « {rule.name} », à l'inverse de "
                            "l'original : une partie du trafic change de traitement."
                        )
        return None

    def _same_traffic(self, one: SecurityRule, other: SecurityRule) -> bool:
        """Vrai si deux règles converties peuvent viser un même trafic."""
        if self.after is None:  # pragma: no cover - garanti par l'appelant
            return False
        index = self.after.index
        zones = all(
            a == "any" or b == "any" or set(a) & set(b)
            for a, b in (
                (one.source_zones, other.source_zones),
                (one.destination_zones, other.destination_zones),
            )
        )
        negated = one.negate_source or one.negate_destination
        return zones and (
            negated
            or (
                _meets(
                    index.resolve_addresses(one.sources),
                    index,
                    other.sources,
                    negate=other.negate_source,
                )
                and _meets(
                    index.resolve_addresses(one.destinations),
                    index,
                    other.destinations,
                    negate=other.negate_destination,
                )
                and index.resolve_services(one.services).overlaps(
                    index.resolve_services(other.services)
                )
            )
        )


def _chains(context: Context) -> list[list[SecurityRule]]:
    """Suites de règles évaluées l'une après l'autre.

    Une base par interface est évaluée seule ; les autres le sont à la suite, dans leur ordre.
    """
    single = {MatchScope.INTERFACE_IN, MatchScope.INTERFACE_OUT}
    chains = [list(b.rules) for b in context.rulebases if b.match_scope in single]
    bases = sorted((b for b in context.rulebases if b.match_scope not in single), key=_order)
    return [*chains, [r for b in bases for r in b.rules]]


def _order(rulebase: Rulebase) -> int:
    return rulebase.order


def _meets(wanted: AddressSet, index: ContextIndex, refs: RefList, *, negate: bool) -> bool:
    """Vrai si les adresses peuvent se recouper ; un élément opaque peut désigner n'importe quoi."""
    other = index.resolve_addresses(refs)
    return bool(negate or wanted.opaque or other.opaque or wanted.overlaps(other))


# --- Règles NAT -----------------------------------------------------------------------------------


def _translation(side: Side, element_id: str | None, original: RefList) -> AddressSet:
    """Adresses traduites ; vide sans traduction, ou si elle ne change pas l'adresse (exemption)."""
    if element_id is None:
        return addresses.NONE
    found = side.addresses((element_id,))
    return addresses.NONE if found == side.addresses(original) else found


def _nat_gaps(rule: NatRule, target: NatRule, before: Side, after: Side) -> list[Difference]:
    """Écarts d'une règle NAT : trafic visé, puis adresses traduites."""

    def sets(label: str, source: RefList, written: RefList) -> list[Difference]:
        return compare_addresses(
            label,
            before.addresses(source),
            [after.addresses(written)],
        )

    found = [
        *compare_zones("Zones source", rule.source_zones, [target.source_zones], before, after),
        *compare_zones(
            "Zones destination", rule.destination_zones, [target.destination_zones], before, after
        ),
        *sets("Sources", rule.original_sources, target.original_sources),
        *sets("Destinations", rule.original_destinations, target.original_destinations),
        *compare_services(
            before.index.resolve_services(rule.original_services),
            [after.index.resolve_services(target.original_services)],
        ),
    ]
    for label, refs, original in (
        ("Source traduite", "translated_source_id", "original_sources"),
        ("Destination traduite", "translated_destination_id", "original_destinations"),
    ):
        wanted = _translation(before, getattr(rule, refs), getattr(rule, original))
        written = _translation(after, getattr(target, refs), getattr(target, original))
        if wanted != written:
            found.append(Difference(Gap.OTHER, f"{label} : différente de l'original"))
    ports = [
        side.index.resolve_services((ref,)) if ref else services.NO_SERVICE
        for side, ref in (
            (before, rule.translated_service_id),
            (after, target.translated_service_id),
        )
    ]
    if not ports[0].same_as(ports[1]):
        found.append(Difference(Gap.OTHER, "Service traduit : différent de l'original"))
    both = NatType.BIDIRECTIONAL
    if (rule.nat_type is both) != (target.nat_type is both):
        found.append(Difference(Gap.OTHER, "Traduction dans les deux sens : différente"))
    return found


def _match_content(
    rules: list[NatRule],
    found: dict[str, list[NatRule]],
    orphans: list[NatRule],
    before: Side,
    after: Side,
) -> list[NatRule]:
    """Apparie par leur contenu les règles NAT sans nom (ASA) ; retourne les règles restantes.

    Deux règles se correspondent si elles traduisent vers les mêmes adresses et si leurs sources ou
    leurs destinations d'origine sont les mêmes.
    """

    def content(rule: NatRule, side: Side) -> tuple[AddressSet, ...]:
        return (
            _translation(side, rule.translated_source_id, rule.original_sources),
            _translation(side, rule.translated_destination_id, rule.original_destinations),
            side.addresses(rule.original_sources),
            side.addresses(rule.original_destinations),
        )

    rest = [(rule, content(rule, after)) for rule in orphans]
    for rule in rules:
        if rule.id in found or not rest:
            continue
        wanted = content(rule, before)
        ranked = [
            (sum(a == b for a, b in zip(wanted, written, strict=True)), -position)
            for position, (_, written) in enumerate(rest)
            if wanted[:2] == written[:2] and (wanted[2] == written[2] or wanted[3] == written[3])
        ]
        if ranked:
            found[rule.id] = [rest.pop(-max(ranked)[1])[0]]
    return [rule for rule, _ in rest]


def _compare_nat(before: Side, after: Side | None) -> list[RuleComparison]:
    """Règles NAT d'origine dans l'ordre, puis règles ajoutées."""
    rules = [r for b in before.context.nat_rulebases for r in b.rules]
    groups = [b.rules for b in after.context.nat_rulebases] if after else []
    found, orphans = match(rules, groups)
    if after is not None:
        orphans = _match_content(rules, found, orphans, before, after)
    rows: list[RuleComparison] = []
    for rule in rules:
        targets = found.get(rule.id, [])
        source = nat_view(rule, before)
        if after is None or not targets:
            text = ("Règle NAT non écrite",)
            rows.append(RuleComparison(status=Status.MISSING, source=source, differences=text))
            continue
        views = tuple(nat_view(t, after) for t in targets)
        gaps = [g for t in targets for g in _nat_gaps(rule, t, before, after)]
        status = _status({g.gap for g in gaps})
        texts = [g.text for g in gaps]
        if rule.enabled != any(t.enabled for t in targets):
            status = Status.DISABLED if rule.enabled else Status.MODIFIED
            texts.append("Règle écrite " + ("inactive" if rule.enabled else "active"))
        rows.append(
            RuleComparison(
                status=status,
                source=source,
                targets=views,
                differences=tuple(dict.fromkeys(texts)),
            )
        )
    if after is not None:
        rows.extend(
            RuleComparison(
                status=Status.ADDED,
                targets=(nat_view(rule, after),),
                differences=("Règle NAT absente de l'original",),
            )
            for rule in orphans
        )
    return rows


# --- Affichage ------------------------------------------------------------------------------------


def _shown(values: tuple[str, ...]) -> tuple[str, ...]:
    if len(values) <= MAX_VALUES:
        return values
    return (*values[:MAX_VALUES], f"… et {len(values) - MAX_VALUES} autre(s)")


def _negated(values: tuple[str, ...], *, negate: bool) -> tuple[str, ...]:
    return ("sauf", *values) if negate else values


def security_view(rule: SecurityRule, side: Side) -> RuleView:
    """Règle de sécurité prête à afficher."""
    sources = _negated(side.labels(rule.sources), negate=rule.negate_source)
    destinations = _negated(side.labels(rule.destinations), negate=rule.negate_destination)
    cells = [
        ("Zones source", side.labels(rule.source_zones)),
        ("Zones destination", side.labels(rule.destination_zones)),
        ("Sources", sources),
        ("Destinations", destinations),
        ("Services", side.labels(rule.services)),
        ("Applications", side.labels(rule.applications)),
        ("Utilisateurs", side.labels(rule.users)),
        ("Plage horaire", side.labels((rule.schedule_id,)) if rule.schedule_id else ()),
        ("Profils", side.labels(rule.profile_ids) if rule.profile_ids else ()),
        ("Journalisation", ("oui",) if _logged(rule.log) else ("non",)),
    ]
    optional = {"Applications", "Utilisateurs"}
    return RuleView(
        name=rule.name,
        enabled=rule.enabled,
        action=rule.action.value,
        cells=tuple(
            (label, _shown(values))
            for label, values in cells
            if values and not (label in optional and values == ("any",))
        ),
    )


def nat_view(rule: NatRule, side: Side) -> RuleView:
    """Règle NAT prête à afficher."""
    cells = [
        ("Zones source", side.labels(rule.source_zones)),
        ("Zones destination", side.labels(rule.destination_zones)),
        ("Sources", side.labels(rule.original_sources)),
        ("Destinations", side.labels(rule.original_destinations)),
        ("Services", side.labels(rule.original_services)),
    ]
    for label, ref in (
        ("Source traduite", rule.translated_source_id),
        ("Destination traduite", rule.translated_destination_id),
        ("Service traduit", rule.translated_service_id),
    ):
        if ref is not None:
            cells.append((label, side.labels((ref,))))
    return RuleView(
        name=rule.name,
        enabled=rule.enabled,
        action=rule.nat_type.value,
        cells=tuple((label, _shown(values)) for label, values in cells),
    )


# --- Contexte -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Notice:
    """Écart portant sur le contexte entier.

    Attributes:
        feature: identifiant du point.
        text: explication.
        opens: du trafic refusé à l'origine pourrait être accepté.
        element_id: élément d'origine concerné.
    """

    feature: str
    text: str
    opens: bool
    element_id: str


@dataclass(frozen=True)
class Compared:
    """Comparaison d'un contexte et données utiles au rapport.

    Attributes:
        view: comparaison sérialisable.
        rule_ids: identifiants des règles de sécurité d'origine, dans l'ordre de ``view.rules``.
        nat_ids: identifiants des règles NAT d'origine, de même.
        notices: écarts du contexte.
    """

    view: ContextComparison
    rule_ids: tuple[str, ...]
    nat_ids: tuple[str, ...]
    notices: tuple[Notice, ...]


def _final_allow(context: Context) -> bool:
    """Vrai si le trafic qui n'atteint aucune règle est accepté."""
    bases = sorted(context.rulebases, key=_order)
    return bool(bases) and bases[-1].implicit_action is Action.ALLOW


def _permits_rest(context: Context) -> bool:
    """Vrai si le reste du trafic est accepté, par défaut ou par une règle finale explicite."""
    last = [b.rules[-1] for b in context.rulebases if b.rules]
    return _final_allow(context) or any(
        _allows(r) and r.sources == r.destinations == r.services == "any" for r in last
    )


def _routes(before: Context, after: Context) -> list[Notice]:
    """Routes statiques d'origine non retrouvées."""
    written = {(r.destination, r.gateway) for r in after.routes}
    return [
        Notice(
            "route.missing", f"Route vers {r.destination} absente.", opens=False, element_id=r.id
        )
        for r in before.routes
        if (r.destination, r.gateway) not in written
    ]


COUNTED: tuple[tuple[str, Callable[[Context], int]], ...] = (
    ("Interfaces", lambda c: len(c.interfaces)),
    ("Zones", lambda c: len(c.zones)),
    ("Routes", lambda c: len(c.routes)),
    ("Objets et groupes d'adresses", lambda c: len(c.addresses) + len(c.address_groups)),
    ("Objets et groupes de services", lambda c: len(c.services) + len(c.service_groups)),
    ("Plages horaires", lambda c: len(c.schedules)),
    ("Règles de sécurité", lambda c: sum(len(b.rules) for b in c.rulebases)),
    ("Règles NAT", lambda c: sum(len(b.rules) for b in c.nat_rulebases)),
)


def compare_context(source: Context, target: Context | None) -> Compared:
    """Compare un contexte d'origine et le contexte converti qui lui correspond."""
    before = Side(source)
    after = Side(target) if target is not None else None
    policy = _Policy(before, after)
    notices: list[Notice] = []
    if target is None:
        if policy.rules:
            notices.append(Notice("context.missing", NO_CONTEXT, opens=False, element_id=source.id))
    else:
        order = policy.order_note()
        if order is not None:
            notices.append(Notice("policy.order", order, opens=True, element_id=source.id))
        if _final_allow(target) and not _final_allow(source):
            text = "Le trafic qui n'atteint aucune règle est accepté après conversion."
            notices.append(Notice("policy.final_action", text, opens=True, element_id=source.id))
        elif _final_allow(source) and not _permits_rest(target):
            text = "Le trafic accepté par défaut à l'origine est refusé après conversion."
            notices.append(Notice("policy.final_action", text, opens=False, element_id=source.id))
        notices.extend(_routes(source, target))
    return Compared(
        view=ContextComparison(
            source=source.name,
            target=target.name if target is not None else None,
            rules=tuple(policy.compare()),
            nat_rules=tuple(_compare_nat(before, after)),
            counts=tuple(
                (label, count(source), count(target) if target is not None else 0)
                for label, count in COUNTED
            ),
            notes=tuple(n.text for n in notices),
        ),
        rule_ids=tuple(r.id for r in policy.rules),
        nat_ids=tuple(r.id for b in source.nat_rulebases for r in b.rules),
        notices=tuple(notices),
    )


def pair_contexts(
    sources: Sequence[Context], targets: Sequence[Context]
) -> list[tuple[Context, Context | None]]:
    """Associe chaque contexte d'origine à un contexte converti.

    Critères : même nom (le format cible peut lui ajouter un préfixe), puis règles en commun, puis
    contenu ; un contexte converti vide de règles ne prend jamais la place d'un autre.
    """

    def names(context: Context) -> set[str]:
        return {n for b in context.rulebases for r in b.rules for n in _keys(r)}

    def score(source: Context, target: Context) -> tuple[int, int, bool, int]:
        wanted, written = source.name.casefold(), target.name.casefold()
        named = 2 if wanted == written else int(written.endswith(f"-{wanted}"))
        size = sum(len(b.rules) for b in target.rulebases)
        shared = len(names(source) & names(target))
        return named, shared, size > 0, len(target.zones) + len(target.interfaces)

    ranked = sorted(
        ((score(s, t), i, j) for i, s in enumerate(sources) for j, t in enumerate(targets)),
        key=lambda item: (tuple(-int(v) for v in item[0]), item[1], item[2]),
    )
    chosen: dict[int, int] = {}
    for _, i, j in ranked:
        if i not in chosen and j not in chosen.values():
            chosen[i] = j
    return [(s, targets[chosen[i]] if i in chosen else None) for i, s in enumerate(sources)]


def _keys(rule: NirElement) -> set[str]:
    """Formes réduites des noms d'une règle."""
    return {k for label in labels(rule) for k in keys(label)}
