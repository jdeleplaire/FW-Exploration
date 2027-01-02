"""Constats d'une analyse : enregistrement, filtres, suivi et score.

L'autorisation sur le projet est vérifiée par l'appelant
(:class:`~fwaudit.audit_runs.service.AuditRunService`), avant toute lecture.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from itertools import batched
from typing import Any, Final

from sqlalchemy import (
    ColumnElement,
    Select,
    and_,
    case,
    exists,
    false,
    func,
    insert,
    or_,
    select,
    tuple_,
)
from sqlalchemy.orm import Session

from fwaudit.audit.levels import Excepted, LevelScores, level_scores
from fwaudit.audit.result import AuditResult, Control, Finding, Status
from fwaudit.audit.rules import Severity
from fwaudit.audit.score import ControlState, Score, compute
from fwaudit.core.config import Settings
from fwaudit.db.models import (
    AuditRunRow,
    ConfigImportRow,
    ElementRow,
    FindingRow,
    FindingTrackingRow,
)
from fwaudit.editing.layers import REMOVED
from fwaudit.model.base import OriginLevel
from fwaudit.model.scope import ConfigScope, ScopeRef

PAGE_SIZE: Final = 100
MAX_PAGE: Final = 100_000
VALUE_MAX: Final = 200
_BATCH: Final = 1000
#: Champs d'un constat enregistrés tels quels.
_COLUMNS: Final = (
    *("rule_id", "severity", "status", "element_id", "element_name", "device", "context"),
    *("message", "tracking_id", "affected"),
)


class Tracking(StrEnum):
    """Suivi d'un constat par l'équipe."""

    TODO = "todo"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    EXCEPTION = "exception"


# --- Enregistrement -----------------------------------------------------------------------------


def _row(run_id: int, seq: int, finding: Finding) -> dict[str, Any]:
    data = finding.model_dump(mode="json", exclude={"definer"})
    definer = finding.definer
    return {
        "run_id": run_id,
        "seq": seq,
        "search": f"{finding.element_name}\n{finding.message}\n{finding.rule_id}".lower(),
        "detail": {name: data.pop(name) for name in ("evidence", "source", "partial")},
        "scope_level": definer.level.value if definer is not None else "",
        "scope_name": (definer.name or "") if definer is not None else "",
        **data,
    }


def store(session: Session, run: AuditRunRow, result: AuditResult) -> None:
    """Enregistre un résultat : constats en lignes, le reste en JSON."""
    run.result = result.model_dump(mode="json", exclude={"findings"})
    run.summary = result.summary()
    run.controls = {
        "items": [
            {
                "rule_id": c.rule_id,
                "severity": c.severity.value,
                "status": c.status.value,
                "findings": c.findings,
            }
            for c in result.controls
        ]
    }
    numbered = enumerate(result.findings, start=1)
    for batch in batched(numbered, _BATCH, strict=False):
        session.execute(insert(FindingRow), [_row(run.id, seq, f) for seq, f in batch])


def finding_level(row: FindingRow) -> ScopeRef | None:
    """Niveau de Panorama qui définit l'élément, ou ``None``."""
    if not row.scope_level:
        return None
    return ScopeRef(level=OriginLevel(row.scope_level), name=row.scope_name or None)


def load(session: Session, run: AuditRunRow) -> dict[str, Any]:
    """Résultat complet, tel que l'audit l'a produit, constats compris."""
    rows = session.scalars(
        select(FindingRow).where(FindingRow.run_id == run.id).order_by(FindingRow.seq)
    )
    findings = [
        {**{n: getattr(row, n) for n in _COLUMNS}, **row.detail, "definer": finding_level(row)}
        for row in rows
    ]
    return {**(run.result or {}), "findings": findings}


# --- Filtres et pages ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FindingCriteria:
    """Ce que l'utilisateur demande.

    Attributes:
        severity: sévérité.
        status: non conforme ou indéterminé.
        tracking: suivi.
        rule: identifiant du contrôle.
        search: texte du constat ou nom de l'élément.
        level: niveau de Panorama, tel que l'écrit :func:`scope_key`.
        inherited: avec ``level``, compter aussi ce dont il hérite, sur ses pare-feu.
        firewall: identifiant d'un équipement.
        page: page demandée.
    """

    severity: str = ""
    status: str = ""
    tracking: str = ""
    rule: str = ""
    search: str = ""
    level: str = ""
    inherited: bool = False
    firewall: str = ""
    page: int = 1

    @classmethod
    def parse(cls, params: Mapping[str, str]) -> FindingCriteria:
        """Lit les paramètres d'URL ; une valeur inconnue est ignorée."""
        raw = params.get("page", "1")
        page = int(raw) if raw.isascii() and raw.isdecimal() and len(raw) < len("9999999") else 1
        return cls(
            _known(params.get("severity", ""), Severity),
            _known(params.get("status", ""), (Status.NON_COMPLIANT, Status.UNDETERMINED)),
            _known(params.get("tracking", ""), Tracking),
            params.get("rule", "").strip()[:64],
            params.get("q", "").strip()[:VALUE_MAX],
            params.get("level", "")[:VALUE_MAX],
            params.get("inherited", "") == "1",
            params.get("firewall", "")[:VALUE_MAX],
            min(max(page, 1), MAX_PAGE),
        )

    def params(self, page: int = 1) -> dict[str, str]:
        """Paramètres d'URL équivalents."""
        found = {
            "severity": self.severity,
            "status": self.status,
            "tracking": self.tracking,
            "rule": self.rule,
            "q": self.search,
            "level": self.level,
            "inherited": "1" if self.level and self.inherited else "",
            "firewall": self.firewall,
            "page": str(page) if page > 1 else "",
        }
        return {key: value for key, value in found.items() if value}


def scope_key(ref: ScopeRef) -> str:
    """Écriture d'un niveau dans une URL."""
    return f"{ref.level.value}:{ref.name or ''}"


def _known(value: str, choices: Iterable[StrEnum]) -> str:
    return value if value in {choice.value for choice in choices} else ""


@dataclass(frozen=True, slots=True)
class TrackedFinding:
    """Constat et son suivi.

    Attributes:
        row: constat.
        entry: suivi enregistré, s'il y en a un.
        tracking: suivi en vigueur ; une exception échue redevient « à traiter ».
        expired: l'exception est échue.
        linked: identifiant de l'élément consultable, s'il figure dans les onglets.
    """

    row: FindingRow
    entry: FindingTrackingRow | None
    tracking: Tracking
    expired: bool
    linked: str | None


@dataclass(frozen=True, slots=True)
class FindingPage:
    """Page de constats.

    Attributes:
        items: constats.
        total: nombre de constats correspondants.
        page: numéro de la page.
    """

    items: list[TrackedFinding]
    total: int
    page: int

    @property
    def pages(self) -> int:
        """Nombre de pages, une au moins."""
        return max(1, -(-self.total // PAGE_SIZE))


@dataclass(frozen=True, slots=True)
class Neighbours:
    """Place d'un constat dans une liste filtrée.

    Attributes:
        before: nombre de constats de la liste qui le précèdent.
        previous: identifiant du précédent.
        next: identifiant du suivant.
    """

    before: int
    previous: int | None
    next: int | None

    @property
    def page(self) -> int:
        """Page de la liste où il figure."""
        return self.before // PAGE_SIZE + 1


def _valid_exception(today: date) -> ColumnElement[bool]:
    """Exception en cours de validité, dernier jour compris."""
    return and_(
        FindingTrackingRow.status == Tracking.EXCEPTION.value,
        FindingTrackingRow.exception_until >= today,
    )


class FindingStore:
    """Lecture des constats d'une analyse.

    Args:
        session: session de base de la requête.
        run: analyse consultée.
        today: date du jour, pour les exceptions.
    """

    def __init__(self, session: Session, run: AuditRunRow, today: date) -> None:
        """Mémorise la session, l'analyse et la date."""
        self._db = session
        self._run = run
        self._today = today
        self._joined = and_(
            FindingTrackingRow.project_id == run.config_import.project_id,
            FindingTrackingRow.rule_id == FindingRow.rule_id,
            FindingTrackingRow.element_id == FindingRow.tracking_id,
        )

    def _effective(self) -> ColumnElement[str]:
        """Suivi en vigueur, en SQL."""
        entry = FindingTrackingRow
        expired = and_(entry.status == Tracking.EXCEPTION.value, ~_valid_exception(self._today))
        return case((or_(entry.status.is_(None), expired), Tracking.TODO.value), else_=entry.status)

    def _where(self, criteria: FindingCriteria) -> ColumnElement[bool]:
        clauses = [FindingRow.run_id == self._run.id]
        if criteria.severity:
            clauses.append(FindingRow.severity == criteria.severity)
        if criteria.status:
            clauses.append(FindingRow.status == criteria.status)
        if criteria.rule:
            clauses.append(FindingRow.rule_id == criteria.rule)
        if criteria.search:
            clauses.append(FindingRow.search.contains(criteria.search.lower(), autoescape=True))
        if criteria.tracking:
            clauses.append(self._effective() == criteria.tracking)
        clauses.extend(self._place(criteria))
        return and_(*clauses)

    def _place(self, criteria: FindingCriteria) -> Iterator[ColumnElement[bool]]:
        """Filtres par niveau et par équipement ; une valeur inconnue ne retient rien."""
        result = self._run.result or {}
        if criteria.level:
            scopes = [ConfigScope.model_validate(v["scope"]) for v in result.get("levels", ())]
            scope = next((s for s in scopes if scope_key(s.ref) == criteria.level), None)
            if scope is None:
                yield false()
                return
            definers = (scope.ref, *(scope.inherits if criteria.inherited else ()))
            yield tuple_(FindingRow.scope_level, FindingRow.scope_name).in_(
                [(ref.level.value, ref.name or "") for ref in definers]
            )
            if criteria.inherited:
                yield self._concerns(scope.contexts)
        if criteria.firewall:
            found = (f for f in result.get("firewalls", ()) if f["id"] == criteria.firewall)
            yield self._concerns([c["id"] for f in found for c in f["contexts"]])

    def _concerns(self, contexts: Sequence[str]) -> ColumnElement[bool]:
        """Vrai si le constat concerne l'un de ces contextes."""
        affected = func.json_each(FindingRow.affected).table_valued("value")
        return exists(select(1).select_from(affected).where(affected.c.value.in_(contexts)))

    def page(self, criteria: FindingCriteria) -> FindingPage:
        """Page de constats, du plus grave au moins grave, non conformes d'abord."""
        where = self._where(criteria)
        base = select(FindingRow, FindingTrackingRow).outerjoin(FindingTrackingRow, self._joined)
        counted = select(func.count()).select_from(FindingRow)
        if criteria.tracking:
            counted = counted.outerjoin(FindingTrackingRow, self._joined)
        total = self._db.scalar(counted.where(where)) or 0
        number = min(criteria.page, max(1, -(-total // PAGE_SIZE)))
        rows = self._db.execute(
            base.where(where)
            .order_by(FindingRow.seq)
            .limit(PAGE_SIZE)
            .offset((number - 1) * PAGE_SIZE)
        ).all()
        return FindingPage(self._tracked([(f, t) for f, t in rows]), total, number)

    def _ids(self, criteria: FindingCriteria) -> Select[int]:
        """Identifiants des constats d'une liste."""
        return (
            select(FindingRow.id)
            .outerjoin(FindingTrackingRow, self._joined)
            .where(self._where(criteria))
            .limit(1)
        )

    def first(self, criteria: FindingCriteria) -> int | None:
        """Premier constat d'une liste."""
        return self._db.scalar(self._ids(criteria).order_by(FindingRow.seq))

    def around(self, criteria: FindingCriteria, row: FindingRow) -> Neighbours:
        """Voisins d'un constat, même s'il ne répond pas ou plus aux filtres."""
        earlier, ids = FindingRow.seq < row.seq, self._ids(criteria)
        before = (
            select(func.count())
            .select_from(FindingRow)
            .outerjoin(FindingTrackingRow, self._joined)
            .where(self._where(criteria), earlier)
        )
        return Neighbours(
            self._db.scalar(before) or 0,
            self._db.scalar(ids.where(earlier).order_by(FindingRow.seq.desc())),
            self._db.scalar(ids.where(FindingRow.seq > row.seq).order_by(FindingRow.seq)),
        )

    def same_element(self, row: FindingRow) -> list[FindingRow]:
        """Autres constats de la même analyse sur le même élément."""
        return list(
            self._db.scalars(
                select(FindingRow)
                .where(
                    FindingRow.run_id == row.run_id,
                    FindingRow.element_id == row.element_id,
                    FindingRow.id != row.id,
                )
                .order_by(FindingRow.seq)
            )
        )

    def get(self, finding_id: int) -> TrackedFinding | None:
        """Constat de cette analyse."""
        found = self._db.execute(
            select(FindingRow, FindingTrackingRow)
            .outerjoin(FindingTrackingRow, self._joined)
            .where(FindingRow.id == finding_id, FindingRow.run_id == self._run.id)
        ).first()
        return None if found is None else self._tracked([(found[0], found[1])])[0]

    def _tracked(
        self, rows: Sequence[tuple[FindingRow, FindingTrackingRow | None]]
    ) -> list[TrackedFinding]:
        # Un compte local ou un service d'interface est une partie de son élément.
        elements = {row.element_id: row.element_id.partition("/")[0] for row, _ in rows}
        linked = set(
            self._db.scalars(
                select(ElementRow.element_id).where(
                    ElementRow.import_id == self._run.import_id,
                    ElementRow.element_id.in_(set(elements.values())),
                    ElementRow.kind != REMOVED,
                )
            )
        )
        result: list[TrackedFinding] = []
        for row, entry in rows:
            status = Tracking(entry.status) if entry is not None else Tracking.TODO
            expired = (
                entry is not None
                and status is Tracking.EXCEPTION
                and (entry.exception_until is None or entry.exception_until < self._today)
            )
            target = elements[row.element_id]
            result.append(
                TrackedFinding(
                    row,
                    entry,
                    Tracking.TODO if expired else status,
                    expired,
                    target if target in linked else None,
                )
            )
        return result


# --- Score --------------------------------------------------------------------------------------


def weights(settings: Settings) -> dict[Severity, int]:
    """Poids de chaque sévérité ; une information ne pèse rien."""
    return {
        Severity.CRITICAL: settings.weight_critical,
        Severity.HIGH: settings.weight_high,
        Severity.MEDIUM: settings.weight_medium,
        Severity.LOW: settings.weight_low,
        Severity.INFO: 0,
    }


def excepted(session: Session, run_ids: Sequence[int], today: date) -> dict[tuple[int, str], int]:
    """Constats non conformes couverts par une exception valide, par analyse et contrôle."""
    stmt = (
        select(FindingRow.run_id, FindingRow.rule_id, func.count())
        .select_from(FindingTrackingRow)
        .join(
            FindingRow,
            and_(
                FindingRow.rule_id == FindingTrackingRow.rule_id,
                FindingRow.tracking_id == FindingTrackingRow.element_id,
            ),
        )
        .join(AuditRunRow, AuditRunRow.id == FindingRow.run_id)
        .join(
            ConfigImportRow,
            and_(
                ConfigImportRow.id == AuditRunRow.import_id,
                ConfigImportRow.project_id == FindingTrackingRow.project_id,
            ),
        )
        .where(
            FindingRow.run_id.in_(run_ids),
            FindingRow.status == Status.NON_COMPLIANT.value,
            _valid_exception(today),
        )
        .group_by(FindingRow.run_id, FindingRow.rule_id)
    )
    return {(run, rule): count for run, rule, count in session.execute(stmt)}


def scores_by_level(
    session: Session, run: AuditRunRow, today: date, weighting: Mapping[Severity, int]
) -> LevelScores | None:
    """Scores par niveau et par pare-feu, ou ``None`` si l'analyse ne connaît pas les niveaux."""
    data = run.result or {}
    if not data.get("levels"):
        return None
    covered = session.scalars(
        select(FindingRow)
        .join(
            FindingTrackingRow,
            and_(
                FindingTrackingRow.project_id == run.config_import.project_id,
                FindingTrackingRow.rule_id == FindingRow.rule_id,
                FindingTrackingRow.element_id == FindingRow.tracking_id,
            ),
        )
        .where(
            FindingRow.run_id == run.id,
            FindingRow.status == Status.NON_COMPLIANT.value,
            _valid_exception(today),
        )
    )
    exceptions = [Excepted(r.rule_id, finding_level(r), tuple(r.affected)) for r in covered]
    result = AuditResult.model_validate({**data, "findings": []})
    return level_scores(result, exceptions, weighting)


def fixable(session: Session, run: AuditRunRow, rule_id: str, today: date) -> list[str]:
    """Éléments non conformes à un contrôle, hors exception valide, dans l'ordre des constats."""
    accepted = select(FindingTrackingRow.element_id).where(
        FindingTrackingRow.project_id == run.config_import.project_id,
        FindingTrackingRow.rule_id == rule_id,
        _valid_exception(today),
    )
    stmt = (
        select(FindingRow.element_id)
        .where(
            FindingRow.run_id == run.id,
            FindingRow.rule_id == rule_id,
            FindingRow.status == Status.NON_COMPLIANT.value,
            FindingRow.tracking_id.not_in(accepted),
            func.coalesce(func.json_extract(FindingRow.detail, "$.partial"), 0) == 0,
        )
        .order_by(FindingRow.id)
    )
    return list(dict.fromkeys(session.scalars(stmt)))


def score(
    controls: Mapping[str, Any], exceptions: Mapping[str, int], weighting: Mapping[Severity, int]
) -> Score:
    """Score d'une analyse à partir du statut enregistré de ses contrôles."""
    states = (
        ControlState(
            item["rule_id"],
            Severity(item["severity"]),
            Status(item["status"]),
            item["findings"],
            exceptions.get(item["rule_id"], 0),
        )
        for item in controls["items"]
    )
    return compute(states, weighting)


def control_exceptions(controls: Iterable[Control], exceptions: Mapping[str, int]) -> set[str]:
    """Contrôles dont tous les constats sont couverts par une exception."""
    return {
        c.rule_id
        for c in controls
        if ControlState(
            c.rule_id, c.severity, c.status, c.findings, exceptions.get(c.rule_id, 0)
        ).is_exception
    }


def latest_scores(
    session: Session, project_ids: Sequence[int], today: date, weighting: Mapping[Severity, int]
) -> dict[int, int | None]:
    """Score de la dernière analyse de la dernière configuration de chaque projet."""
    newest = (
        select(ConfigImportRow.project_id, func.max(ConfigImportRow.id).label("import_id"))
        .where(
            ConfigImportRow.project_id.in_(project_ids),
            ConfigImportRow.status == "succeeded",
            ConfigImportRow.base_id.is_(None),
        )
        .group_by(ConfigImportRow.project_id)
        .subquery()
    )
    latest = (
        select(newest.c.project_id, func.max(AuditRunRow.id).label("run_id"))
        .join(AuditRunRow, AuditRunRow.import_id == newest.c.import_id)
        .where(AuditRunRow.status == "succeeded", AuditRunRow.controls.is_not(None))
        .group_by(newest.c.project_id)
        .subquery()
    )
    runs = session.execute(
        select(latest.c.project_id, AuditRunRow.id, AuditRunRow.controls).join(
            AuditRunRow, AuditRunRow.id == latest.c.run_id
        )
    ).all()
    counted = excepted(session, [run_id for _, run_id, _ in runs], today)
    found: dict[int, int | None] = {}
    for project_id, run_id, controls in runs:
        by_rule = {rule: n for (run, rule), n in counted.items() if run == run_id}
        found[project_id] = score(controls or {"items": []}, by_rule, weighting).value
    return found
