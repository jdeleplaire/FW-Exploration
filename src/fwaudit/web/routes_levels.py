"""Onglet Arborescence : device groups, piles et templates, pare-feu, et leurs scores.

Chaque score vient de la dernière analyse de la configuration ; sans analyse, l'onglet montre la
seule arborescence.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, Response

from fwaudit.audit.levels import FirewallScore, LevelScore, LevelScores, level_name
from fwaudit.audit_runs.findings import scope_key, weights
from fwaudit.audit_runs.service import AuditRunService
from fwaudit.imports.service import ImportService, Place
from fwaudit.model.base import OriginLevel
from fwaudit.model.scope import ConfigScope, ScopeRef
from fwaudit.web.deps import Ctx, Web

router = APIRouter()


@dataclass(frozen=True, slots=True)
class LevelLine:
    """Ligne d'un niveau.

    Attributes:
        scope: niveau.
        key: niveau dans une URL.
        name: libellé.
        depth: nombre de device groups parents.
        inherits: libellés des niveaux hérités, du plus proche au plus lointain.
        firewalls: nombre de pare-feu concernés.
        score: scores de la dernière analyse.
    """

    scope: ConfigScope
    key: str
    name: str
    depth: int
    inherits: tuple[str, ...]
    firewalls: int
    score: LevelScore | None


@dataclass(frozen=True, slots=True)
class FirewallLine:
    """Ligne d'un équipement.

    Attributes:
        id: identifiant, dans une URL.
        name: nom.
        contexts: vsys, avec le niveau auquel chacun est rattaché.
        score: score de la dernière analyse.
    """

    id: str
    name: str
    contexts: tuple[str, ...]
    score: FirewallScore | None


def _lines(
    scopes: Iterable[ConfigScope],
    devices: Mapping[str, str],
    scores: Mapping[ScopeRef, LevelScore],
) -> list[LevelLine]:
    """Lignes des niveaux ; ``devices`` associe chaque contexte à son équipement."""
    return [
        LevelLine(
            scope,
            scope_key(scope.ref),
            level_name(scope.ref),
            sum(ref.level is OriginLevel.DEVICE_GROUP for ref in scope.inherits),
            tuple(level_name(ref) for ref in scope.inherits),
            len({devices.get(context, context) for context in scope.contexts}),
            scores.get(scope.ref),
        )
        for scope in scopes
    ]


def _firewalls(
    scopes: Iterable[ConfigScope], places: Iterable[Place], scores: LevelScores | None
) -> list[FirewallLine]:
    """Lignes des équipements, console comprise."""
    attached: dict[str, list[str]] = defaultdict(list)
    for scope in scopes:
        for context in scope.assigned:
            attached[context].append(level_name(scope.ref))
    found = {f.firewall.id: f for f in scores.firewalls} if scores is not None else {}
    grouped: dict[str, list[Place]] = defaultdict(list)
    for place in places:
        grouped[place.device_id].append(place)
    return [
        FirewallLine(
            ident,
            members[0].device,
            tuple(
                f"{p.context} : {', '.join(attached[p.context_id]) or 'aucun niveau'}"
                for p in members
            ),
            found.get(ident),
        )
        for ident, members in grouped.items()
    ]


def _view(web: Web, ctx: Ctx, import_id: int) -> dict[str, Any]:
    """Arborescence d'une configuration et scores de sa dernière analyse."""
    imports = ImportService(web.db, web.state.clock, ctx)
    audits = AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)
    row = imports.get(import_id)
    scopes = imports.scopes(row)
    run = audits.latest(row.id)
    scores = audits.levels(run, weights(web.state.settings)) if run is not None else None
    places = imports.places(row) if scopes else []
    lines = _lines(
        scopes,
        {p.context_id: p.device_id for p in places},
        {level.scope.ref: level for level in scores.levels} if scores is not None else {},
    )
    policy = {OriginLevel.SHARED, OriginLevel.DEVICE_GROUP}
    return {
        "row": row,
        "run": run if scores is not None else None,
        "stale": run is not None and run.revision != row.revision,
        "scores": scores,
        "tables": [
            ("groups", [line for line in lines if line.scope.ref.level in policy]),
            ("templates", [line for line in lines if line.scope.ref.level not in policy]),
        ],
        "firewalls": _firewalls(scopes, places, scores),
    }


@router.get("/imports/{import_id}/levels", response_class=HTMLResponse)
def levels(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Arborescence Panorama d'une configuration, et score de chaque niveau."""
    return web.render("audits/levels.html", ctx=ctx, active="levels", **_view(web, ctx, import_id))
