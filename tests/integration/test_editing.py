"""Copie de travail : original intact, modifications, annulation, analyse et commandes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.audit.rules import Fix
from fwaudit.audit_runs.findings import fixable
from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthContext
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.db.models import (
    AuditEventRow,
    ConfigImportRow,
    ElementRow,
    Project,
    ReferenceRow,
    RuleEditRow,
)
from fwaudit.editing.document import current_document
from fwaudit.editing.service import STALE, Where, WorkingCopyService
from fwaudit.explore.query import Criteria, Explorer
from fwaudit.explore.views import VIEWS
from fwaudit.imports.service import ImportService
from fwaudit.model import from_json
from fwaudit.model.document import integrity_problems
from fwaudit.model.draft import RuleDraft
from fwaudit.model.policy import SecurityRule
from fwaudit.parsers.paloalto.naming import resolve

from ..unit.renderers.test_paloalto_commands import check
from .test_audits import World
from .test_findings import analysed, finding_of
from .test_imports import _work

pytestmark = pytest.mark.integration
SYNTHETIC = Path("tests/fixtures/synthetic")
MULTI = SYNTHETIC / "parsers/paloalto/multi_vsys.xml"
PANORAMA = SYNTHETIC / "parsers/panorama/panorama.xml"
MERGED = SYNTHETIC / "parsers/paloalto/merged/merged.xml"
CASES = SYNTHETIC / "audit/audit_cases.xml"
RULES_VIEW = next(v for v in VIEWS if v.key == "rules")


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def world(
    db: Session, clock: FixedClock, box: SecretBox, settings: Settings, projects: dict[str, Project]
) -> World:
    return World(db, clock, box, settings, projects)


def load(world: World, ctx: AuthContext, path: Path) -> ConfigImportRow:
    """Importe et analyse un fichier."""
    row = ImportService(world.db, world.clock, ctx).create(
        world.projects["a"].id, path.name, path.read_bytes(), world.box
    )
    world.db.commit()
    _work(world.settings)
    world.db.refresh(row)
    assert row.status == "succeeded", row.error
    return row


class Desk:
    """Copie de travail d'un fichier, ouverte par un auditeur."""

    def __init__(self, world: World, path: Path) -> None:
        self.world = world
        self.db = world.db
        self.ctx = world.user("auditeur", Role.AUDITOR)
        self.base = load(world, self.ctx, path)
        self.original = self.snapshot(self.base.id)
        self.svc = WorkingCopyService(world.db, world.clock, self.ctx)
        self.copy = self.svc.open(self.base.id)
        self.db.commit()

    def snapshot(self, import_id: int) -> tuple[list[Any], set[Any]]:
        """Contenu de l'index, sans les identifiants de ligne."""
        rows = self.db.execute(
            select(
                ElementRow.context_id,
                ElementRow.seq,
                ElementRow.element_id,
                ElementRow.kind,
                ElementRow.search,
                ElementRow.data,
            )
            .where(ElementRow.import_id == import_id)
            .order_by(ElementRow.seq)
        ).all()
        references = self.db.execute(
            select(ReferenceRow.source_id, ReferenceRow.target_id, ReferenceRow.kind).where(
                ReferenceRow.import_id == import_id
            )
        ).all()
        return [tuple(r) for r in rows], {tuple(r) for r in references}

    def rule(self, name: str, context: str | None = None) -> ElementRow:
        """Règle de la copie, par son nom."""
        stmt = select(ElementRow).where(
            ElementRow.import_id == self.copy.id, ElementRow.kind == "rule", ElementRow.name == name
        )
        if context is not None:
            stmt = stmt.where(ElementRow.context == context)
        found = self.db.scalars(stmt.order_by(ElementRow.seq)).first()
        assert found is not None, name
        return found

    def draft(self, name: str) -> RuleDraft:
        return self.svc.draft(self.copy, self.rule(name))

    def change(self, name: str, /, **fields: Any) -> None:
        """Modifie une règle."""
        draft = self.draft(name).model_copy(update=fields)
        self.svc.update(self.copy.id, self.rule(name).element_id, draft, self.copy.revision)
        self.verify()

    def verify(self) -> None:
        """Invariants : original intact, document valide, index et commandes fidèles."""
        assert self.snapshot(self.base.id) == self.original
        document = current_document(self.db, self.copy)
        nir = from_json(json.dumps(document))
        assert integrity_problems(nir) == []
        for context in nir.contexts():
            listed = [r.id for rb in context.rulebases for r in rb.rules]
            stmt = (
                select(ElementRow.element_id)
                .where(
                    ElementRow.import_id == self.copy.id,
                    ElementRow.kind == "rule",
                    ElementRow.context_id == context.id,
                )
                .order_by(ElementRow.seq)
            )
            assert list(self.db.scalars(stmt)) == listed
        for item in self.svc.diff(self.copy):
            check(item.old, item.new)
            check(item.new, item.old)
            for change in item.changes:
                if change.after is not None:
                    row = self.svc._store(self.copy).element(self.copy.id, change.element_id)
                    assert row is not None and self.svc.draft(self.copy, row) == change.after

    def undo_all(self) -> None:
        """Annule tout : la copie redevient l'original."""
        while self.svc._store(self.copy).edits():
            self.svc.undo(self.copy.id, self.copy.revision)
            self.verify()
        assert self.svc.diff(self.copy) == []
        rows, references = self.snapshot(self.copy.id)
        ids = {r[2] for r in self.original[0]}
        kept = [(r[0], *r[2:]) for r in rows if r[2] in ids]
        assert kept == [(r[0], *r[2:]) for r in self.original[0]]
        assert references == self.original[1]

    def order(self, context: str) -> list[str]:
        page = Explorer(self.db, self.copy.id).page(RULES_VIEW, Criteria())
        return [r.name for r in page.rows if r.context == context and r.stage != "default"]

    def commands(self, *, rollback: bool = False) -> list[str]:
        return [str(line) for line in self.svc.commands(self.copy.id, rollback=rollback)]


def names_of(desk: Desk) -> list[str]:
    stmt = select(ElementRow.name).where(
        ElementRow.import_id == desk.copy.id,
        ElementRow.kind == "rule",
        ElementRow.stage == "main",
    )
    return list(desk.db.scalars(stmt.order_by(ElementRow.seq)))


@pytest.mark.parametrize("path", [MULTI, MERGED, CASES, PANORAMA], ids=lambda p: p.stem)
def test_every_rule_can_be_read_by_names_and_saved_back(world: World, path: Path) -> None:
    desk = Desk(world, path)
    store = desk.svc._store(desk.copy)
    rows = desk.db.scalars(
        select(ElementRow).where(ElementRow.import_id == desk.copy.id, ElementRow.kind == "rule")
    ).all()
    edited, every = 0, frozenset(RuleDraft.model_fields)
    for row in rows:
        if desk.svc.refusal(desk.copy, row) is not None:
            continue
        # Chaque champ passe par les noms puis revient aux mêmes identifiants.
        draft = desk.svc.draft(desk.copy, row)
        before = dict(row.data)
        ref = desk.svc._ref(store, row)
        for member in store.exemplars(ref):
            source = store.element(store.base_id, member.element_id)
            assert source is not None
            known = store._known(member, draft, every)
            rule = SecurityRule.model_validate(source.data)
            again = resolve(rule, draft, known, every).rule
            # Modifier un critère remet le compteur à zéro : le reste est identique.
            expected = rule.model_copy(update={"hits": None})
            assert again.model_dump(mode="json") == expected.model_dump(mode="json")
        assert row.data == before
        edited += 1
    assert edited


def test_copy_is_unique_and_hidden_from_lists(world: World) -> None:
    desk = Desk(world, MULTI)
    assert desk.svc.open(desk.base.id) is desk.copy and desk.svc.open(desk.copy.id) is desk.copy
    assert desk.svc.of(desk.base) is desk.copy
    desk.verify()
    imports = ImportService(world.db, world.clock, desk.ctx)
    assert [r.id for r in imports.list_visible(limit=10)] == [desk.base.id]
    latest = imports.latest_ready(world.projects["a"].id)
    assert latest is not None and latest.id == desk.base.id
    assert desk.copy.original == b"" and desk.copy.document is None
    with pytest.raises(ValidationError, match="exporter plutôt les commandes"):
        imports.export_native(desk.copy.id)
    assert json.loads(imports.export_nir(desk.copy.id).content) == json.loads(
        imports.export_nir(desk.base.id).content
    )
    imports.delete(desk.base.id)
    world.db.commit()
    assert world.db.scalar(select(ConfigImportRow.id)) is None


def test_modify_create_move_delete_undo(world: World) -> None:
    desk = Desk(world, MULTI)
    context = desk.rule(names_of(desk)[0]).context
    first, second, *_ = desk.order(context)
    draft = desk.draft(first)
    desk.change(
        first,
        name="renommee",
        sources=("192.0.2.77", *(s for s in draft.sources if s != "any")),
        applications=("ssl", "app-du-catalogue"),
        users=("example\\alice",),
        url_categories=("categorie-perso",),
        action="reset-server",
        enabled=not draft.enabled,
        comment="Nouvelle description",
        tags=("revue",),
    )
    renamed = desk.rule("renommee")
    assert renamed.data["hits"] is None and renamed.data["action"] == "reject"
    # L'adresse saisie est un élément de la copie : trouvée par la recherche.
    found = Explorer(desk.db, desk.copy.id).page(RULES_VIEW, Criteria(search="192.0.2.77"))
    assert "renommee" in [r.name for r in found.rows]

    new = RuleDraft(name="nouvelle", action="deny", source_zones=draft.source_zones)
    created = desk.svc.create(
        desk.copy.id, desk.rule(second).element_id, Where.BEFORE, new, desk.copy.revision
    )
    desk.verify()
    assert desk.order(context)[:3] == ["renommee", "nouvelle", second]
    desk.svc.move(desk.copy.id, created, Where.TOP, "", desk.copy.revision)
    desk.verify()
    assert desk.order(context)[0] == "nouvelle"
    desk.svc.move(desk.copy.id, created, Where.BOTTOM, "", desk.copy.revision)
    desk.verify()
    assert desk.order(context)[-1] == "nouvelle"
    desk.svc.move(desk.copy.id, created, Where.AFTER, "renommee", desk.copy.revision)
    desk.verify()
    desk.change("nouvelle", name="nouvelle 2", log_start=True)
    desk.svc.delete(desk.copy.id, created, desk.copy.revision)
    desk.verify()
    assert "nouvelle 2" not in desk.order(context)
    # Le nom libéré peut resservir ; l'annulation rétablit chaque étape.
    desk.svc.create(desk.copy.id, renamed.element_id, Where.AFTER, new, desk.copy.revision)
    desk.verify()
    lines = desk.commands()
    assert any("rename" in line and line.endswith("to renommee") for line in lines)
    assert lines[1].startswith(f"vsys {context} ") or " vsys " in lines[1]
    desk.undo_all()
    assert desk.commands() == []
    history = desk.svc.history(desk.copy)
    assert len(history) == 8 and all(e.undone_at for e in history)
    with pytest.raises(ValidationError, match="Aucune modification"):
        desk.svc.undo(desk.copy.id, desk.copy.revision)


def test_deleted_rule_disappears_everywhere(world: World) -> None:
    desk = Desk(world, CASES)
    rule = desk.rule(names_of(desk)[0])
    name, ident = rule.name, rule.element_id
    desk.svc.delete(desk.copy.id, ident, desk.copy.revision)
    desk.verify()
    explorer = Explorer(desk.db, desk.copy.id)
    assert explorer.element(ident) is None
    assert name not in [r.name for r in explorer.page(RULES_VIEW, Criteria()).rows]
    assert name in desk.commands()[1] and "delete" in desk.commands()[1]
    with pytest.raises(NotFoundError):
        desk.svc.delete(desk.copy.id, ident)
    desk.undo_all()
    assert explorer.element(ident) is not None


def test_input_is_checked(world: World) -> None:
    desk = Desk(world, MULTI)
    context = desk.rule(names_of(desk)[0]).context
    first, second = desk.order(context)[:2]
    revision = desk.copy.revision
    refused: list[tuple[dict[str, Any], str]] = [
        ({"name": "accentué"}, "Nom de règle"),
        ({"name": "x" * 64}, "Nom de règle"),
        ({"name": "fin "}, "Nom de règle"),
        ({"name": second}, "déjà celui"),
        ({"action": "teleport"}, "Action inconnue"),
        ({"source_zones": ("zone-absente",)}, "Introuvable.*zone-absente"),
        ({"sources": ("objet-absent",)}, "Introuvable.*objet-absent"),
        ({"services": ("service-absent",)}, "Introuvable"),
        ({"schedule": "jamais"}, "Introuvable.*plage horaire"),
        ({"log_profile": "absent"}, "Introuvable.*profil de log"),
        ({"profiles": ("virus/absent",)}, "Introuvable.*profil"),
        ({"profiles": ("virus",)}, "type/nom"),
        ({"profiles": ("inconnu/x",)}, "type/nom"),
        ({"profiles": ("virus/default", "group/x")}, "un profil par type"),
        ({"sources": ("any", "192.0.2.1")}, "emploient seuls"),
        ({"sources": ("192.0.2.1", "192.0.2.1")}, "en double"),
        ({"sources": tuple(f"o{i}" for i in range(1001))}, "1000 valeurs"),
        ({"sources": ('a"b',)}, "caractère refusé"),
        ({"comment": "deux\nlignes"}, "caractère refusé"),
        ({"comment": "x" * 1025}, "1024 caractères"),
        ({"sources": ("any",), "negate_source": True}, "Négation"),
    ]
    for fields, message in refused:
        draft = desk.draft(first).model_copy(update=fields)
        with pytest.raises(ValidationError, match=message):
            desk.svc.update(desk.copy.id, desk.rule(first).element_id, draft, revision)
        desk.db.rollback()
    assert desk.svc.history(desk.copy) == [] and desk.copy.revision == revision
    # Sans changement : aucune modification enregistrée.
    desk.change(first)
    assert desk.copy.revision == revision
    desk.change(first, comment="ok")
    with pytest.raises(ValidationError, match="a changé"):
        desk.svc.update(desk.copy.id, desk.rule(first).element_id, desk.draft(first), revision)
    assert "changé" in STALE


def test_names_released_by_a_rename_stay_reserved(world: World) -> None:
    """Une règle renommée garde son nom d'origine : les deux sens restent applicables."""
    desk = Desk(world, MULTI)
    context = desk.rule(names_of(desk)[0]).context
    first, second = desk.order(context)[:2]
    desk.change(first, name="ailleurs")
    desk.db.commit()
    with pytest.raises(ValidationError, match="déjà celui"):
        desk.change(second, name=first)
    desk.db.rollback()
    desk.svc.delete(desk.copy.id, desk.rule("ailleurs").element_id)
    desk.change(second, name=first)
    desk.undo_all()


def test_moves_are_bounded_to_the_rulebase(world: World) -> None:
    desk = Desk(world, MULTI)
    context = desk.rule(names_of(desk)[0]).context
    order = desk.order(context)
    ident = desk.rule(order[0]).element_id
    for where, target in ((Where.AFTER, "absente"), (Where.BEFORE, order[0])):
        with pytest.raises(ValidationError, match="n'est pas une autre règle"):
            desk.svc.move(desk.copy.id, ident, where, target, desk.copy.revision)
        desk.db.rollback()
    with pytest.raises(ValidationError, match="déjà à cette place"):
        desk.svc.move(desk.copy.id, ident, Where.TOP, "", desk.copy.revision)
    desk.db.rollback()
    desk.svc.move(desk.copy.id, ident, Where.BEFORE, order[-1], desk.copy.revision)
    desk.verify()
    assert desk.order(context) == [*order[1:-1], order[0], order[-1]]
    desk.undo_all()


def test_panorama_rule_changes_in_every_firewall(world: World) -> None:
    desk = Desk(world, PANORAMA)
    shared = desk.rule("shared-bloque")
    assert desk.svc.exemplars(desk.copy, shared) > 1
    desk.change("shared-bloque", sources=("hote-bloque", "198.51.100.9"), log_start=True)
    twins = desk.db.scalars(
        select(ElementRow).where(
            ElementRow.import_id == desk.copy.id, ElementRow.name == "shared-bloque"
        )
    ).all()
    assert len(twins) > 1 and all(t.data["log"]["at_start"] for t in twins)
    commands = desk.commands()
    assert commands[0] == "# pré-règles partagées"
    assert "set shared pre-rulebase security rules shared-bloque source 198.51.100.9" in commands

    new = RuleDraft(name="nouvelle", action="deny")
    anchor = desk.rule("region-web").element_id
    desk.svc.create(desk.copy.id, anchor, Where.BEFORE, new, desk.copy.revision)
    desk.verify()
    created = [
        r.context_id
        for r in desk.db.scalars(
            select(ElementRow).where(
                ElementRow.import_id == desk.copy.id, ElementRow.name == "nouvelle"
            )
        )
    ]
    assert len(created) == len(set(created)) > 1
    prefix = "device-group region pre-rulebase security rules"
    assert f"move {prefix} nouvelle top" in desk.commands()
    desk.change("region-dns", name="region-dns-2")
    post = "device-group region post-rulebase security rules"
    assert f"rename {post} region-dns to region-dns-2" in desk.commands()
    assert f"rename {post} region-dns-2 to region-dns" in desk.commands(rollback=True)
    # Une règle ciblée n'est pas supprimée : le retour arrière perdrait sa cible.
    with pytest.raises(ValidationError, match="ciblage"):
        desk.svc.delete(desk.copy.id, desk.rule("site-a-sauf-0002").element_id)
    desk.change("site-a-sauf-0002", enabled=False)
    desk.undo_all()


def test_rule_managed_by_panorama_is_read_only_on_a_firewall(world: World) -> None:
    desk = Desk(world, MERGED)
    rows = desk.db.scalars(
        select(ElementRow).where(ElementRow.import_id == desk.copy.id, ElementRow.kind == "rule")
    ).all()
    pushed = [r for r in rows if (r.data["origin"] or {}).get("pushed") and r.stage != "default"]
    default = [r for r in rows if r.stage == "default"]
    assert pushed and default
    for row, message in ((pushed[0], "sur Panorama"), (default[0], "par défaut")):
        with pytest.raises(ValidationError, match=message):
            desk.svc.delete(desk.copy.id, row.element_id)
    other = desk.db.scalars(
        select(ElementRow).where(ElementRow.import_id == desk.copy.id, ElementRow.kind != "rule")
    ).first()
    assert other is not None and desk.svc.refusal(desk.copy, other) is not None
    with pytest.raises(NotFoundError):
        desk.svc.delete(desk.copy.id, other.element_id)
    desk.verify()


def test_uninterpreted_rule_is_not_deleted(world: World, tmp_path: Path) -> None:
    source = (SYNTHETIC / "parsers/paloalto/single_vsys.xml").read_text(encoding="utf-8")
    option = "<option><disable-server-response-inspection>yes</disable-server-response-inspection>"
    path = tmp_path / "options.xml"
    path.write_text(
        source.replace(
            "<action>deny</action>",
            f"{option}</option><critere-futur>x</critere-futur><action>deny</action>",
        ),
        encoding="utf-8",
    )
    desk = Desk(world, path)
    rule = desk.rule("zone-fantome")
    with pytest.raises(ValidationError, match="non interprétés"):
        desk.svc.delete(desk.copy.id, rule.element_id)
    desk.db.rollback()
    desk.change("zone-fantome", enabled=False)
    desk.undo_all()


def test_analysis_and_fixes_apply_to_the_copy(world: World) -> None:
    desk = Desk(world, CASES)
    svc = world.service(desk.ctx)
    run = analysed(world, svc, desk.base.id)
    today = world.clock.now().date()
    targets = fixable(world.db, run, "ANSSI-FLT-006", today)
    assert targets
    assert desk.svc.fix(desk.copy.id, targets, Fix.DELETE, "ANSSI-FLT-006") == len(targets)
    desk.verify()
    logs = fixable(world.db, run, "PAN-BP-005", today)
    assert desk.svc.fix(desk.copy.id, logs, Fix.LOG_END, "PAN-BP-005") >= 1
    desk.verify()
    desk.db.commit()
    with pytest.raises(ValidationError, match="Aucune règle à corriger"):
        desk.svc.fix(desk.copy.id, [*logs, *targets], Fix.LOG_END, "PAN-BP-005")
    desk.db.rollback()
    hidden = fixable(world.db, run, "ANSSI-FLT-009", today)
    desk.svc.fix(desk.copy.id, hidden, Fix.DISABLE, "ANSSI-FLT-009")
    desk.verify()

    after = analysed(world, svc, desk.copy.id)
    assert after.revision == desk.copy.revision == 3
    assert fixable(world.db, after, "PAN-BP-005", today) == []
    assert fixable(world.db, after, "ANSSI-FLT-009", today) == []
    # Un même constat garde son identité : suivi et exceptions valent pour la copie.
    kept = finding_of(svc, run, "ANSSI-FLT-001").row.element_id
    assert finding_of(svc, after, "ANSSI-FLT-001").row.element_id == kept
    # Un correctif groupé s'annule d'un bloc.
    desk.svc.undo(desk.copy.id, desk.copy.revision)
    desk.svc.undo(desk.copy.id, desk.copy.revision)
    desk.svc.undo(desk.copy.id, desk.copy.revision)
    desk.undo_all()


def test_roles_and_projects(world: World) -> None:
    desk = Desk(world, MULTI)
    rule = desk.rule(names_of(desk)[0]).element_id
    reader = WorkingCopyService(world.db, world.clock, world.user("lecteur", Role.READER))
    stranger = WorkingCopyService(
        world.db, world.clock, world.user("etranger", Role.AUDITOR, project="b")
    )
    assert reader.copy(desk.copy.id) is desk.copy and not reader.can_edit(desk.copy)
    for service, error in ((reader, PermissionDeniedError), (stranger, NotFoundError)):
        for attempt in (
            lambda s: s.open(desk.base.id),
            lambda s: s.update(desk.copy.id, rule, RuleDraft(name="x", action="deny")),
            lambda s: s.delete(desk.copy.id, rule),
            lambda s: s.undo(desk.copy.id, 0),
            lambda s: s.fix(desk.copy.id, [rule], Fix.DISABLE, "X"),
            lambda s: s.commands(desk.copy.id),
        ):
            with pytest.raises(error):
                attempt(service)
    with pytest.raises(NotFoundError):
        desk.svc.copy(desk.base.id)


def test_journal_holds_no_rule_content(world: World) -> None:
    desk = Desk(world, MULTI)
    name = names_of(desk)[0]
    desk.change(name, comment="contenu confidentiel")
    text = desk.svc.export_commands(desk.copy.id, rollback=False)
    assert text.startswith("# À RELIRE AVANT APPLICATION") and "save config to" in text
    assert "contenu confidentiel" in text
    desk.undo_all()
    assert "Aucune différence" in desk.svc.export_commands(desk.copy.id, rollback=True)
    events = [
        e for e in world.db.scalars(select(AuditEventRow)) if e.action.startswith("config.copy.")
    ]
    assert {e.action for e in events} == {
        "config.copy.created",
        "config.copy.rule_updated",
        "config.copy.undone",
        "config.copy.commands_exported",
    }
    assert "confidentiel" not in json.dumps([e.details for e in events])


def test_older_imports(world: World) -> None:
    """Import antérieur aux copies : contexte retrouvé ; antérieur à l'index : à refaire."""
    ctx = world.user("auditeur", Role.AUDITOR)
    base = load(world, ctx, MULTI)
    world.db.execute(
        update(ElementRow).where(ElementRow.import_id == base.id).values(context_id=None)
    )
    svc = WorkingCopyService(world.db, world.clock, ctx)
    copy = svc.open(base.id)
    missing = select(ElementRow.id).where(ElementRow.context_id.is_(None))
    assert world.db.scalars(missing).all() == []
    world.db.delete(copy)
    world.db.flush()
    world.db.query(ElementRow).delete()
    with pytest.raises(ValidationError, match="réimporter"):
        svc.open(base.id)
    base.status = "failed"
    with pytest.raises(ValidationError, match="analysée"):
        svc.open(base.id)
    assert world.db.scalar(select(RuleEditRow.id)) is None


def test_older_panorama_import_is_refused(world: World) -> None:
    """Le ciblage des règles n'y figure pas : une suppression le perdrait sans le dire."""
    ctx = world.user("auditeur", Role.AUDITOR)
    base = load(world, ctx, PANORAMA)
    assert base.document is not None
    meta = {**base.document["meta"], "parser_version": "2.0.0"}
    base.document = {**base.document, "meta": meta}
    with pytest.raises(ValidationError, match="réimporter"):
        WorkingCopyService(world.db, world.clock, ctx).open(base.id)
