"""Copie de travail d'une configuration : ouverture, modifications, annulation, différences.

L'original n'est jamais modifié. Chaque opération vérifie la permission sur le projet et laisse une
trace dans le journal d'audit, sans le contenu des règles.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from fwaudit.audit.rules import Fix
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.clock import Clock
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db import audit_log
from fwaudit.db.models import ConfigImportRow, ElementRow, RuleEditRow
from fwaudit.editing.checks import check_draft
from fwaudit.editing.layers import RULE, Layer, created_id, layer_of, refusal
from fwaudit.editing.store import CopyStore, RuleRef, context_ids, copy_index
from fwaudit.explore.present import mask
from fwaudit.model.base import make_id
from fwaudit.model.draft import RuleDraft
from fwaudit.model.policy import Stage
from fwaudit.renderers.paloalto.commands import (
    CommandWriter,
    Line,
    Scope,
    Side,
    moved,
    readable,
)
from fwaudit.vendors.paloalto import EXT_TARGETED, PANORAMA_PARSER_NAME

HISTORY_MAX: Final = 200
#: Règles corrigées en une fois, au plus.
FIX_MAX: Final = 1000
TOO_OLD: Final = "Configuration importée par une version antérieure : réimporter."
STALE: Final = "La copie a changé depuis l'affichage de cette page : vérifier, puis recommencer."


#: Précautions écrites en tête de chaque fichier de commandes.
ADVICE: Final = (
    "Les lignes qui commencent par « # » sont des notes, à ne pas saisir.",
    "1. Vérifier que la configuration de l'équipement n'a pas changé depuis l'import.",
    "2. En mode configuration, la sauvegarder : save config to <nom-de-fichier>",
    "3. Saisir les commandes en mode configuration, relire la configuration candidate, valider.",
    "Une règle supprimée puis recréée perd son identifiant interne et son historique de logs.",
)


class Where(StrEnum):
    """Place d'une règle créée ou déplacée."""

    BEFORE = "before"
    AFTER = "after"
    TOP = "top"
    BOTTOM = "bottom"


@dataclass(frozen=True, slots=True)
class Change:
    """Différence nette d'une règle entre l'original et la copie.

    Attributes:
        name: nom actuel, ou d'origine si la règle est supprimée.
        kind: ``created``, ``deleted``, ``modified`` ou ``moved``.
        element_id: un exemplaire de la règle.
        before: règle d'origine.
        after: règle de la copie.
        fields: champs modifiés.
        moved: la règle a changé de place.
        exemplars: nombre de contextes qui la portent.
    """

    name: str
    kind: str
    element_id: str
    before: RuleDraft | None
    after: RuleDraft | None
    fields: Sequence[str]
    moved: bool
    exemplars: int


@dataclass(frozen=True, slots=True)
class LayerDiff:
    """Différences d'une base de règles.

    Attributes:
        layer: base.
        context: nom du vsys, pour un pare-feu.
        old: état d'origine.
        new: état de la copie.
        changes: règles qui diffèrent.
    """

    layer: Layer
    context: str
    old: Side
    new: Side
    changes: Sequence[Change]


class WorkingCopyService:
    """Opérations sur les copies de travail, pour un utilisateur donné.

    Args:
        session: session de base de la requête.
        clock: horloge.
        ctx: contexte d'authentification.
    """

    def __init__(self, session: Session, clock: Clock, ctx: AuthContext) -> None:
        """Mémorise la session, l'horloge et l'utilisateur."""
        self._db = session
        self._clock = clock
        self._ctx = ctx

    # --- Accès --------------------------------------------------------------------------------

    def _visible(self, import_id: int, permission: Permission) -> ConfigImportRow:
        row = self._db.get(ConfigImportRow, import_id)
        if row is None or not self._ctx.can(Permission.CONFIG_VIEW, row.project_id):
            raise NotFoundError(f"import:{import_id}")
        self._ctx.require(permission, row.project_id)
        return row

    def copy(
        self, import_id: int, permission: Permission = Permission.CONFIG_VIEW
    ) -> ConfigImportRow:
        """Copie de travail visible.

        Raises:
            NotFoundError: import invisible, ou qui n'est pas une copie.
            PermissionDeniedError: permission absente.
        """
        row = self._visible(import_id, permission)
        if row.base_id is None:
            raise NotFoundError(f"copy:{import_id}")
        return row

    def of(self, base: ConfigImportRow) -> ConfigImportRow | None:
        """Copie de travail d'un import déjà autorisé."""
        return self._db.scalar(select(ConfigImportRow).where(ConfigImportRow.base_id == base.id))

    def can_edit(self, row: ConfigImportRow) -> bool:
        """Vrai si l'utilisateur peut modifier la politique de ce projet."""
        return self._ctx.can(Permission.CONFIG_EDIT, row.project_id)

    def open(self, import_id: int) -> ConfigImportRow:
        """Copie de travail d'un import, créée au besoin. Une copie donnée est rendue telle quelle.

        Raises:
            NotFoundError: import invisible.
            PermissionDeniedError: modification non autorisée.
            ValidationError: import non analysé ou trop ancien.
        """
        base = self._visible(import_id, Permission.CONFIG_EDIT)
        if base.base_id is not None:
            return base
        found = self.of(base)
        if found is not None:
            return found
        if base.status != "succeeded" or base.document is None:
            raise ValidationError("Seule une configuration analysée peut être modifiée.")
        meta = base.document["meta"]
        if meta["parser"] == PANORAMA_PARSER_NAME and _version(meta["parser_version"]) < (2, 1):
            # Le ciblage des règles n'était pas retenu : une suppression le perdrait.
            raise ValidationError(TOO_OLD)
        self._place_elements(base, base.document)
        now = self._clock.now()
        row = ConfigImportRow(
            project=base.project,
            base_id=base.id,
            uploaded_by=self._ctx.user_id,
            filename=base.filename,
            sha256=base.sha256,
            size=base.size,
            original=b"",
            status="succeeded",
            # Format lu, et non enveloppe : une archive contient l'un ou l'autre.
            parser=base.document["meta"]["parser"],
            parser_version=base.parser_version,
            vendor=base.vendor,
            created_at=now,
            updated_at=now,
        )
        self._db.add(row)
        self._db.flush()
        copy_index(self._db, base.id, row.id)
        self._audit("config.copy.created", row, {"base": base.id})
        return row

    def _place_elements(self, base: ConfigImportRow, document: dict[str, Any]) -> None:
        """Renseigne le contexte des éléments d'un import antérieur aux copies de travail."""
        mine = ElementRow.import_id == base.id
        if self._db.scalar(select(func.count()).select_from(ElementRow).where(mine)) == 0:
            raise ValidationError(TOO_OLD)
        missing = select(ElementRow.element_id, ElementRow.id).where(
            mine, ElementRow.context_id.is_(None)
        )
        rows = {element_id: row_id for element_id, row_id in self._db.execute(missing)}
        if not rows:
            return
        places = [
            {"id": rows[element_id], "context_id": context_id}
            for context_id, ids in context_ids(document)
            for element_id in ids
            if element_id in rows
        ]
        self._db.execute(update(ElementRow), places)
        self._db.expire_all()

    def _store(self, row: ConfigImportRow) -> CopyStore:
        return CopyStore(self._db, row, managed=row.parser == PANORAMA_PARSER_NAME)

    def _editable(self, copy_id: int, revision: int | None) -> CopyStore:
        """Copie modifiable, dans l'état que l'utilisateur a vu."""
        row = self.copy(copy_id, Permission.CONFIG_EDIT)
        if revision is not None and revision != row.revision:
            raise ValidationError(STALE)
        return self._store(row)

    # --- Règles -------------------------------------------------------------------------------

    def refusal(self, row: ConfigImportRow, element: ElementRow) -> str | None:
        """Raison pour laquelle une règle n'est pas modifiable, ou ``None``."""
        if element.kind != RULE:
            return "Seules les règles de sécurité sont modifiables."
        return refusal(element, managed=row.parser == PANORAMA_PARSER_NAME)

    def draft(self, row: ConfigImportRow, element: ElementRow) -> RuleDraft:
        """Règle affichée, par noms."""
        return self._store(row).describe(element)

    def exemplars(self, row: ConfigImportRow, element: ElementRow) -> int:
        """Nombre de contextes qui portent la règle."""
        store = self._store(row)
        return len(store.exemplars(self._ref(store, element)))

    def _rule(self, store: CopyStore, element_id: str) -> RuleRef:
        """Règle modifiable.

        Raises:
            NotFoundError: règle absente de la copie.
            ValidationError: règle non modifiable.
        """
        element = store.element(store.copy.id, element_id)
        if element is None or element.kind != RULE:
            raise NotFoundError(f"rule:{element_id}")
        reason = refusal(element, managed=store.managed)
        if reason is not None:
            raise ValidationError(reason)
        return self._ref(store, element)

    @staticmethod
    def _ref(store: CopyStore, element: ElementRow) -> RuleRef:
        layer = layer_of(element, managed=store.managed)
        base = store.element(store.base_id, element.element_id)
        if base is not None:
            return RuleRef(layer, layer.key(base.name), base.name)
        for edit in store.edits(layer):
            if created_id(str(element.context_id), edit.rule_key) == element.element_id:
                return RuleRef(layer, edit.rule_key, None)
        raise NotFoundError(f"rule:{element.element_id}")

    def update(
        self, copy_id: int, element_id: str, draft: RuleDraft, revision: int | None = None
    ) -> None:
        """Remplace le contenu d'une règle.

        Raises:
            NotFoundError: copie ou règle invisible.
            PermissionDeniedError: modification non autorisée.
            ValidationError: règle non modifiable, valeur refusée, ou copie modifiée entre-temps.
        """
        store = self._editable(copy_id, revision)
        ref = self._rule(store, element_id)
        if self._apply(store, ref, draft, control=None):
            self._commit(store, "config.copy.rule_updated", draft.name)

    def _apply(
        self, store: CopyStore, ref: RuleRef, draft: RuleDraft | None, *, control: str | None
    ) -> bool:
        """Modifie ou supprime une règle ; faux si rien ne change."""
        before = store.current(ref)
        if before is None:
            raise NotFoundError(ref.key)
        if draft is not None:
            changed = before.differences(draft)
            if not changed:
                return False
            check_draft(draft, before)
            if "name" in changed:
                self._check_name(store, ref, draft.name)
        store.write(ref, draft)
        self._record(
            store,
            ref,
            kind="delete" if draft is None else "update",
            rule_name=before.name if draft is None else draft.name,
            before=before,
            after=draft,
            control=control,
        )
        return True

    def create(
        self, copy_id: int, anchor_id: str, where: Where, draft: RuleDraft, revision: int
    ) -> str:
        """Crée une règle près d'une autre et retourne son identifiant.

        Raises:
            NotFoundError: copie ou règle voisine invisible.
            PermissionDeniedError: modification non autorisée.
            ValidationError: valeur refusée, ou copie modifiée entre-temps.
        """
        store = self._editable(copy_id, revision)
        anchor = self._rule(store, anchor_id)
        # Le numéro distingue deux créations successives du même nom, dont une annulée.
        key = make_id("key", f"copie/{store.copy.id}/{store.copy.revision + 1}", draft.name)
        ref = RuleRef(anchor.layer, key, None)
        check_draft(draft, None)
        self._check_name(store, ref, draft.name)
        place = self._place(store, anchor, where)
        store.write(ref, draft)
        self._record(
            store, ref, kind="create", rule_name=draft.name, after=draft, place=place, control=None
        )
        store.reorder(ref.layer)
        self._commit(store, "config.copy.rule_created", draft.name)
        return store.exemplars(ref)[0].element_id

    def move(self, copy_id: int, element_id: str, where: Where, target: str, revision: int) -> None:
        """Déplace une règle dans sa base, avant ou après la règle nommée ``target``.

        Raises:
            NotFoundError: copie ou règle invisible.
            PermissionDeniedError: modification non autorisée.
            ValidationError: règle cible absente de la même base, ou copie modifiée entre-temps.
        """
        store = self._editable(copy_id, revision)
        ref = self._rule(store, element_id)
        anchor = ref if where in {Where.TOP, Where.BOTTOM} else self._neighbour(store, ref, target)
        place = self._place(store, anchor, where, excluding=ref.key)
        if place is None:
            return
        current = store.current(ref)
        name = current.name if current is not None else ""
        before = store.order(ref.layer)
        self._record(store, ref, kind="move", rule_name=name, place=place, control=None)
        if store.order(ref.layer) == before:
            raise ValidationError("La règle est déjà à cette place.")
        store.reorder(ref.layer)
        self._commit(store, "config.copy.rule_moved", name)

    def _neighbour(self, store: CopyStore, ref: RuleRef, name: str) -> RuleRef:
        """Règle de la même base, par son nom."""
        contexts = {m.context_id for m in store.members(ref.layer)}
        for row in store.rules_named(name, contexts):
            if layer_of(row, managed=store.managed) == ref.layer:
                found = self._ref(store, row)
                if found.key != ref.key:
                    return found
        raise ValidationError(f"« {name} » n'est pas une autre règle de la même base.")

    @staticmethod
    def _place(
        store: CopyStore, anchor: RuleRef, where: Where, excluding: str | None = None
    ) -> tuple[str, bool] | None:
        """Règle voisine et côté ; ``None`` si la base n'a pas d'autre règle."""
        if where in {Where.BEFORE, Where.AFTER}:
            return anchor.key, where is Where.AFTER
        order = [key for key in store.order(anchor.layer) if key != excluding]
        if not order:
            return None
        return (order[0], False) if where is Where.TOP else (order[-1], True)

    def delete(self, copy_id: int, element_id: str, revision: int | None = None) -> None:
        """Supprime une règle.

        Raises:
            NotFoundError: copie ou règle invisible.
            PermissionDeniedError: modification non autorisée.
            ValidationError: règle non modifiable, ou que le retour arrière ne saurait recréer.
        """
        store = self._editable(copy_id, revision)
        ref = self._rule(store, element_id)
        self._check_restorable(store, ref)
        name = store.current(ref)
        self._apply(store, ref, None, control=None)
        self._commit(store, "config.copy.rule_deleted", name.name if name else "")

    def _check_restorable(self, store: CopyStore, ref: RuleRef) -> None:
        """Refuse de supprimer une règle dont une partie n'est pas comprise.

        Le retour arrière la recréerait sans cette partie, donc peut-être plus large.
        """
        if ref.base_name is None:
            return
        row = store.element(store.base_id, store.exemplars(ref)[0].element_id)
        if row is None:  # pragma: no cover - une règle importée existe toujours
            return
        source = row.data.get("source_ref") or {}
        xpath = func.json_extract(ElementRow.data, "$.source_ref.xpath")
        inside = xpath.startswith(f"{source.get('xpath')}/", autoescape=True)
        kept = self._db.scalar(
            select(func.count())
            .select_from(ElementRow)
            .where(
                ElementRow.import_id == store.base_id,
                ElementRow.kind.in_(("unparsed", "section")),
                inside,
            )
        )
        if kept or row.data["unmodeled"] or row.data["vendor_extensions"].get(EXT_TARGETED):
            raise ValidationError(
                "Cette règle porte des réglages non interprétés ou un ciblage de pare-feu, que le "
                "retour arrière ne recréerait pas : la désactiver plutôt que la supprimer."
            )

    def _check_name(self, store: CopyStore, ref: RuleRef, name: str) -> None:
        """Refuse un nom déjà pris, dans la copie ou dans l'original par une règle conservée."""
        own = {m.element_id for m in store.exemplars(ref)}
        contexts = {m.context_id for m in store.exemplars(ref)}
        taken = any(row.element_id not in own for row in store.rules_named(name, contexts))
        key = ref.layer.key(name)
        if not taken and key != ref.key and any(m.key == key for m in store.members(ref.layer)):
            edits = store.edits(ref.layer)
            taken = store.state(RuleRef(ref.layer, key, name), edits) is not None
        if taken:
            raise ValidationError(f"Le nom « {name} » est déjà celui d'une autre règle.")

    # --- Correctifs ---------------------------------------------------------------------------

    def fix(self, copy_id: int, element_ids: Sequence[str], fix: Fix, control: str) -> int:
        """Applique le correctif d'un contrôle à des règles ; retourne le nombre modifié.

        Les règles non modifiables, supprimées ou déjà corrigées sont laissées telles quelles.

        Raises:
            NotFoundError: copie invisible.
            PermissionDeniedError: modification non autorisée.
            ValidationError: aucune règle à corriger.
        """
        store = self._editable(copy_id, None)
        done = 0
        reason = "Aucune règle à corriger : déjà corrigée, supprimée, ou non modifiable."
        for element_id in element_ids[:FIX_MAX]:
            try:
                ref = self._rule(store, element_id)
                if fix is Fix.DELETE:
                    self._check_restorable(store, ref)
                current = store.current(ref)
                done += self._apply(store, ref, fixed(current, fix), control=control)
            except NotFoundError:
                continue
            except ValidationError as exc:
                reason = str(exc)
        if not done:
            raise ValidationError(reason)
        self._commit(store, "config.copy.fixed", control, {"rules": done})
        return done

    # --- Historique ---------------------------------------------------------------------------

    def history(self, row: ConfigImportRow) -> list[RuleEditRow]:
        """Dernières modifications, annulées comprises, de la plus récente à la plus ancienne."""
        return list(
            self._db.scalars(
                select(RuleEditRow)
                .where(RuleEditRow.import_id == row.id)
                .order_by(RuleEditRow.id.desc())
                .limit(HISTORY_MAX)
            )
        )

    def undo(self, copy_id: int, revision: int) -> None:
        """Annule la dernière modification en vigueur.

        Raises:
            NotFoundError: copie invisible.
            PermissionDeniedError: modification non autorisée.
            ValidationError: rien à annuler, ou copie modifiée entre-temps.
        """
        store = self._editable(copy_id, revision)
        edits = store.edits()
        if not edits:
            raise ValidationError("Aucune modification à annuler.")
        batch = [e for e in edits if e.batch == edits[-1].batch]
        store.undo(batch, self._clock.now(), self._ctx.user_id)
        remaining: dict[Layer, list[RuleEditRow]] = {}
        for edit in reversed(batch):
            ref = RuleRef.of(edit)
            if edit.kind != "move":
                if ref.layer not in remaining:
                    remaining[ref.layer] = store.edits(ref.layer)
                store.write(ref, store.state(ref, remaining[ref.layer]), check=False)
        # Une règle créée puis supprimée, rétablie ici, doit retrouver sa place.
        for layer in {RuleRef.of(e).layer for e in batch}:
            store.reorder(layer)
        self._commit(store, "config.copy.undone", batch[-1].rule_name, {"edits": len(batch)})

    def _record(  # noqa: PLR0913 - une ligne d'historique, champs nommés
        self,
        store: CopyStore,
        ref: RuleRef,
        *,
        kind: str,
        rule_name: str,
        control: str | None,
        before: RuleDraft | None = None,
        after: RuleDraft | None = None,
        place: tuple[str, bool] | None = None,
    ) -> None:
        """Ajoute une modification à l'historique."""
        anchor, side = place if place is not None else (None, None)
        store.record(
            RuleEditRow(
                import_id=store.copy.id,
                batch=store.copy.revision + 1,
                kind=kind,
                layer=ref.layer.dump(),
                rule_key=ref.key,
                base_name=ref.base_name,
                rule_name=rule_name,
                before=before.model_dump(mode="json") if before else None,
                after=after.model_dump(mode="json") if after else None,
                anchor_key=anchor,
                anchor_after=side,
                control=control,
                user_id=self._ctx.user_id,
                created_at=self._clock.now(),
            )
        )

    def _commit(
        self, store: CopyStore, action: str, name: str, details: dict[str, Any] | None = None
    ) -> None:
        """Passe la copie à l'état suivant et journalise."""
        store.copy.revision += 1
        store.copy.updated_at = self._clock.now()
        self._db.flush()
        self._audit(action, store.copy, {"rule": mask(name)[:128], **(details or {})})

    # --- Différences et commandes -------------------------------------------------------------

    def diff(self, row: ConfigImportRow) -> list[LayerDiff]:
        """Différences nettes entre l'original et la copie, par base de règles."""
        store = self._store(row)
        edits = store.edits()
        layers = dict.fromkeys(Layer(**e.layer) for e in edits)
        found = [
            self._layer_diff(store, layer, [e for e in edits if e.layer == layer.dump()])
            for layer in layers
        ]
        return [d for d in found if d.changes]

    def _layer_diff(
        self, store: CopyStore, layer: Layer, edits: Sequence[RuleEditRow]
    ) -> LayerDiff:
        refs = {e.rule_key: RuleRef.of(e) for e in edits}
        names = {m.key: m.name for m in store.members(layer)}
        before = {key: store.base_draft(ref) for key, ref in refs.items()}
        after = _states(before, edits)
        old_order = [(key, names[key]) for key in store.original_order(layer)]
        new_order: list[tuple[str, str]] = []
        for key in store.order(layer):
            if key not in refs:
                new_order.append((key, names[key]))
            elif (draft := after[key]) is not None:
                new_order.append((key, draft.name))
        old = Side(old_order, {k: d for k, d in before.items() if d is not None})
        new = Side(new_order, {k: d for k, d in after.items() if d is not None})
        displaced = moved([k for k, _ in old_order], [k for k, _ in new_order])
        ranks = {key: index for index, (key, _) in enumerate(old_order)}
        ranks |= {key: index for index, (key, _) in enumerate(new_order)}
        changes = [
            change
            for key in sorted(refs, key=lambda k: ranks.get(k, 0))
            if (change := _change(store, refs[key], before[key], after[key], key in displaced))
        ]
        # Le plus petit ensemble de déplacements peut viser une autre règle que celle saisie.
        changes += [
            Change(
                names[key],
                "moved",
                store.exemplars(RuleRef(layer, key, names[key]))[0].element_id,
                None,
                None,
                (),
                moved=True,
                exemplars=len(store.exemplars(RuleRef(layer, key, names[key]))),
            )
            for key in sorted(displaced - set(refs), key=lambda k: ranks[k])
        ]
        return LayerDiff(layer, store.members(layer)[0].context, old, new, changes)

    def commands(self, copy_id: int, *, rollback: bool = False) -> list[Line]:
        """Commandes qui appliquent la copie à l'équipement, ou qui reviennent à l'original.

        Raises:
            NotFoundError: copie invisible.
            PermissionDeniedError: export non autorisé.
        """
        row = self.copy(copy_id, Permission.CONFIG_EXPORT)
        several = self._several_contexts(row)
        found: list[Line] = []
        for item in self.diff(row):
            old, new = (item.new, item.old) if rollback else (item.old, item.new)
            lines = CommandWriter(_scope(item, several=several), old, new).lines()
            if lines:
                found += [Line(layer_title(item), note=True), *lines]
        return found

    def export_commands(self, copy_id: int, *, rollback: bool) -> str:
        """Fichier de commandes téléchargé (export journalisé).

        Raises:
            NotFoundError: copie invisible.
            PermissionDeniedError: export non autorisé.
        """
        lines = self.commands(copy_id, rollback=rollback)
        row = self.copy(copy_id)
        managed = row.parser == PANORAMA_PARSER_NAME
        side = "retour à la configuration d'origine" if rollback else "application de la copie"
        header = [
            "À RELIRE AVANT APPLICATION. Rien n'a été envoyé à un équipement.",
            f"Sens : {side}.",
            f"Cible : {'Panorama' if managed else 'pare-feu'}. Configuration n° {row.base_id} "
            f"({readable(row.filename)}), copie de travail n° {row.id}, état {row.revision}.",
            f"Produit le {self._clock.now():%Y-%m-%d %H:%M} UTC.",
            *ADVICE,
        ]
        self._audit("config.copy.commands_exported", row, {"rollback": rollback})
        notes = [Line(text, note=True) for text in header]
        body = lines or [Line("Aucune différence : rien à faire.", note=True)]
        return "\n".join(str(line) for line in [*notes, *body]) + "\n"

    def _several_contexts(self, row: ConfigImportRow) -> bool:
        """Vrai pour un pare-feu dont le vsys doit être précisé."""
        names = list(
            self._db.scalars(
                select(ElementRow.context).where(ElementRow.import_id == row.id).distinct()
            )
        )
        return names != ["vsys1"]

    def _audit(self, action: str, row: ConfigImportRow, details: dict[str, Any]) -> None:
        audit_log.append_event(
            self._db,
            self._clock,
            actor=self._ctx.username,
            action=action,
            target=f"import:{row.id}",
            details={"project": row.project_id, **details},
        )


def _version(text: str) -> tuple[int, ...]:
    """Version comparable."""
    return tuple(int(part) for part in text.split("."))


def fixed(rule: RuleDraft | None, fix: Fix) -> RuleDraft | None:
    """Règle corrigée ; ``None`` pour une suppression."""
    if rule is None:
        raise NotFoundError("rule")
    if fix is Fix.DELETE:
        return None
    change: dict[str, Any] = {"enabled": False} if fix is Fix.DISABLE else {"log_end": True}
    return rule.model_copy(update=change)


def _states(
    before: Mapping[str, RuleDraft | None], edits: Sequence[RuleEditRow]
) -> dict[str, RuleDraft | None]:
    """État final de chaque règle modifiée."""
    found = dict(before)
    for edit in edits:
        if edit.kind != "move":
            after = None if edit.after is None else RuleDraft.model_validate(edit.after)
            found[edit.rule_key] = after
    return found


def _change(
    store: CopyStore,
    ref: RuleRef,
    before: RuleDraft | None,
    after: RuleDraft | None,
    displaced: bool,
) -> Change | None:
    """Différence d'une règle, ou ``None`` si elle est revenue à son état d'origine."""
    shown = after or before
    fields = before.differences(after) if before is not None and after is not None else []
    if shown is None or (before is not None and after is not None and not fields and not displaced):
        return None
    if before is None:
        kind = "created"
    elif after is None:
        kind = "deleted"
    else:
        kind = "modified" if fields else "moved"
    places = store.exemplars(ref)
    return Change(
        shown.name, kind, places[0].element_id, before, after, fields, displaced, len(places)
    )


def _scope(item: LayerDiff, *, several: bool) -> Scope:
    layer = item.layer
    if layer.context_id is None:
        return Scope(Stage(layer.stage), device_group=layer.name, shared=layer.level == "shared")
    return Scope(vsys=item.context if several else None)


def layer_title(item: LayerDiff) -> str:
    """Nom lisible d'une base de règles."""
    layer = item.layer
    stage = {"pre": "pré-règles", "post": "post-règles"}.get(layer.stage, "règles")
    place = "partagées" if layer.level == "shared" else f"« {layer.name or item.context} »"
    return f"{stage} {place}"
