"""Objets PAN-OS conservés avec tout leur contenu.

Applications, groupes et filtres d'applications, listes d'URL, listes externes, profils de sécurité
et leurs groupes, profils de transfert des logs.
"""

from __future__ import annotations

from typing import Any

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import make_id
from fwaudit.model.objects import (
    Application,
    ApplicationKind,
    ExternalList,
    LogProfile,
    SecurityProfileRef,
    UrlCategory,
    UrlCategoryKind,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ContextBuilder, Namespace, ParseState
from fwaudit.parsers.paloalto.capture import capture, config_path
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.vendors.paloalto import (
    EXT_UNRESOLVED,
    PROFILE_GROUP,
    SPACE_APPLICATION,
    SPACE_EXTERNAL,
    SPACE_LOG,
    SPACE_PROFILE,
    SPACE_URL,
)

CUSTOM_URL: str = "custom-url-category"
URL_KINDS: dict[str, UrlCategoryKind] = {
    "": UrlCategoryKind.URL_LIST,
    "URL List": UrlCategoryKind.URL_LIST,
    "Category Match": UrlCategoryKind.CATEGORY_MATCH,
}


def _members(entry: Element, tag: str) -> tuple[str, ...]:
    """Membres de la liste ``tag`` (lecture seule) ; un membre vide est signalé à la capture."""
    names = ((m.text or "").strip() for m in entry.findall(f"{tag}/member"))
    return tuple(name for name in names if name)


def _fields(
    state: ParseState, ctx: ContextBuilder, entry: Element, kind: str, shared: bool
) -> dict[str, Any]:
    """Champs d'un objet conservé ; un contenu non restituable reste un bloc, signalé."""
    name = entry.get("name", "")
    origin = state.provenance(entry)
    extensions: dict[str, JsonValue] = ctx.scope_extensions(shared)
    settings = capture(state, entry, origin=origin)
    if settings is None:
        state.walker.release(entry)
        extensions[EXT_UNRESOLVED] = True
        state.issue(
            Severity.WARNING,
            f"{kind}.unreadable",
            f"« {name} » ({kind}) illisible : conservé tel quel, contenu non interprété.",
        )
    return {
        "name": name,
        "comment": (entry.findtext("description") or "").strip() or None,
        "tags": _members(entry, "tag"),
        "source_ref": state.source(entry),
        "origin": origin,
        "vendor_extensions": extensions,
        "config_path": config_path(state, entry) if settings is not None else (),
        "settings": settings or (),
    }


def _define(ctx: ContextBuilder, space: str, key: str, shared: bool, element_id: str) -> str:
    """Enregistre un nom dans l'espace ``space`` et retourne l'identifiant."""
    names = ctx.spaces.setdefault(space, Namespace())
    (names.shared if shared else names.local)[key] = element_id
    return element_id


def parse_catalog(state: ParseState, ctx: ContextBuilder, container: Element, shared: bool) -> None:
    """Objets sans référence entre eux : à lire avant les groupes et les règles."""
    _external_lists(state, ctx, container, shared)
    _applications(state, ctx, container, shared)
    _profiles(state, ctx, container, shared)
    log_settings = state.walker.child(container, "log-settings")
    for entry in state.walker.entries(log_settings, "profiles"):
        name = entry.get("name", "")
        ident = _define(ctx, SPACE_LOG, name, shared, make_id("log", ctx.scope(shared), name))
        fields = _fields(state, ctx, entry, "log-profile", shared)
        ctx.log_profiles.append(LogProfile(id=ident, **fields))


def _external_lists(
    state: ParseState, ctx: ContextBuilder, container: Element, shared: bool
) -> None:
    for entry in state.walker.entries(container, "external-list"):
        name = entry.get("name", "")
        typed = Walker.single(entry, "type")
        genre = typed[0] if typed is not None and len(typed) else None
        ident = _define(
            ctx, SPACE_EXTERNAL, name, shared, make_id("external", ctx.scope(shared), name)
        )
        source = genre.findtext("url") if genre is not None else None
        ctx.external_lists.append(
            ExternalList(
                id=ident,
                list_type=str(genre.tag) if genre is not None else "unknown",
                source=source,
                **_fields(state, ctx, entry, "external-list", shared),
            )
        )


def _applications(state: ParseState, ctx: ContextBuilder, container: Element, shared: bool) -> None:
    kinds = (
        ("application", ApplicationKind.CUSTOM),
        ("application-filter", ApplicationKind.FILTER),
    )
    for tag, kind in kinds:
        for entry in state.walker.entries(container, tag):
            name = entry.get("name", "")
            seed = make_id("application", f"{ctx.scope(shared)}/{tag}", name)
            ctx.defined_applications.append(
                Application(
                    id=_define(ctx, SPACE_APPLICATION, name, shared, seed),
                    vendor_app_id=name,
                    kind=kind,
                    **_fields(state, ctx, entry, tag, shared),
                )
            )


def _profiles(state: ParseState, ctx: ContextBuilder, container: Element, shared: bool) -> None:
    walker = state.walker
    profiles = walker.child(container, "profiles")
    for node in list(profiles) if profiles is not None else ():
        profile_type = str(node.tag)
        for entry in walker.entries(profiles, profile_type):
            if profile_type == CUSTOM_URL:
                _url_category(state, ctx, entry, shared)
                continue
            name = entry.get("name", "")
            key = f"{profile_type}:{name}"
            ident = make_id("profile", ctx.scope(shared), key)
            ctx.defined_profiles.append(
                SecurityProfileRef(
                    id=_define(ctx, SPACE_PROFILE, key, shared, ident),
                    profile_type=profile_type,
                    defined=True,
                    **_fields(state, ctx, entry, "profile", shared),
                )
            )


def _url_category(state: ParseState, ctx: ContextBuilder, entry: Element, shared: bool) -> None:
    """Liste d'URL ; un type inconnu est lu comme une liste d'URL et signalé."""
    name = entry.get("name", "")
    raw = (entry.findtext("type") or "").strip()
    if raw not in URL_KINDS:
        state.issue(
            Severity.WARNING,
            "url-category.type",
            f"Catégorie d'URL « {name} » : type « {raw} » inconnu, lu comme une liste d'URL.",
        )
    ctx.defined_urls.append(
        UrlCategory(
            id=_define(ctx, SPACE_URL, name, shared, make_id("url", ctx.scope(shared), name)),
            kind=URL_KINDS.get(raw, UrlCategoryKind.URL_LIST),
            entries=_members(entry, "list"),
            **_fields(state, ctx, entry, "url-category", shared),
        )
    )


def parse_catalog_groups(
    state: ParseState, ctx: ContextBuilder, container: Element, shared: bool
) -> None:
    """Groupes d'applications et de profils : tous les noms, puis les membres."""
    walker = state.walker
    groups = list(walker.entries(container, "application-group"))
    for entry in groups:
        name = entry.get("name", "")
        seed = make_id("application", f"{ctx.scope(shared)}/application-group", name)
        _define(ctx, SPACE_APPLICATION, name, shared, seed)
    for entry in groups:
        name = entry.get("name", "")
        members = tuple(ctx.application_ref(m) for m in _members(entry, "members"))
        ctx.defined_applications.append(
            Application(
                id=make_id("application", f"{ctx.scope(shared)}/application-group", name),
                vendor_app_id=name,
                kind=ApplicationKind.GROUP,
                member_ids=members,
                **_fields(state, ctx, entry, "application-group", shared),
            )
        )
    for entry in walker.entries(container, "profile-group"):
        _profile_group(state, ctx, entry, shared)


def _profile_group(state: ParseState, ctx: ContextBuilder, entry: Element, shared: bool) -> None:
    key = f"{PROFILE_GROUP}:{entry.get('name', '')}"
    members = [
        ctx.profile_ref(str(node.tag), member)
        for node in entry
        for member in _members(entry, str(node.tag))
    ]
    ctx.defined_profiles.append(
        SecurityProfileRef(
            id=_define(ctx, SPACE_PROFILE, key, shared, make_id("profile", ctx.scope(shared), key)),
            profile_type=PROFILE_GROUP,
            defined=True,
            member_ids=tuple(dict.fromkeys(members)),
            **_fields(state, ctx, entry, "profile-group", shared),
        )
    )
