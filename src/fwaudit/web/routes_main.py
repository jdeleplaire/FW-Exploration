"""Page d'accueil de l'utilisateur connecté."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select

from fwaudit.db.models import Perimeter
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.i18n import translate

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
def home(web: Web, ctx: Ctx) -> Response:
    """Accueil : rappel des attributions de l'utilisateur, avec le nom des périmètres."""
    paths = [b.perimeter_path for b in ctx.bindings if b.perimeter_path]
    stmt = select(Perimeter.path, Perimeter.name).where(Perimeter.path.in_(paths))
    names: dict[str, str] = {path: name for path, name in web.db.execute(stmt)}
    bindings = [
        (b.role.value, names.get(b.perimeter_path, b.perimeter_path))
        if b.perimeter_path
        else (b.role.value, translate("user.global"))
        for b in ctx.bindings
    ]
    return web.render("home.html", ctx=ctx, bindings=bindings)
