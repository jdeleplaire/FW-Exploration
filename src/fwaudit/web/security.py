"""Protections web transverses : en-têtes de sécurité, contrôle d'origine, jetons CSRF, cookies.

* En-têtes : CSP limitée aux fichiers de l'application (HTMX local ; ni script ni style en ligne,
  ni ``eval``), HSTS,
  interdiction d'encadrement, pas de détection de type MIME, référent limité au site lui-même,
  pas de cache.
* Requêtes modifiantes (POST) : l'en-tête ``Origin`` (ou à défaut ``Referer``), s'il est présent,
  doit désigner l'hôte servi ; le jeton CSRF du formulaire doit correspondre à la session.
"""

from __future__ import annotations

import hashlib
from typing import override
from urllib.parse import urlsplit

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp

CSP = (
    "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "
    "img-src 'self' data:; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    # « same-origin » et non « no-referrer » : avec « no-referrer », les navigateurs envoient
    # ``Origin: null`` sur tout POST de formulaire, que le contrôle d'origine doit refuser.
    # « same-origin » ne transmet rien aux sites tiers et garde l'origine réelle pour le nôtre.
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cache-Control": "no-store",
}
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


FORM_MAX_BYTES = 1024 * 1024
UPLOAD_PATHS = frozenset({"/imports", "/api/v1/imports"})


def body_refusal(request: Request, upload_max_bytes: int) -> Response | None:
    """Refuse, avant toute lecture, un corps de requête trop grand ou de taille non annoncée.

    Le serveur HTTP ne lit jamais au-delà de ``Content-Length`` : la taille annoncée suffit.
    """
    length = request.headers.get("content-length")
    if length is None:
        chunked = "transfer-encoding" in request.headers
        return PlainTextResponse("Taille de requête absente.", 411) if chunked else None
    limit = FORM_MAX_BYTES + (upload_max_bytes if request.url.path in UPLOAD_PATHS else 0)
    if not length.isdigit() or int(length) > limit:
        return PlainTextResponse("Requête trop volumineuse.", 413)
    return None


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """En-têtes de sécurité sur toute réponse ; refus des requêtes tierces ou trop grandes.

    Args:
        app: Application ASGI.
        upload_max_bytes: Taille maximale d'un fichier importé.
    """

    def __init__(self, app: ASGIApp, *, upload_max_bytes: int) -> None:
        """Mémorise la limite de taille."""
        super().__init__(app)
        self._upload_max_bytes = upload_max_bytes

    @override
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Contrôle l'origine des requêtes modifiantes, puis complète les en-têtes de réponse."""
        if request.method in UNSAFE_METHODS and not same_origin(request):
            response: Response = PlainTextResponse("Origine refusée.", status_code=403)
        else:
            refusal = body_refusal(request, self._upload_max_bytes)
            response = refusal or await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response


def same_origin(request: Request) -> bool:
    """Vrai si ``Origin`` (ou ``Referer``) est absent ou désigne l'hôte de la requête."""
    source = request.headers.get("origin") or request.headers.get("referer")
    if source is None:
        return True  # client sans en-tête d'origine (ex. outil en ligne de commande)
    if source in {"", "null"}:
        return False  # origine opaque : contexte isolé ou redirection inter-sites
    host = request.headers.get("host", "")
    return urlsplit(source).netloc == host


def csrf_token_for(session_token: str) -> str:
    """Jeton CSRF dérivé du jeton de session (aucun stockage supplémentaire nécessaire).

    Le jeton de session n'est jamais exposé à la page (cookie ``HttpOnly``) ; son empreinte avec
    un préfixe de domaine sert de jeton CSRF : un site tiers ne peut ni le lire ni le deviner.
    """
    return hashlib.sha256(f"fwaudit-csrf:{session_token}".encode()).hexdigest()


def cookie_name(*, secure: bool) -> str:
    """Nom du cookie de session ; préfixe ``__Host-`` (lié à l'hôte, chemin ``/``) en HTTPS."""
    return "__Host-fwaudit" if secure else "fwaudit_session"
