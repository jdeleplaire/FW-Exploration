"""Protections web transverses : en-têtes de sécurité, contrôle d'origine, jetons CSRF, cookies.

* En-têtes (ADR-0006) : CSP **sans** ``script-src`` (aucun script exécutable, même injecté), HSTS,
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

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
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


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Ajoute les en-têtes de sécurité à toutes les réponses et refuse les POST d'origine tierce."""

    @override
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Contrôle l'origine des requêtes modifiantes, puis complète les en-têtes de réponse."""
        if request.method in UNSAFE_METHODS and not same_origin(request):
            response: Response = PlainTextResponse("Origine refusée.", status_code=403)
        else:
            response = await call_next(request)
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
