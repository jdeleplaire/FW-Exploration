"""Rapport HTML autonome : un seul fichier, CSS en ligne, aucun script, aucune ressource externe.

Le fichier embarque sa propre politique de sécurité (``<meta http-equiv="Content-Security-Policy">``
avec ``default-src 'none'``) : ouvert hors de l'application, il ne peut ni exécuter de script ni
charger quoi que ce soit, même si un nom d'objet importé contenait du balisage (échappé de toute
façon par Jinja2, autoescape actif).
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from fwaudit.audit.result import AuditResult
from fwaudit.reports.view import (
    SEVERITY_LABELS,
    STATUS_LABELS,
    TO_VERIFY,
    ReportInfo,
    build_view,
    location,
    reference_text,
    timestamp,
)

TEMPLATES = Path(__file__).parent / "templates"


def _environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals.update(
        severity_label=SEVERITY_LABELS.__getitem__,
        status_label=STATUS_LABELS.__getitem__,
        reference_text=reference_text,
        location=location,
        timestamp=timestamp,
        TO_VERIFY=TO_VERIFY,
    )
    return env


ENVIRONMENT = _environment()


def html_report(result: AuditResult, info: ReportInfo) -> bytes:
    """Rapport HTML complet, encodé en UTF-8."""
    template = ENVIRONMENT.get_template("report.html.j2")
    return template.render(view=build_view(result, info)).encode("utf-8")
