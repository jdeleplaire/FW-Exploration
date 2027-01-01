"""Rapport HTML autonome : un seul fichier, CSS embarqué, aucun script, aucune ressource externe.

Le fichier embarque sa propre politique de sécurité (``<meta http-equiv="Content-Security-Policy">``
avec ``default-src 'none'``) : ouvert hors de l'application, il ne peut ni exécuter de script ni
charger quoi que ce soit, même si un nom d'objet importé contenait du balisage (échappé de toute
façon par Jinja2, autoescape actif).
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from fwaudit.reports.content import report_blocks
from fwaudit.reports.view import ReportData, clean

TEMPLATES = Path(__file__).parent / "templates"
ENVIRONMENT = Environment(
    loader=FileSystemLoader(TEMPLATES),
    autoescape=select_autoescape(default=True, default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


def html_report(data: ReportData) -> bytes:
    """Rapport HTML complet, encodé en UTF-8."""
    blocks = [(type(block).__name__, block) for block in report_blocks(data)]
    template = ENVIRONMENT.get_template("report.html.j2")
    project = clean(data.info.project)
    return template.render(title=data.info.title, project=project, blocks=blocks).encode("utf-8")
