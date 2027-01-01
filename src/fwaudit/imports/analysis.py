"""Analyse bornée d'un fichier de configuration, dans le processus du worker.

Un fichier importé est hostile par hypothèse. Le worker qui l'analyse est un conteneur séparé, sans
réseau et limité en mémoire, CPU et processus ; aucun sous-processus n'est lancé. Ici s'ajoutent le
délai coopératif et la règle « aucun détail interne » : le message d'une exception inattendue
pourrait contenir un extrait du fichier.
"""

from __future__ import annotations

import logging

from fwaudit.core.deadline import deadline
from fwaudit.core.errors import ValidationError
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.registry import get_parser

INTERNAL_ERROR = "erreur interne de l'analyseur"
log = logging.getLogger("fwaudit.imports")


def analyse(parser: str, request: ParseRequest, *, timeout_seconds: float) -> ParseResult:
    """Analyse ``request`` avec le parseur nommé ``parser``.

    Raises:
        ValidationError: fichier refusé, délai dépassé ou erreur interne (sans détail).
    """
    try:
        with deadline(timeout_seconds):
            return get_parser(parser).parse(request)
    except ValidationError:
        raise
    except Exception as exc:
        log.error("échec interne de l'analyse", extra={"error_type": type(exc).__name__})
        raise ValidationError(INTERNAL_ERROR) from None
