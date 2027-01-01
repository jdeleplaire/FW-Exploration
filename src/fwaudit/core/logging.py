"""Journalisation technique structurée (JSON, une ligne par événement).

Ce journal technique est distinct du **journal d'audit applicatif** (``fwaudit.core.audit_trail``) :
il sert à l'exploitation (erreurs, performances) et ne doit jamais contenir de secret ni de contenu
de configuration importée.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any, override

# Attributs standard d'un LogRecord, exclus des champs « extra » sérialisés.
_RESERVED = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime", "color_message"}


class JsonFormatter(logging.Formatter):
    """Formate chaque enregistrement en un objet JSON sur une seule ligne."""

    @override
    def format(self, record: logging.LogRecord) -> str:
        """Sérialise ``record`` en JSON (horodatage UTC, niveau, logger, message, extras)."""
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure la journalisation racine vers la sortie d'erreur, au format JSON.

    Args:
        level: Niveau minimal (``DEBUG``, ``INFO``, ``WARNING``, ``ERROR``).
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
