"""Chaînage par hash du journal d'audit applicatif (logique pure, sans base de données).

Principe : chaque événement porte l'empreinte SHA-256 de l'événement précédent et la sienne,
calculée sur une sérialisation canonique de son contenu. Modifier, insérer ou supprimer un événement
casse la chaîne à partir de ce point, ce que :func:`verify_chain` détecte.

Le stockage (table en ajout seul, protégée par un déclencheur PostgreSQL) est dans ``fwaudit.db``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Contenu d'un événement du journal d'audit.

    Attributes:
        seq: Numéro d'ordre strictement croissant.
        ts: Horodatage UTC.
        actor: Identifiant lisible de l'auteur (nom d'utilisateur, ``system``, ``cli``).
        action: Code de l'action (ex. ``auth.login.success``).
        target: Cible de l'action (ex. ``user:12``), vide si sans objet.
        details: Détails non sensibles (jamais de secret ni de contenu de configuration).
        prev_hash: Empreinte de l'événement précédent.
        hash: Empreinte de cet événement.
    """

    seq: int
    ts: datetime
    actor: str
    action: str
    target: str
    details: dict[str, Any]
    prev_hash: str
    hash: str


def compute_hash(  # noqa: PLR0913 - champs du journal, tous nécessaires au calcul
    *,
    prev_hash: str,
    seq: int,
    ts: datetime,
    actor: str,
    action: str,
    target: str,
    details: dict[str, Any],
) -> str:
    """Calcule l'empreinte d'un événement à partir de son contenu et de l'empreinte précédente.

    La sérialisation est canonique (clés triées, séparateurs fixes, UTF-8) pour être reproductible.

    Returns:
        L'empreinte SHA-256 en hexadécimal.
    """
    canonical = json.dumps(
        {
            "prev": prev_hash,
            "seq": seq,
            "ts": ts.isoformat(),
            "actor": actor,
            "action": action,
            "target": target,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ChainVerification:
    """Résultat d'une vérification de chaîne.

    Attributes:
        valid: ``True`` si la chaîne est intacte.
        checked: Nombre d'événements vérifiés.
        broken_at: Numéro du premier événement invalide, ``None`` si la chaîne est intacte.
    """

    valid: bool
    checked: int
    broken_at: int | None = None


def verify_chain(records: Iterable[AuditRecord]) -> ChainVerification:
    """Vérifie l'intégrité d'une suite d'événements triés par ``seq`` croissant.

    Args:
        records: Événements depuis le premier (dont ``prev_hash`` vaut :data:`GENESIS_HASH`).

    Returns:
        Le résultat, avec le numéro du premier événement invalide le cas échéant.
    """
    expected_prev = GENESIS_HASH
    checked = 0
    for record in records:
        recomputed = compute_hash(
            prev_hash=record.prev_hash,
            seq=record.seq,
            ts=record.ts,
            actor=record.actor,
            action=record.action,
            target=record.target,
            details=record.details,
        )
        if record.prev_hash != expected_prev or record.hash != recomputed:
            return ChainVerification(valid=False, checked=checked, broken_at=record.seq)
        expected_prev = record.hash
        checked += 1
    return ChainVerification(valid=True, checked=checked)
