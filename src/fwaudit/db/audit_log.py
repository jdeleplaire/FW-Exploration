"""Écriture et vérification du journal d'audit applicatif en base.

Toute transaction prend le verrou d'écriture de SQLite dès son début (``fwaudit.db.engine``) : deux
transactions concurrentes ne peuvent pas chaîner leur événement au même événement précédent.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from fwaudit.core.audit_trail import (
    GENESIS_HASH,
    AuditRecord,
    ChainVerification,
    compute_hash,
    verify_chain,
)
from fwaudit.core.clock import Clock
from fwaudit.db.models import AuditEventRow


def append_event(  # noqa: PLR0913 - champs de l'événement, tous explicites
    session: Session,
    clock: Clock,
    *,
    actor: str,
    action: str,
    target: str = "",
    details: Mapping[str, Any] | None = None,
) -> AuditEventRow:
    """Ajoute un événement chaîné au journal, dans la transaction courante.

    Args:
        session: Session SQLAlchemy dans une transaction ouverte.
        clock: Horloge.
        actor: Auteur (nom d'utilisateur, ``system`` ou ``cli``).
        action: Code d'action (ex. ``auth.login.success``).
        target: Cible (ex. ``user:12``).
        details: Détails **non sensibles**.

    Returns:
        La ligne insérée.
    """
    last = session.execute(
        select(AuditEventRow.seq, AuditEventRow.hash).order_by(AuditEventRow.seq.desc()).limit(1)
    ).first()
    seq, prev_hash = (last[0] + 1, last[1]) if last else (1, GENESIS_HASH)
    ts = clock.now()
    payload = dict(details or {})
    row = AuditEventRow(
        seq=seq,
        ts=ts,
        actor=actor,
        action=action,
        target=target,
        details=payload,
        prev_hash=prev_hash,
        hash=compute_hash(
            prev_hash=prev_hash,
            seq=seq,
            ts=ts,
            actor=actor,
            action=action,
            target=target,
            details=payload,
        ),
    )
    session.add(row)
    session.flush()
    return row


def _iter_records(session: Session, batch: int = 1000) -> Iterator[AuditRecord]:
    """Parcourt le journal par lots, dans l'ordre, sans tout charger en mémoire."""
    stmt = select(AuditEventRow).order_by(AuditEventRow.seq).execution_options(yield_per=batch)
    for row in session.scalars(stmt):
        yield AuditRecord(
            seq=row.seq,
            ts=row.ts,
            actor=row.actor,
            action=row.action,
            target=row.target,
            details=row.details,
            prev_hash=row.prev_hash,
            hash=row.hash,
        )


def verify(session: Session) -> ChainVerification:
    """Vérifie l'intégrité de tout le journal d'audit."""
    return verify_chain(_iter_records(session))


def recent_events(session: Session, limit: int = 100, offset: int = 0) -> list[AuditEventRow]:
    """Retourne les événements les plus récents (pour l'affichage paginé)."""
    stmt = select(AuditEventRow).order_by(AuditEventRow.seq.desc()).limit(limit).offset(offset)
    return list(session.scalars(stmt))
