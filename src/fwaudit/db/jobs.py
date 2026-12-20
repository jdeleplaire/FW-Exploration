"""File de tâches longues sur PostgreSQL (ADR-0007).

Les workers réservent une tâche avec ``SELECT … FOR UPDATE SKIP LOCKED`` : plusieurs workers
peuvent tourner sans se gêner ni traiter deux fois la même tâche. Une réservation expire
(``locked_until``) : une tâche dont le worker est mort redevient disponible.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from fwaudit.core.clock import Clock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.models import JobRow

DEFAULT_LEASE = timedelta(minutes=10)
RETRY_DELAY = timedelta(seconds=30)


@dataclass(frozen=True, slots=True)
class WorkerKeys:
    """Clés détenues par le worker.

    Attributes:
        box: Boîte de la clé maîtresse (déchiffrement des fichiers importés).
        fingerprint_key: Clé dérivée d'empreinte des secrets, seule clé transmise aux
            sous-processus d'analyse.
    """

    box: SecretBox
    fingerprint_key: bytes


@dataclass(frozen=True, slots=True)
class JobContext:
    """Ce dont un gestionnaire de tâche dispose : base, horloge, paramètres, clés, tâche.

    Attributes:
        session: Session de base dans la transaction de la tâche.
        clock: Horloge.
        settings: Paramètres de l'application.
        keys: Clés du worker.
        job: Tâche en cours.
    """

    session: Session
    clock: Clock
    settings: Settings
    keys: WorkerKeys
    job: JobRow

    @property
    def params(self) -> dict[str, Any]:
        """Paramètres de la tâche."""
        return self.job.params


JobHandler = Callable[[JobContext], dict[str, Any]]


def enqueue(  # noqa: PLR0913 - paramètres explicites d'une tâche
    session: Session,
    clock: Clock,
    *,
    kind: str,
    params: dict[str, Any],
    perimeter_id: int | None = None,
    requested_by: int | None = None,
) -> JobRow:
    """Ajoute une tâche en file, exécutable immédiatement."""
    now = clock.now()
    job = JobRow(
        kind=kind,
        params=params,
        state="queued",
        attempts=0,
        max_attempts=3,
        progress=0,
        run_after=now,
        perimeter_id=perimeter_id,
        requested_by=requested_by,
        created_at=now,
        updated_at=now,
    )
    session.add(job)
    session.flush()
    return job


def claim(
    session: Session, clock: Clock, *, worker: str, lease: timedelta = DEFAULT_LEASE
) -> JobRow | None:
    """Réserve la prochaine tâche disponible pour ``worker`` ; ``None`` si la file est vide.

    Une tâche est disponible si elle est en file et échue, ou en cours avec une réservation expirée.
    """
    now = clock.now()
    stmt = (
        select(JobRow)
        .where(
            or_(
                (JobRow.state == "queued") & (JobRow.run_after <= now),
                (JobRow.state == "running") & (JobRow.locked_until < now),
            )
        )
        .order_by(JobRow.run_after, JobRow.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    job = session.scalars(stmt).first()
    if job is None:
        return None
    job.state = "running"
    job.attempts += 1
    job.locked_by = worker
    job.locked_until = now + lease
    job.updated_at = now
    session.flush()
    return job


def complete(session: Session, clock: Clock, job: JobRow, result: dict[str, Any]) -> None:
    """Marque la tâche comme réussie avec son résultat."""
    job.state = "succeeded"
    job.result = result
    job.progress = 100
    job.locked_by = None
    job.locked_until = None
    job.updated_at = clock.now()
    session.flush()


def fail(session: Session, clock: Clock, job: JobRow, error: str) -> None:
    """Enregistre un échec : nouvel essai différé, ou échec définitif après ``max_attempts``."""
    now = clock.now()
    job.error = error[:2000]
    job.locked_by = None
    job.locked_until = None
    job.updated_at = now
    if job.attempts >= job.max_attempts:
        job.state = "failed"
    else:
        job.state = "queued"
        job.run_after = now + RETRY_DELAY * job.attempts
    session.flush()
