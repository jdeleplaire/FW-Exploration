"""File de tâches longues, dans la base SQLite.

Un seul worker traite les tâches, une par une. Une tâche réussit ou échoue **une seule fois** : un
fichier qui a interrompu le worker ne doit pas être rejoué. Les tâches restées « en cours » au
démarrage du worker sont donc mises en échec (:func:`interrupted`).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from fwaudit.core.clock import Clock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.models import JobRow

ERROR_MAX = 2000


@dataclass(frozen=True, slots=True)
class WorkerKeys:
    """Clés détenues par le worker.

    Attributes:
        box: Boîte de la clé maîtresse (déchiffrement des fichiers importés).
        fingerprint_key: Clé dérivée d'empreinte des secrets, seule clé transmise aux parseurs.
    """

    box: SecretBox
    fingerprint_key: bytes


@dataclass(frozen=True, slots=True)
class JobContext:
    """Ce dont un gestionnaire de tâche dispose : base, horloge, paramètres, clés, tâche.

    Un gestionnaire lit ce qu'il lui faut, appelle :meth:`release` avant tout calcul long, puis
    enregistre son résultat.

    Attributes:
        session: Session de base de la tâche.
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

    def release(self) -> None:
        """Termine la transaction en cours : l'interface peut écrire pendant le calcul."""
        self.session.commit()


JobHandler = Callable[[JobContext], dict[str, Any]]


def enqueue(  # noqa: PLR0913 - paramètres explicites d'une tâche
    session: Session,
    clock: Clock,
    *,
    kind: str,
    params: dict[str, Any],
    project_id: int | None = None,
    requested_by: int | None = None,
) -> JobRow:
    """Ajoute une tâche en file."""
    now = clock.now()
    job = JobRow(
        kind=kind,
        params=params,
        state="queued",
        project_id=project_id,
        requested_by=requested_by,
        created_at=now,
        updated_at=now,
    )
    session.add(job)
    session.flush()
    return job


def claim(session: Session, clock: Clock) -> JobRow | None:
    """Prend la plus ancienne tâche en file ; ``None`` si la file est vide."""
    stmt = select(JobRow).where(JobRow.state == "queued").order_by(JobRow.id).limit(1)
    job = session.scalars(stmt).first()
    if job is not None:
        job.state = "running"
        job.updated_at = clock.now()
        session.flush()
    return job


def interrupted(session: Session) -> list[JobRow]:
    """Tâches restées « en cours » après l'arrêt du worker."""
    return list(session.scalars(select(JobRow).where(JobRow.state == "running")))


def complete(session: Session, clock: Clock, job: JobRow, result: dict[str, Any]) -> None:
    """Marque la tâche comme réussie avec son résultat."""
    job.state = "succeeded"
    job.result = result
    job.updated_at = clock.now()
    session.flush()


def fail(session: Session, clock: Clock, job: JobRow, error: str) -> None:
    """Met la tâche en échec définitif."""
    job.state = "failed"
    job.error = error[:ERROR_MAX]
    job.updated_at = clock.now()
    session.flush()
