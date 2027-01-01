"""Commandes d'administration ``fwaudit`` (installation, exploitation).

Exemples :
    fwaudit generate-master-key master.key
    fwaudit create-admin --username admin --display-name "Administrateur"
    fwaudit verify-audit-log
    fwaudit backup /sauvegardes
    fwaudit restore /sauvegardes/fwaudit-20270101T120000Z.fwbackup
    fwaudit serve
    fwaudit worker
"""

from __future__ import annotations

import argparse
import getpass
import http.client
import logging
import os
import signal
import ssl
import sys
import time
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path

from sqlalchemy import delete, update
from sqlalchemy.orm import Session, sessionmaker

from fwaudit import __version__
from fwaudit.audit_runs.job import AUDIT_JOB, run_audit_job
from fwaudit.auth.admin import create_initial_admin
from fwaudit.core.clock import SystemClock
from fwaudit.core.config import Settings, load_settings
from fwaudit.core.crypto import SecretBox, derive_key, generate_master_key, load_master_key
from fwaudit.core.errors import ConfigurationError, FwauditError
from fwaudit.core.logging import configure_logging
from fwaudit.db import audit_log, backup, jobs
from fwaudit.db.engine import make_engine, make_session_factory, transaction
from fwaudit.db.migrate import is_current, upgrade
from fwaudit.db.models import AuditRunRow, ConfigImportRow, JobRow, SessionRow
from fwaudit.imports.job import IMPORT_JOB, run_import_job
from fwaudit.model import NIR_VERSION, json_schema_text

log = logging.getLogger("fwaudit.cli")
# Gestionnaires de tâches par type ; complétés par les phases suivantes.
JOB_HANDLERS: dict[str, jobs.JobHandler] = {
    IMPORT_JOB: run_import_job,
    AUDIT_JOB: run_audit_job,
}
FINGERPRINT_PURPOSE = "secret-fingerprint"
INTERRUPTED = "Traitement interrompu (arrêt du worker ou ressources dépassées) ; non relancé."
INTERNAL_ERROR = "Erreur interne du traitement."
# TLS 1.2 : échange de clés éphémère et chiffrement authentifié seulement (TLS 1.3 : par défaut).
TLS_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


def _required(settings: Settings | None) -> Settings:
    """Retourne les paramètres, chargés par :func:`main` pour toute commande qui en a besoin."""
    if settings is None:
        msg = "configuration non chargée"
        raise ConfigurationError(msg)
    return settings


@lru_cache(maxsize=4)
def session_factory_for(settings: Settings) -> sessionmaker[Session]:
    """Fabrique de sessions de la base configurée (point de substitution pour les tests)."""
    return make_session_factory(make_engine(settings.database_url))


def cmd_generate_master_key(args: argparse.Namespace, _settings: Settings | None) -> int:
    """Crée le fichier de clé maîtresse (droits 0400) ; refuse d'écraser une clé existante."""
    path = Path(args.path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(generate_master_key() + "\n")
    print(f"Clé maîtresse créée : {path}")
    return 0


def cmd_migrate(_args: argparse.Namespace, settings: Settings | None) -> int:
    """Applique les migrations de schéma jusqu'à la dernière version."""
    upgrade(_required(settings).database_url)
    print("Schéma à jour.")
    return 0


def _read_new_password() -> str:
    """Lit un mot de passe saisi deux fois, sans écho."""
    first = getpass.getpass("Mot de passe : ")
    if first != getpass.getpass("Confirmation : "):
        msg = "les deux saisies diffèrent"
        raise FwauditError(msg)
    return first


def cmd_create_admin(args: argparse.Namespace, settings: Settings | None) -> int:
    """Crée le premier administrateur (le MFA sera enrôlé à sa première connexion)."""
    password = _read_new_password()
    with transaction(session_factory_for(_required(settings))) as session:
        user = create_initial_admin(
            session,
            SystemClock(),
            username=args.username,
            display_name=args.display_name,
            password=password,
        )
        print(f"Administrateur créé : {user.username}")
    return 0


def cmd_verify_audit_log(_args: argparse.Namespace, settings: Settings | None) -> int:
    """Vérifie la chaîne du journal d'audit ; code retour 2 si elle est rompue."""
    with transaction(session_factory_for(_required(settings))) as session:
        result = audit_log.verify(session)
    if result.valid:
        print(f"Journal intègre ({result.checked} événements).")
        return 0
    print(f"Journal ROMPU à l'événement {result.broken_at}.", file=sys.stderr)
    return 2


def cmd_backup(args: argparse.Namespace, settings: Settings | None) -> int:
    """Sauvegarde la base, services en marche ; le fichier est chiffré par la clé maîtresse."""
    config, clock = _required(settings), SystemClock()
    key = load_master_key(config.master_key_file)
    path = backup.create(config.database_path, Path(args.directory), key, clock.now())
    with transaction(session_factory_for(config)) as session:
        audit_log.append_event(
            session, clock, actor="system", action="backup.created", target=path.name
        )
    print(f"Sauvegarde créée et vérifiée : {path}")
    return 0


def cmd_restore(args: argparse.Namespace, settings: Settings | None) -> int:
    """Remplace la base par une sauvegarde, services arrêtés ; ``--check`` la vérifie seulement."""
    config, source = _required(settings), Path(args.file)
    key = load_master_key(config.master_key_file)
    with backup.opened(source, config.data_dir, key) as restored:
        if args.check:
            print(f"Sauvegarde valide : {source}")
            return 0
        intact = _mark_restored(restored, source.name)
        previous = backup.replace(config.database_path, restored)
    print(f"Base restaurée depuis {source}. Toutes les sessions sont fermées.")
    if previous is not None:
        print(f"Ancienne base conservée : {previous}")
    if not intact:
        print("Attention : le journal d'audit de la sauvegarde est ROMPU.", file=sys.stderr)
        return 2
    return 0


def _mark_restored(database: Path, name: str) -> bool:
    """Met une base restaurée au schéma courant, ferme ses sessions et trace la restauration.

    Returns:
        Vrai si le journal d'audit de la sauvegarde est intègre.
    """
    url = f"sqlite:///{database}"
    upgrade(url)
    engine = make_engine(url)
    try:
        with transaction(make_session_factory(engine)) as session:
            intact = audit_log.verify(session).valid
            session.execute(delete(SessionRow))
            audit_log.append_event(
                session, SystemClock(), actor="system", action="backup.restored", target=name
            )
    finally:
        engine.dispose()
    return intact


def cmd_serve(args: argparse.Namespace, settings: Settings | None) -> int:
    """Met le schéma à jour, puis démarre le serveur web (un seul processus, TLS)."""
    import uvicorn  # noqa: PLC0415 - import tardif : inutile aux autres commandes

    from fwaudit.web.app import MAX_CONCURRENCY  # noqa: PLC0415 - idem

    config = _required(settings)
    upgrade(config.database_url)
    tls = config.tls_enabled
    uvicorn.run(
        "fwaudit.web.main:build_app",
        factory=True,
        host=args.host,
        port=args.port,
        # Aucun en-tête X-Forwarded-* n'est cru : il permettrait d'usurper l'adresse du client.
        proxy_headers=False,
        server_header=False,
        access_log=False,  # une recherche figure dans l'URL ; les actions sont au journal d'audit
        limit_concurrency=MAX_CONCURRENCY,
        log_config=None,
        ssl_certfile=str(config.tls_cert_file) if tls else None,
        ssl_keyfile=str(config.tls_key_file) if tls else None,
        ssl_ciphers=TLS_CIPHERS,
    )
    return 0


def cmd_healthcheck(args: argparse.Namespace, settings: Settings | None) -> int:
    """Sonde du conteneur web : interroge le serveur local, sans shell ni outil externe."""
    config = _required(settings)
    connection = http.client.HTTPConnection("127.0.0.1", args.port, timeout=3)
    if config.tls_enabled:
        # Le certificat servi doit être celui de la configuration ; son nom n'est pas 127.0.0.1.
        context = ssl.create_default_context(cafile=str(config.tls_cert_file))
        context.check_hostname = False
        connection = http.client.HTTPSConnection("127.0.0.1", args.port, timeout=3, context=context)
    try:
        connection.request("GET", "/api/v1/health")
        return 0 if connection.getresponse().status == http.HTTPStatus.OK else 1
    except OSError, http.client.HTTPException:
        return 1
    finally:
        connection.close()


def worker_keys(master_key: bytes) -> jobs.WorkerKeys:
    """Clés du worker : boîte de la clé maîtresse et clé d'empreinte dérivée."""
    return jobs.WorkerKeys(SecretBox(master_key), derive_key(master_key, FINGERPRINT_PURPOSE))


def _settle(session: Session, clock: SystemClock, job: JobRow, error: str) -> None:
    """Met en échec une tâche et l'import ou l'audit qui l'attend, avec une trace au journal."""
    jobs.fail(session, clock, job, error)
    for model in (ConfigImportRow, AuditRunRow):
        session.execute(
            update(model)
            .where(model.job_id == job.id, model.status == "queued")
            .values(status="failed", error=error, updated_at=clock.now())
        )
    audit_log.append_event(
        session, clock, actor="system", action="job.failed", target=f"job:{job.id}"
    )


def fail_interrupted_jobs(settings: Settings) -> int:
    """Au démarrage du worker : met en échec les tâches qu'un arrêt a interrompues."""
    clock = SystemClock()
    with transaction(session_factory_for(settings)) as session:
        stale = jobs.interrupted(session)
        for job in stale:
            _settle(session, clock, job, INTERRUPTED)
    return len(stale)


def _run_job(context: jobs.JobContext) -> str | None:
    """Exécute le gestionnaire de la tâche ; retourne le motif d'échec, ou ``None``."""
    session, job = context.session, context.job
    handler = JOB_HANDLERS.get(job.kind)
    if handler is None:
        return f"type de tâche inconnu : {job.kind}"
    try:
        jobs.complete(session, context.clock, job, handler(context))
        session.commit()
    except FwauditError as exc:
        session.rollback()
        return str(exc)
    except Exception as exc:
        # Jamais le message : il pourrait citer le contenu d'un fichier importé.
        session.rollback()
        log.error("échec interne d'une tâche", extra={"error_type": type(exc).__name__})
        return INTERNAL_ERROR
    return None


def run_worker_once(settings: Settings, keys: jobs.WorkerKeys) -> bool:
    """Traite au plus une tâche ; retourne ``True`` si une tâche a été prise."""
    clock = SystemClock()
    with session_factory_for(settings)() as session:
        job = jobs.claim(session, clock)
        session.commit()
        if job is None:
            return False
        error = _run_job(jobs.JobContext(session, clock, settings, keys, job))
        if error is not None:
            _settle(session, clock, job, error)
            session.commit()
    return True


def _wait_for_schema(settings: Settings, idle_seconds: float) -> None:  # pragma: no cover
    """Attend que le conteneur web ait créé ou mis à jour la base."""
    while not is_current(settings.database_url):
        log.info("en attente de la base de données")
        time.sleep(idle_seconds)


def cmd_worker(args: argparse.Namespace, settings: Settings | None) -> int:  # pragma: no cover
    """Boucle du worker : traite les tâches de la file (arrêt par SIGTERM)."""
    config = _required(settings)
    keys = worker_keys(load_master_key(config.master_key_file))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    _wait_for_schema(config, args.idle_seconds)
    count = fail_interrupted_jobs(config)
    log.info("worker démarré", extra={"interrupted_jobs": count})
    while True:
        if not run_worker_once(config, keys):
            time.sleep(args.idle_seconds)


def cmd_export_nir_schema(args: argparse.Namespace, _settings: Settings | None) -> int:
    """Écrit le schéma JSON du modèle neutre courant."""
    path = Path(args.output)
    path.write_text(json_schema_text(), encoding="utf-8")
    print(f"Schéma NIR {NIR_VERSION} écrit : {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construit l'analyseur des arguments de la ligne de commande."""
    parser = argparse.ArgumentParser(prog="fwaudit", description="Administration de fwaudit.")
    parser.add_argument("--version", action="version", version=f"fwaudit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    key = sub.add_parser("generate-master-key", help="créer le fichier de clé maîtresse")
    key.add_argument("path")
    key.set_defaults(func=cmd_generate_master_key, needs_settings=False)
    sub.add_parser("migrate", help="mettre le schéma à jour").set_defaults(func=cmd_migrate)
    admin = sub.add_parser("create-admin", help="créer le premier administrateur")
    admin.add_argument("--username", required=True)
    admin.add_argument("--display-name", required=True)
    admin.set_defaults(func=cmd_create_admin)
    sub.add_parser("verify-audit-log", help="vérifier le journal d'audit").set_defaults(
        func=cmd_verify_audit_log
    )
    save = sub.add_parser("backup", help="sauvegarder la base, chiffrée")
    save.add_argument("directory", help="répertoire de destination")
    save.set_defaults(func=cmd_backup)
    restore = sub.add_parser("restore", help="restaurer une sauvegarde, services arrêtés")
    restore.add_argument("file")
    restore.add_argument("--check", action="store_true", help="vérifier sans restaurer")
    restore.set_defaults(func=cmd_restore)
    serve = sub.add_parser("serve", help="démarrer le serveur web")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8443)
    serve.set_defaults(func=cmd_serve)
    health = sub.add_parser("healthcheck", help="sonde du serveur web local")
    health.add_argument("--port", type=int, default=8443)
    health.set_defaults(func=cmd_healthcheck)
    worker = sub.add_parser("worker", help="démarrer le worker de tâches")
    worker.add_argument("--idle-seconds", type=float, default=2.0)
    worker.set_defaults(func=cmd_worker)
    schema = sub.add_parser("export-nir-schema", help="exporter le schéma JSON du NIR")
    schema.add_argument("--output", required=True, help="fichier de sortie")
    schema.set_defaults(func=cmd_export_nir_schema, needs_settings=False)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée : exécute la commande et traduit les erreurs en code retour 1."""
    os.umask(0o077)  # base de données et clés lisibles par le seul utilisateur applicatif
    args = build_parser().parse_args(argv)
    try:
        settings = load_settings() if getattr(args, "needs_settings", True) else None
        if settings is not None:
            configure_logging(settings.log_level)
        result: int = args.func(args, settings)
    except (FwauditError, OSError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    return result


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
