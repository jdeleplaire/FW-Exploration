"""Commandes d'administration ``fwaudit`` (installation, exploitation).

Exemples :
    fwaudit generate-master-key /etc/fwaudit/master.key
    fwaudit migrate
    fwaudit create-admin --username admin --display-name "Administrateur"
    fwaudit verify-audit-log
    fwaudit serve --host 127.0.0.1 --port 8000
    fwaudit worker
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import socket
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from fwaudit.audit_runs.job import AUDIT_JOB, run_audit_job
from fwaudit.auth.admin import create_initial_admin
from fwaudit.conversion_runs.job import CONVERSION_JOB, run_conversion_job
from fwaudit.core.clock import SystemClock
from fwaudit.core.config import Settings, load_settings
from fwaudit.core.crypto import SecretBox, derive_key, generate_master_key, load_master_key
from fwaudit.core.errors import ConfigurationError, FwauditError
from fwaudit.core.logging import configure_logging
from fwaudit.db import audit_log, jobs
from fwaudit.db.engine import make_engine, make_session_factory, transaction
from fwaudit.db.migrate import upgrade
from fwaudit.imports.job import IMPORT_JOB, run_import_job
from fwaudit.model import NIR_VERSION, json_schema_text

log = logging.getLogger("fwaudit.cli")
# Gestionnaires de tâches par type ; complétés par les phases suivantes (logs, rapports).
JOB_HANDLERS: dict[str, jobs.JobHandler] = {
    IMPORT_JOB: run_import_job,
    AUDIT_JOB: run_audit_job,
    CONVERSION_JOB: run_conversion_job,
}
FINGERPRINT_PURPOSE = "secret-fingerprint"


def _required(settings: Settings | None) -> Settings:
    """Retourne les paramètres, chargés par :func:`main` pour toute commande qui en a besoin."""
    if settings is None:
        msg = "configuration non chargée"
        raise ConfigurationError(msg)
    return settings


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


def cmd_serve(args: argparse.Namespace, _settings: Settings | None) -> int:  # pragma: no cover
    """Démarre le serveur web (derrière nginx en production)."""
    import uvicorn  # noqa: PLC0415 - import tardif : inutile aux autres commandes

    uvicorn.run(
        "fwaudit.web.main:build_app",
        factory=True,
        host=args.host,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips="127.0.0.1",
        server_header=False,
        log_config=None,
    )
    return 0


def worker_keys(master_key: bytes) -> jobs.WorkerKeys:
    """Clés du worker : boîte de la clé maîtresse et clé d'empreinte dérivée."""
    return jobs.WorkerKeys(SecretBox(master_key), derive_key(master_key, FINGERPRINT_PURPOSE))


def run_worker_once(settings: Settings, worker_name: str, keys: jobs.WorkerKeys) -> bool:
    """Traite au plus une tâche ; retourne ``True`` si une tâche a été prise."""
    clock = SystemClock()
    with transaction(session_factory_for(settings)) as session:
        job = jobs.claim(session, clock, worker=worker_name)
        if job is None:
            return False
        handler = JOB_HANDLERS.get(job.kind)
        if handler is None:
            jobs.fail(session, clock, job, f"type de tâche inconnu : {job.kind}")
            return True
        context = jobs.JobContext(session, clock, settings, keys, job)
        try:
            jobs.complete(session, clock, job, handler(context))
        except FwauditError as exc:
            jobs.fail(session, clock, job, str(exc))
    return True


def cmd_worker(args: argparse.Namespace, settings: Settings | None) -> int:  # pragma: no cover
    """Boucle du worker : traite les tâches de la file (arrêt par signal)."""
    config = _required(settings)
    keys = worker_keys(load_master_key(config.master_key_file))
    name = f"{socket.gethostname()}:{os.getpid()}"
    log.info("worker démarré", extra={"worker": name})
    while True:
        if not run_worker_once(config, name, keys):
            time.sleep(args.idle_seconds)


def cmd_export_nir_schema(args: argparse.Namespace, _settings: Settings | None) -> int:
    """Écrit le schéma JSON du NIR courant (``docs/nir/schema-<version>.json`` par défaut)."""
    path = Path(args.output or f"docs/nir/schema-{NIR_VERSION}.json")
    path.write_text(json_schema_text(), encoding="utf-8")
    print(f"Schéma NIR {NIR_VERSION} écrit : {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construit l'analyseur des arguments de la ligne de commande."""
    parser = argparse.ArgumentParser(prog="fwaudit", description="Administration de fwaudit.")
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
    serve = sub.add_parser("serve", help="démarrer le serveur web")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(func=cmd_serve)
    worker = sub.add_parser("worker", help="démarrer le worker de tâches")
    worker.add_argument("--idle-seconds", type=float, default=2.0)
    worker.set_defaults(func=cmd_worker)
    schema = sub.add_parser("export-nir-schema", help="exporter le schéma JSON du NIR")
    schema.add_argument("--output", help="fichier de sortie")
    schema.set_defaults(func=cmd_export_nir_schema, needs_settings=False)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée : exécute la commande et traduit les erreurs en code retour 1."""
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
