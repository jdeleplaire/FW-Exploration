"""Analyse isolée d'un fichier de configuration dans un sous-processus borné (ADR-0008).

Pourquoi : un fichier importé est hostile par hypothèse. Son analyse (XML, plus tard formats texte)
s'exécute dans un **processus séparé**, lancé sans shell avec ``python -I`` (pas de variables
``PYTHON*``, pas de répertoire courant dans le chemin d'import) et un environnement vide, puis
borné par ``setrlimit`` (CPU, mémoire virtuelle, écriture de fichiers, descripteurs, processus
fils). Le parent tue l'enfant au-delà du délai.

Protocole, en JSON seulement (jamais ``pickle``) :
    * entrée standard : ``{"parser", "filename", "imported_at", "fingerprint_key", "data"}`` avec
      la clé en hexadécimal et le contenu en base64 ;
    * sortie standard : ``{"status": "ok", "document": …, "report": …}`` ou
      ``{"status": "error", "message": …}``.

L'enfant ne reçoit que la clé d'empreinte dérivée, jamais la clé maîtresse ; il n'a accès ni à la
base de données ni au réseau. Le parent revalide intégralement le NIR reçu.
"""

from __future__ import annotations

import base64
import binascii
import json
import resource

# Lancement sans shell, avec des arguments fixes (voir run_isolated).
import subprocess  # nosec B404
import sys
from dataclasses import dataclass
from datetime import datetime
from typing import IO, Any

from fwaudit.core.errors import ValidationError
from fwaudit.model import from_json, to_json
from fwaudit.model.document import NirDocument
from fwaudit.model.report import ConversionReport
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.registry import get_parser

MODULE = "fwaudit.imports.sandbox"
INTERNAL_ERROR = "erreur interne de l'analyseur"
# Descripteurs autorisés à l'enfant une fois ses modules chargés : entrée, sortie, erreur et marge.
MAX_CHILD_FDS = 16
MIB = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Limits:
    """Bornes d'exécution de l'analyse isolée.

    Attributes:
        timeout_seconds: Durée maximale en temps réel (le temps CPU est borné à l'identique).
        memory_mb: Mémoire virtuelle maximale de l'enfant.
    """

    timeout_seconds: int
    memory_mb: int


@dataclass(frozen=True, slots=True)
class IsolatedResult:
    """Résultat revalidé d'une analyse isolée.

    Attributes:
        document: NIR revalidé par le parent.
        report: Rapport d'analyse revalidé.
    """

    document: NirDocument
    report: ConversionReport


def encode_request(parser: str, request: ParseRequest) -> bytes:
    """Sérialise la demande d'analyse pour l'entrée standard de l'enfant."""
    payload = {
        "parser": parser,
        "filename": request.filename,
        "imported_at": request.imported_at.isoformat(),
        "fingerprint_key": request.fingerprint_key.hex(),
        "data": base64.b64encode(request.data).decode("ascii"),
    }
    return json.dumps(payload).encode("utf-8")


def decode_request(raw: bytes) -> tuple[str, ParseRequest]:
    """Désérialise la demande reçue par l'enfant.

    Raises:
        ValidationError: demande mal formée.
    """
    try:
        payload = json.loads(raw)
        request = ParseRequest(
            data=base64.b64decode(payload["data"], validate=True),
            filename=str(payload["filename"]),
            imported_at=datetime.fromisoformat(payload["imported_at"]),
            fingerprint_key=bytes.fromhex(payload["fingerprint_key"]),
        )
        parser = str(payload["parser"])
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        msg = "demande d'analyse mal formée"
        raise ValidationError(msg) from exc
    return parser, request


def analyse(raw: bytes) -> dict[str, Any]:
    """Traite une demande et retourne la réponse JSON de l'enfant (aucune exception ne s'échappe).

    Une erreur inattendue est rapportée sans détail : le message d'une exception interne pourrait
    contenir un extrait du fichier analysé.
    """
    try:
        name, request = decode_request(raw)
        result = get_parser(name).parse(request)
    except ValidationError as exc:
        return {"status": "error", "message": str(exc)}
    except Exception:
        return {"status": "error", "message": INTERNAL_ERROR}
    return {
        "status": "ok",
        "document": json.loads(to_json(result.document)),
        "report": result.report.model_dump(mode="json"),
    }


def serve(stdin: IO[bytes], stdout: IO[bytes]) -> None:
    """Lit une demande sur ``stdin`` et écrit la réponse sur ``stdout``."""
    response = analyse(stdin.read())
    stdout.write(json.dumps(response, ensure_ascii=False).encode("utf-8"))
    stdout.flush()


def apply_limits(limits: Limits) -> None:
    """Borne le processus courant (appelée dans l'enfant, après le chargement des modules)."""
    cpu = limits.timeout_seconds
    memory = limits.memory_mb * MIB
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (MAX_CHILD_FDS, MAX_CHILD_FDS))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def command(limits: Limits) -> list[str]:
    """Ligne de commande de l'enfant : interpréteur courant en mode isolé, arguments fixes."""
    return [
        sys.executable,
        "-I",
        "-m",
        MODULE,
        str(limits.timeout_seconds),
        str(limits.memory_mb),
    ]


def parse_response(stdout: bytes, returncode: int) -> IsolatedResult:
    """Interprète et **revalide** la réponse de l'enfant.

    Raises:
        ValidationError: analyse en échec, enfant interrompu ou réponse invalide.
    """
    try:
        response = json.loads(stdout)
    except ValueError:
        response = None
    if not isinstance(response, dict):
        msg = f"analyse interrompue : ressources dépassées ou arrêt anormal (code {returncode})"
        raise ValidationError(msg)
    if response.get("status") != "ok":
        raise ValidationError(str(response.get("message", INTERNAL_ERROR)))
    try:
        document = from_json(json.dumps(response["document"]))
        report = ConversionReport.model_validate(response["report"])
    except (KeyError, ValueError) as exc:
        msg = "réponse de l'analyseur invalide"
        raise ValidationError(msg) from exc
    return IsolatedResult(document, report)


def run_isolated(parser: str, request: ParseRequest, limits: Limits) -> IsolatedResult:
    """Analyse ``request`` avec le parseur ``parser`` dans un sous-processus borné.

    Raises:
        ValidationError: fichier refusé, délai dépassé, ressources dépassées ou réponse invalide.
    """
    try:
        # Sans shell ; commande fixe construite par command() ; entrée en JSON sur stdin.
        completed = subprocess.run(  # noqa: S603 # nosec B603
            command(limits),
            input=encode_request(parser, request),
            capture_output=True,
            timeout=limits.timeout_seconds,
            check=False,
            env={"LANG": "C.UTF-8"},
            cwd="/",
        )
    except subprocess.TimeoutExpired as exc:
        msg = f"analyse interrompue : délai de {limits.timeout_seconds} s dépassé"
        raise ValidationError(msg) from exc
    return parse_response(completed.stdout, completed.returncode)


def main(argv: list[str]) -> int:  # pragma: no cover - exécutée dans le sous-processus
    """Point d'entrée de l'enfant : bornes, puis traitement d'une demande."""
    apply_limits(Limits(timeout_seconds=int(argv[0]), memory_mb=int(argv[1])))
    serve(sys.stdin.buffer, sys.stdout.buffer)
    return 0


if __name__ == "__main__":  # pragma: no cover - exécutée dans le sous-processus
    sys.exit(main(sys.argv[1:]))
