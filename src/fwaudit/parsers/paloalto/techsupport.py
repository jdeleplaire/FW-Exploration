"""Archive tech-support (``.tgz``) d'un pare-feu ou d'un Panorama, ou export groupé de Panorama.

L'archive est lue en flux et en mémoire. Un seul fichier de configuration est analysé, par le
parseur PAN-OS ou Panorama : la configuration fusionnée (locale et poussée par Panorama) si elle
est présente, sinon la configuration courante. Les sorties de commandes fournissent le modèle, la
version et, si elles y figurent, les compteurs d'utilisation des règles.

L'emplacement ``saved-configs`` est documenté par Palo Alto ; la disposition du tableau des
compteurs ne l'est pas : les colonnes sont repérées par leur titre (à confirmer, voir
``docs/PLAN.md``).

Sans sortie de commandes, une archive qui contient la configuration d'un Panorama et celle de ses
pare-feu est lue par :mod:`fwaudit.parsers.panorama.bundle`.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath
from typing import Final

from fwaudit.core.deadline import check_deadline
from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Context, Device, RuleHits, SecurityRule
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.parsers.archive import Selection, is_archive, select
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.paloalto.parser import PanosParser, is_panos_config
from fwaudit.parsers.panorama.bundle import console_file
from fwaudit.parsers.panorama.parser import PanoramaParser, parse_bundle
from fwaudit.vendors.paloalto import (
    PANORAMA_PARSER_NAME,
    TECHSUPPORT_PARSER_NAME,
    TECHSUPPORT_PARSER_VERSION,
)

#: Fichiers de configuration, du préféré au dernier recours.
MERGED: Final = ".merged-running-config.xml"
CONFIGURATIONS: Final = (MERGED, "merged-running-config.xml", "running-config.xml")
_TEXT_SUFFIXES: Final = (".txt", ".log")
#: Répertoire des sorties de commandes ; les journaux système, volumineux, ne sont pas lus.
_COMMAND_DIRECTORY: Final = "cli"
_HITS_COMMAND: Final = re.compile(
    r"show rule-hit-count vsys vsys-name (?P<vsys>\S+) rule-base (?P<base>\S+)"
)
_COMMAND: Final = re.compile(r"^\s*(?:\S+@\S+?)?>\s*show\s")
_FACT: Final = re.compile(r"^(?P<key>model|sw-version):\s*(?P<value>\S.{0,100}?)\s*$")
_NAME_COLUMN: Final = "Rule Name"
_COUNT_COLUMN: Final = "Hit Count"
_LAST_COLUMN: Final = "Last Hit Timestamp"
#: Un titre de colonne : des mots séparés par un seul espace.
_TITLE: Final = re.compile(r"\S+(?: \S+)*")


@dataclass
class CommandFacts:
    """Informations lues dans les sorties de commandes.

    Attributes:
        system: modèle et version, par clé de ``show system info``.
        hits: compteurs par (vsys, règle de sécurité).
        tables: nombre de tableaux de compteurs lus.
        unreadable: lignes de compteurs illisibles.
    """

    system: dict[str, str] = field(default_factory=dict)
    hits: dict[tuple[str, str], RuleHits] = field(default_factory=dict)
    tables: int = 0
    unreadable: int = 0


def _wanted(name: str) -> bool:
    """Vrai pour une configuration et pour une sortie de commandes."""
    path = PurePosixPath(name)
    return path.name in CONFIGURATIONS or (
        path.suffix in _TEXT_SUFFIXES and _COMMAND_DIRECTORY in path.parts[:-1]
    )


def _configurations(selection: Selection) -> list[str]:
    """Chemins des configurations PAN-OS, la préférée d'abord."""
    found = [
        name
        for name, content in selection.files.items()
        if PurePosixPath(name).name in CONFIGURATIONS and is_panos_config(content)
    ]
    return sorted(found, key=lambda n: (CONFIGURATIONS.index(PurePosixPath(n).name), len(n), n))


@dataclass(frozen=True)
class Columns:
    """Position des colonnes d'un tableau de compteurs, d'après la ligne de titres.

    Attributes:
        spans: début et fin de chaque colonne, par titre.
    """

    spans: dict[str, tuple[int, int | None]]

    @classmethod
    def read(cls, line: str) -> Columns | None:
        """Colonnes de la ligne de titres ``line``, ou ``None`` si ce n'en est pas une."""
        titles = [(m.group(), m.start()) for m in _TITLE.finditer(line)]
        names = [title for title, _ in titles]
        if _NAME_COLUMN not in names or _COUNT_COLUMN not in names:
            return None
        ends: list[int | None] = [start for _, start in titles[1:]]
        pairs = zip(titles, [*ends, None], strict=True)
        return cls({title: (start, end) for (title, start), end in pairs})

    def value(self, line: str, title: str) -> str:
        """Valeur de la colonne ``title``."""
        if title not in self.spans:
            return ""
        start, end = self.spans[title]
        return line[start:end].strip()


def _lines(content: bytes) -> Iterator[str]:
    for number, line in enumerate(content.decode("utf-8", "replace").splitlines()):
        if number % 10_000 == 0:
            check_deadline()
        yield line.expandtabs()


def read_commands(content: bytes, facts: CommandFacts) -> None:
    """Lit modèle, version et compteurs dans une sortie de commandes."""
    vsys: str | None = None
    columns: Columns | None = None
    for line in _lines(content):
        command = _HITS_COMMAND.search(line)
        if command is not None or _COMMAND.match(line):
            security = command is not None and command["base"] == "security"
            vsys = command["vsys"] if command is not None and security else None
            columns = None
        elif vsys is None:
            fact = _FACT.match(line)
            if fact is not None:
                facts.system.setdefault(fact["key"], fact["value"])
        elif columns is None:
            columns = Columns.read(line)
            facts.tables += columns is not None
        else:
            _read_hit(line, vsys, columns, facts)


def _read_hit(line: str, vsys: str, columns: Columns, facts: CommandFacts) -> None:
    """Une ligne du tableau ; une valeur illisible est comptée, jamais devinée."""
    if not line.strip() or set(line.strip()) <= {"-", " ", "="}:
        return
    name, count = columns.value(line, _NAME_COLUMN), columns.value(line, _COUNT_COLUMN)
    if not name or not (count.isascii() and count.isdecimal()):
        facts.unreadable += 1
        return
    last = columns.value(line, _LAST_COLUMN)
    facts.hits[vsys, name] = RuleHits(
        count=int(count), last_hit=None if last in {"", "-"} else last
    )


class TechSupportParser:
    """Parseur des archives PAN-OS et Panorama : tech-support et export groupé."""

    name = TECHSUPPORT_PARSER_NAME
    version = TECHSUPPORT_PARSER_VERSION
    vendor = Vendor.PALOALTO
    label = "Palo Alto, archive (tech-support ou export groupé de Panorama)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît une archive ; son contenu n'est lu que par le worker."""
        return is_archive(data)

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse une archive.

        Raises:
            ValidationError: archive piégée, illisible ou sans configuration PAN-OS.
        """
        selection = select(request.data, _wanted, request.archive_limits)
        found = _configurations(selection)
        bundle = _bundle(request, selection, known=bool(found))
        if bundle is not None:
            return parse_bundle(request, *bundle)
        if not found:
            msg = f"archive sans configuration PAN-OS ({', '.join(CONFIGURATIONS[1:])})"
            raise ValidationError(msg)
        content = selection.files[found[0]]
        panorama = PanoramaParser()
        parser = panorama if panorama.detect(content) else PanosParser()
        name = f"{request.filename}!{found[0]}"[:1024]
        result = parser.parse(replace(request, data=content, filename=name))
        facts = CommandFacts()
        for path, text in selection.files.items():
            if PurePosixPath(path).suffix in _TEXT_SUFFIXES:
                read_commands(text, facts)
        managed = result.document.meta.parser == PANORAMA_PARSER_NAME
        document, missing = _enrich(result.document, facts, managed=managed)
        # « parser » reste celui de la configuration : il dit comment lire le document.
        digest = hashlib.sha256(request.data).hexdigest()
        meta = document.meta.model_copy(update={"file_sha256": digest})
        issues = [*result.report.issues, *_issues(selection, found, facts, missing)]
        return ParseResult(
            document=document.model_copy(update={"meta": meta}),
            report=ConversionReport(issues=tuple(issues)),
        )


def _bundle(
    request: ParseRequest, selection: Selection, *, known: bool
) -> tuple[Selection, str] | None:
    """Contenu d'un export groupé et fichier de Panorama, ou ``None`` si ce n'en est pas un.

    Un tech-support se reconnaît à ses sorties de commandes. ``known`` : une configuration porte
    un nom connu ; une archive d'un seul Panorama se lit alors comme un tech-support.
    """
    if any(PurePosixPath(name).suffix in _TEXT_SUFFIXES for name in selection.files):
        return None
    full = select(request.data, lambda _name: True, request.archive_limits, is_panos_config)
    console = console_file(full.files)
    if console is None or (known and len(full.files) == 1):
        return None
    return full, console


def _enrich(
    document: NirDocument, facts: CommandFacts, *, managed: bool
) -> tuple[NirDocument, int]:
    """Ajoute modèle, version et compteurs ; retourne aussi le nombre de règles sans compteur.

    Dans un export Panorama, ces informations concernent Panorama, premier équipement du document.
    """
    missing = 0
    devices: list[Device] = []
    for index, device in enumerate(document.devices):
        update: dict[str, object] = {}
        if index == 0:
            update["model"] = facts.system.get("model", device.model)
            update["os_version"] = facts.system.get("sw-version", device.os_version)
        if facts.tables and not managed:
            contexts: list[Context] = []
            for context in device.contexts:
                counted, without = _count(context, facts)
                contexts.append(counted)
                missing += without
            update["contexts"] = tuple(contexts)
        devices.append(device.model_copy(update=update))
    return document.model_copy(update={"devices": tuple(devices)}), missing


def _count(context: Context, facts: CommandFacts) -> tuple[Context, int]:
    """Contexte dont les règles de sécurité portent leur compteur."""
    missing = 0
    rulebases = []
    for rulebase in context.rulebases:
        rules: list[SecurityRule] = []
        for rule in rulebase.rules:
            hits = facts.hits.get((context.name, rule.name))
            missing += hits is None
            rules.append(rule.model_copy(update={"hits": hits}))
        rulebases.append(rulebase.model_copy(update={"rules": tuple(rules)}))
    return context.model_copy(update={"rulebases": tuple(rulebases)}), missing


def _issues(
    selection: Selection, found: list[str], facts: CommandFacts, missing: int
) -> Iterator[ConversionIssue]:
    """Points propres à l'archive."""
    yield _issue(
        Severity.INFO,
        "archive.configuration",
        f"Archive de {selection.count} entrées ; configuration analysée : « {found[0]} ». "
        f"Autres configurations non lues : {', '.join(found[1:]) or 'aucune'}.",
    )
    if PurePosixPath(found[0]).name == CONFIGURATIONS[-1]:
        yield _issue(
            Severity.INFO,
            "archive.local-only",
            "Pas de configuration fusionnée dans l'archive : si Panorama gère ce pare-feu, ses "
            "règles et réglages poussés peuvent manquer.",
        )
    if selection.skipped:
        yield _issue(
            Severity.INFO,
            "archive.links",
            f"{len(selection.skipped)} lien(s) ou fichier(s) spéciaux ignorés, jamais suivis.",
        )
    if not facts.tables:
        yield _issue(
            Severity.INFO,
            "rule.hits-absent",
            "Compteurs d'utilisation des règles absents de l'archive : usage indéterminé.",
        )
    elif missing or facts.unreadable:
        yield _issue(
            Severity.WARNING,
            "rule.hits-partial",
            f"Compteurs : {missing} règle(s) sans valeur, {facts.unreadable} ligne(s) illisible(s) "
            "; leur usage est indéterminé.",
        )


def _issue(severity: Severity, feature: str, explanation: str) -> ConversionIssue:
    return ConversionIssue(feature=feature, severity=severity, explanation=explanation)
