"""Archive de Panorama : sa configuration et celle de chacun de ses pare-feu.

Panorama la produit par « Export Panorama and devices config bundle ». Le nom des fichiers qu'elle
contient n'est pas documenté : une configuration se reconnaît à son contenu, et un pare-feu à son
numéro de série dans le chemin, à défaut à son nom d'hôte. Un fichier non rattaché est analysé comme
un pare-feu autonome. Chaque écart est signalé.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Final

from fwaudit.core.errors import ValidationError
from fwaudit.model.policy import Device
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.parsers.archive import Selection
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.paloalto.builder import ParseState
from fwaudit.parsers.paloalto.parser import PANORAMA_MARKERS, read_devices
from fwaudit.parsers.panorama.layout import Layout
from fwaudit.parsers.panorama.local import LocalConfig, read_local, read_root
from fwaudit.parsers.panorama.templates import declared_hostname

_HOSTNAME: Final = re.compile(rb"<hostname>\s*([^<]{1,255}?)\s*</hostname>")
#: Noms de fichiers cités au plus dans un point du rapport.
_MAX_NAMES: Final = 10


def console_file(files: dict[str, bytes]) -> str | None:
    """Fichier de Panorama lui-même, ou ``None``.

    S'il y en a plusieurs, le plus complet : celui qui a des device groups, puis des templates, puis
    le plus gros.
    """
    found = [name for name, data in files.items() if PANORAMA_MARKERS.search(data)]
    if not found:
        return None
    return max(
        found,
        key=lambda n: (
            b"<device-group>" in files[n],
            b"<template>" in files[n],
            len(files[n]),
            n,
        ),
    )


def _names(names: Iterable[str]) -> str:
    """Liste courte de noms de fichiers."""
    listed = sorted(names)
    extra = len(listed) - _MAX_NAMES
    text = ", ".join(f"« {name[:200]} »" for name in listed[:_MAX_NAMES])
    return f"{text} et {extra} autres" if extra > 0 else text


@dataclass
class FirewallFiles:
    """Configurations de pare-feu d'une archive, rattachées à leur numéro de série.

    Chaque fichier n'est lu qu'au moment de construire son pare-feu, puis oublié : un seul arbre
    de pare-feu est en mémoire à la fois.

    Attributes:
        request: demande d'analyse de l'archive.
        files: contenu par chemin, hors configuration de Panorama.
        by_serial: chemin du fichier de chaque pare-feu reconnu.
        masked: secrets remplacés dans les fichiers lus.
    """

    request: ParseRequest
    files: dict[str, bytes]
    by_serial: dict[str, str] = field(default_factory=dict)
    masked: int = 0

    def assign(self, state: ParseState, layout: Layout, serials: Iterable[str]) -> None:
        """Rattache chaque fichier à un pare-feu connu de Panorama."""
        known = list(serials)
        matched: dict[str, list[str]] = defaultdict(list)
        for path in self.files:
            cited = _cited(path, known)
            if len(cited) == 1:
                matched[cited[0]].append(path)
        self.by_serial = {serial: paths[0] for serial, paths in matched.items() if len(paths) == 1}
        for serial, paths in matched.items():
            if len(paths) > 1:
                best = max(paths, key=lambda p: (len(self.files[p]), p))
                self.by_serial[serial] = best
                for path in paths:
                    if path != best:
                        del self.files[path]
                state.issue(
                    Severity.WARNING,
                    "bundle.several",
                    f"Pare-feu « {serial} » : plusieurs configurations. La plus complète est "
                    f"analysée : « {best} ». Non lues : {_names(set(paths) - {best})}.",
                )
        self._assign_by_name(layout, [s for s in known if s not in self.by_serial])
        missing = [serial for serial in known if serial not in self.by_serial]
        if missing:
            state.issue(
                Severity.WARNING,
                "bundle.missing",
                f"{len(missing)} pare-feu sans configuration dans l'archive, analysés d'après "
                f"Panorama seul : {_names(missing)}.",
            )

    def _assign_by_name(self, layout: Layout, serials: list[str]) -> None:
        """Rattache par nom d'hôte, si un seul fichier et un seul pare-feu le portent."""
        taken = set(self.by_serial.values())
        paths: dict[str, list[str]] = defaultdict(list)
        for path, data in self.files.items():
            names = {m.decode("utf-8", "replace") for m in _HOSTNAME.findall(data)}
            if path not in taken and len(names) == 1:
                paths[names.pop()].append(path)
        owners: dict[str, list[str]] = defaultdict(list)
        for serial in serials:
            name = declared_hostname(layout, serial)
            if name is not None:
                owners[name].append(serial)
        for name, found in owners.items():
            if len(found) == 1 and len(paths.get(name, ())) == 1:
                self.by_serial[found[0]] = paths[name][0]

    def take(self, state: ParseState, serial: str) -> LocalConfig | None:
        """Configuration propre de ``serial``, lue maintenant, ou ``None``."""
        path = self.by_serial.get(serial)
        if path is None:
            return None
        try:
            root = read_root(self.files.pop(path), self.request.max_elements)
        except ValidationError as error:
            self._unreadable(state, path, error, "pare-feu analysé d'après Panorama seul")
            return None
        config = read_local(state, root, f"{self.request.filename}!{path}"[:1024], serial)
        self.masked += config.masked
        return config

    def others(self, state: ParseState) -> Iterator[Device]:
        """Pare-feu des fichiers non rattachés, lus comme des pare-feu autonomes."""
        for path in sorted(self.files):
            data = self.files.pop(path)
            if PANORAMA_MARKERS.search(data):
                state.issue(
                    Severity.WARNING,
                    "bundle.console",
                    f"« {path} » : autre configuration de Panorama, non lue.",
                )
                continue
            try:
                root = read_root(data, self.request.max_elements)
                issues: list[ConversionIssue] = []
                devices = read_devices(
                    root,
                    f"{self.request.filename}!{path}"[:1024],
                    self.request.fingerprint_key,
                    issues,
                    default_name=path[:255],
                )
            except ValidationError as error:
                self._unreadable(state, path, error, "pare-feu non audité")
                continue
            state.issues.extend(issues)
            state.issue(
                Severity.WARNING,
                "bundle.standalone",
                f"« {path} » : aucun pare-feu connu de Panorama ne correspond (numéro de série "
                "dans le nom du fichier, ou nom d'hôte). Analysé seul, sans héritage.",
            )
            yield from devices

    @staticmethod
    def _unreadable(state: ParseState, path: str, error: ValidationError, effect: str) -> None:
        state.issue(
            Severity.LOSS, "bundle.unreadable", f"« {path} » illisible ({error}) : {effect}."
        )


def _cited(path: str, serials: list[str]) -> list[str]:
    """Numéros de série cités en entier dans un chemin."""
    return [
        serial
        for serial in serials
        if serial in path and re.search(rf"(?<![^\W_]){re.escape(serial)}(?![^\W_])", path)
    ]


def selection_issues(selection: Selection, console: str) -> Iterator[ConversionIssue]:
    """Points propres à l'archive."""
    count = len(selection.files)
    yield ConversionIssue(
        feature="bundle.content",
        severity=Severity.INFO,
        explanation=f"Archive de {selection.count} entrées : configuration de Panorama "
        f"« {console} » et {count} configuration(s) de pare-feu.",
    )
    if selection.rejected:
        nested = [n for n in selection.rejected if PurePosixPath(n).suffix in {".tgz", ".gz"}]
        yield ConversionIssue(
            feature="bundle.ignored",
            severity=Severity.WARNING if nested else Severity.INFO,
            explanation=f"{len(selection.rejected)} fichier(s) ne sont pas une configuration "
            f"PAN-OS, non lus : {_names(selection.rejected)}.",
        )
    if selection.skipped:
        yield ConversionIssue(
            feature="archive.links",
            severity=Severity.INFO,
            explanation=f"{len(selection.skipped)} lien(s) ou fichier(s) spéciaux ignorés, jamais "
            "suivis.",
        )
