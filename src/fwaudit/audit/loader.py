"""Chargement et validation des packs de règles d'audit (répertoires ``rules/<pack>/``).

Un pack contient un manifeste ``pack.yaml`` et un fichier YAML par règle. Les fichiers sont lus
avec ``yaml.safe_load`` uniquement (aucune construction d'objet Python), bornés en taille, puis
validés par le schéma Pydantic et par des contrôles de cohérence : faits connus du sujet,
opérateurs compatibles, extensions réservées aux règles ``vendor_specific``, services valides,
identifiants uniques. Un pack invalide est refusé en entier, avec la liste des problèmes.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError as PydanticValidationError

from fwaudit.audit.conditions import SUPPORTED_OPERATORS, service_of
from fwaudit.audit.facts import CATALOG, OPERATORS, FactType
from fwaudit.audit.rules import AuditRule, Comparison, PackManifest, iter_comparisons
from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor
from fwaudit.model.document import NIR_VERSION

MANIFEST = "pack.yaml"
MAX_FILE_BYTES = 64 * 1024
MAX_RULES = 500
VENDORS = frozenset({"any", *(v.value for v in Vendor)})


@dataclass(frozen=True, slots=True)
class RulePack:
    """Pack de règles validé.

    Attributes:
        manifest: manifeste du pack.
        rules: règles, triées par identifiant.
    """

    manifest: PackManifest
    rules: tuple[AuditRule, ...]


class PackError(ValidationError):
    """Pack de règles invalide ; le message liste tous les problèmes trouvés."""


def read_yaml(path: Path) -> dict[str, Any]:
    """Lit un fichier YAML borné en taille ; il doit contenir une table.

    Raises:
        PackError: fichier trop gros, YAML invalide ou contenu qui n'est pas une table.
    """
    if path.stat().st_size > MAX_FILE_BYTES:
        raise PackError(f"{path.name} : fichier trop volumineux")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise PackError(f"{path.name} : YAML invalide") from exc
    if not isinstance(data, dict):
        raise PackError(f"{path.name} : une table YAML est attendue")
    return data


def _short(exc: PydanticValidationError) -> str:
    return " ; ".join(f"{'.'.join(map(str, e['loc']))} : {e['msg']}" for e in exc.errors()[:5])


def comparison_problems(rule: AuditRule, comparison: Comparison) -> list[str]:
    """Problèmes d'une comparaison : fait inconnu, opérateur incompatible, service invalide."""
    facts = CATALOG[rule.condition.subject]
    fact_type = facts.get(comparison.fact)
    if fact_type is None:
        return [f"fait inconnu pour {rule.condition.subject.value} : {comparison.fact}"]
    operator, argument = comparison.operator
    problems: list[str] = []
    if operator not in OPERATORS[fact_type] or operator not in SUPPORTED_OPERATORS:
        problems.append(
            f"opérateur {operator} non permis sur {comparison.fact} ({fact_type.value})"
        )
    if fact_type is FactType.EXTENSIONS and not rule.vendor_specific:
        problems.append(f"{comparison.fact} réservé aux règles vendor_specific")
    if operator == "overlaps":
        for spec in argument:
            try:
                service_of(spec)
            except ValueError as exc:
                problems.append(str(exc))
    return problems


def rule_problems(rule: AuditRule, manifest: PackManifest) -> list[str]:
    """Problèmes de cohérence d'une règle validée par le schéma."""
    problems = [
        p for c in iter_comparisons(rule.condition.match) for p in comparison_problems(rule, c)
    ]
    if rule.referential is not manifest.referential:
        problems.append(f"référentiel {rule.referential.value} ≠ pack {manifest.referential.value}")
    unknown = set(rule.vendors) - VENDORS
    if unknown:
        problems.append(f"constructeurs inconnus : {', '.join(sorted(unknown))}")
    return [f"{rule.id} : {p}" for p in problems]


def _load_rule(path: Path, manifest: PackManifest) -> tuple[AuditRule | None, list[str]]:
    try:
        rule = AuditRule.model_validate(read_yaml(path))
    except PackError as exc:
        return None, [str(exc)]
    except (PydanticValidationError, ValueError) as exc:
        detail = _short(exc) if isinstance(exc, PydanticValidationError) else str(exc)
        return None, [f"{path.name} : {detail}"]
    return rule, rule_problems(rule, manifest)


def load_pack(directory: Path) -> RulePack:
    """Charge et valide le pack du répertoire ``directory``.

    Raises:
        PackError: manifeste absent ou invalide, règle invalide, identifiants en double.
    """
    try:
        manifest = PackManifest.model_validate(read_yaml(directory / MANIFEST))
    except FileNotFoundError as exc:
        raise PackError(f"{directory.name} : {MANIFEST} absent") from exc
    except PydanticValidationError as exc:
        raise PackError(f"{directory.name}/{MANIFEST} : {_short(exc)}") from exc
    problems: list[str] = []
    if manifest.id != directory.name:
        problems.append(f"identifiant {manifest.id} ≠ répertoire {directory.name}")
    if int(NIR_VERSION.split(".")[0]) not in manifest.nir:
        problems.append(f"NIR {NIR_VERSION} non pris en charge (pack : {list(manifest.nir)})")
    files = sorted(p for p in directory.glob("*.yaml") if p.name != MANIFEST)
    if len(files) > MAX_RULES:
        problems.append(f"plus de {MAX_RULES} règles")
    rules: dict[str, AuditRule] = {}
    for path in files[:MAX_RULES]:
        rule, found = _load_rule(path, manifest)
        problems.extend(found)
        if rule is not None and rule.id in rules:
            problems.append(f"identifiant en double : {rule.id}")
        elif rule is not None:
            rules[rule.id] = rule
    if problems:
        raise PackError(f"pack {directory.name} invalide : " + " | ".join(problems))
    return RulePack(manifest, tuple(rules[k] for k in sorted(rules)))


def load_packs(root: Path, only: Iterable[str] | None = None) -> list[RulePack]:
    """Charge tous les packs de ``root`` (ou seulement ceux de ``only``), triés par identifiant.

    Raises:
        PackError: répertoire absent, pack invalide ou identifiant de règle commun à deux packs.
    """
    if not root.is_dir():
        raise PackError(f"répertoire des règles introuvable : {root}")
    wanted = set(only) if only is not None else None
    directories = sorted(d for d in root.iterdir() if d.is_dir() and (d / MANIFEST).is_file())
    packs = [load_pack(d) for d in directories if wanted is None or d.name in wanted]
    if wanted is not None and wanted - {p.manifest.id for p in packs}:
        raise PackError(
            f"packs introuvables : {', '.join(sorted(wanted - {p.manifest.id for p in packs}))}"
        )
    seen: dict[str, str] = {}
    for pack in packs:
        for rule in pack.rules:
            if rule.id in seen:
                raise PackError(
                    f"règle {rule.id} présente dans {seen[rule.id]} et {pack.manifest.id}"
                )
            seen[rule.id] = pack.manifest.id
    return packs
