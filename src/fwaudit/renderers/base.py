"""Contrat commun des renderers : NIR vers configuration native (ADR-0004).

Un renderer **n'envoie jamais** rien à un équipement : il produit un texte exporté, accompagné
d'un rapport des pertes et des points à reprendre (secrets absents, éléments non traduisibles).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fwaudit.model.addresses import NONE, AddressSet
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.index import ContextIndex
from fwaudit.model.policy import (
    AddressSpace,
    Context,
    MatchScope,
    NatRule,
    NatType,
    SecurityRule,
)
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.vendors import checkpoint, cisco


@dataclass(frozen=True)
class RenderResult:
    """Sortie d'un renderer.

    Attributes:
        text: configuration native produite.
        filename: nom de fichier suggéré pour l'export.
        media_type: type MIME du texte.
        report: pertes et points à reprendre.
    """

    text: str
    filename: str
    media_type: str
    report: ConversionReport


def layered_policy_issues(context: Context) -> list[ConversionIssue]:
    """Points bloquants d'une politique à couches rendue dans une liste de règles unique.

    Mettre bout à bout des couches ordonnées change le sens de la politique : le trafic accepté par
    la première ne passerait plus par les suivantes. Une règle dont le NIR ne porte qu'une
    approximation ne doit pas non plus être convertie sans revue (ADR-0017).
    """
    issues = [
        ConversionIssue(
            element_id=rulebase.id,
            feature="policy.ordered_layers",
            severity=Severity.BLOCKING,
            explanation=f"« {rulebase.name} » est une couche complémentaire : tout trafic doit "
            "aussi être accepté par la première. Mise à la suite, elle n'a plus d'effet sur ce "
            "trafic ; la politique est à réécrire.",
        )
        for rulebase in context.rulebases
        if rulebase.vendor_extensions.get(checkpoint.EXT_COMPLEMENTARY)
    ]
    for rule in (rule for rulebase in context.rulebases for rule in rulebase.rules):
        notes = [
            note
            for key in (checkpoint.EXT_APPROXIMATED, cisco.EXT_APPROXIMATED)
            for note in checkpoint.as_strings(rule.vendor_extensions.get(key))
        ]
        if notes:
            issues.append(
                ConversionIssue(
                    element_id=rule.id,
                    feature="policy.approximated",
                    severity=Severity.BLOCKING,
                    explanation=f"Règle « {rule.name} » : critères d'origine non représentés "
                    f"exactement ({', '.join(notes)}), à reprendre à la main.",
                )
            )
    return issues


def foreign_policy_issues(context: Context, target: AddressSpace) -> list[ConversionIssue]:
    """Points bloquants quand la sémantique d'origine diffère de celle du format cible (ADR-0018).

    Args:
        context: contexte à rendre.
        target: espace d'adresses dans lequel le format cible écrit ses règles.
    """
    issues = _address_space_issues(context, target)
    permits = checkpoint.as_strings(context.vendor_extensions.get(cisco.EXT_IMPLICIT_PERMIT))
    if permits and target is AddressSpace.PRE_NAT:
        issues.append(
            ConversionIssue(
                element_id=context.id,
                feature="policy.security_level",
                severity=Severity.BLOCKING,
                explanation="Trafic permis par le seul niveau de sécurité ASA, sans règle à "
                f"convertir : {' ; '.join(permits)}. Écrire les règles voulues.",
            )
        )
    if target is AddressSpace.PRE_NAT:
        issues.extend(
            ConversionIssue(
                element_id=rulebase.id,
                feature="policy.outbound_acl",
                severity=Severity.BLOCKING,
                explanation=f"« {rulebase.name} » filtre en sortie d'interface : tout trafic doit "
                "aussi être accepté à l'entrée. Mise à la suite, elle change de sens ; la "
                "politique est à réécrire.",
            )
            for rulebase in context.rulebases
            if rulebase.match_scope is MatchScope.INTERFACE_OUT
        )
        issues.extend(
            ConversionIssue(
                element_id=block.id,
                feature="policy.unreadable",
                severity=Severity.BLOCKING,
                explanation=f"« {block.text[:200]} » : entrée non comprise à l'import, absente de "
                "la politique convertie. À ajouter à la main, à sa place.",
            )
            for block in context.unparsed
            if block.vendor_extensions.get(cisco.EXT_BLOCK) == cisco.BLOCK_ACE
            and " remark " not in block.text.split("\n")[0]
        )
    return issues


def _address_space_issues(context: Context, target: AddressSpace) -> list[ConversionIssue]:
    """Règles visant une adresse traduite, écrites dans l'autre espace d'adresses."""
    index = ContextIndex(context)
    spaces = [
        pair
        for rulebase in context.nat_rulebases
        for rule in rulebase.rules
        if rule.enabled
        for pair in _translated_destinations(rule, index)
    ]
    issues: list[ConversionIssue] = []
    rules = [rule for rulebase in context.rulebases for rule in rulebase.rules]
    for rule in rules if spaces else ():
        if rule.address_space is target or not _targets_translated(rule, spaces, index):
            continue
        written = "après" if rule.address_space is AddressSpace.POST_NAT else "avant"
        issues.append(
            ConversionIssue(
                element_id=rule.id,
                feature="policy.address_space",
                severity=Severity.BLOCKING,
                explanation=f"Règle « {rule.name} » : sa destination est traduite par le NAT et "
                f"écrite avec l'adresse {written} traduction ; le format cible attend l'autre. "
                "Remplacer la destination.",
            )
        )
    return issues


def _translated_destinations(
    rule: NatRule, index: ContextIndex
) -> list[tuple[AddressSet, AddressSet]]:
    """Couples (adresse avant traduction, adresse réelle) d'une règle NAT."""
    pairs: list[tuple[AddressSet, AddressSet]] = []
    if rule.translated_destination_id is not None and rule.original_destinations != "any":
        real = index.resolve_addresses((rule.translated_destination_id,))
        pairs.append((index.resolve_addresses(rule.original_destinations), real))
    both_ways = rule.nat_type is NatType.BIDIRECTIONAL and rule.original_sources != "any"
    if both_ways and rule.translated_source_id is not None:
        mapped = index.resolve_addresses((rule.translated_source_id,))
        pairs.append((mapped, index.resolve_addresses(rule.original_sources)))
    return [(before, real) for before, real in pairs if before != real]


def _targets_translated(
    rule: SecurityRule, spaces: list[tuple[AddressSet, AddressSet]], index: ContextIndex
) -> bool:
    """Vrai si la destination de la règle recouvre une adresse traduite, dans son espace."""
    if rule.destinations == "any":
        return False
    destinations = index.resolve_addresses(rule.destinations)
    side = 1 if rule.address_space is AddressSpace.POST_NAT else 0
    covered = NONE
    for pair in spaces:
        covered = covered.union(pair[side])
    return destinations.overlaps(covered)


class Renderer(Protocol):
    """Renderer vers un format de configuration."""

    name: str
    vendor: Vendor

    def render(self, document: NirDocument) -> RenderResult:
        """Produit la configuration native du document."""
        ...  # pragma: no cover - protocole
