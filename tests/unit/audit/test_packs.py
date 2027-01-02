"""Constats attendus des packs livrés sur les fixtures synthétiques.

Chaque règle livrée doit être vérifiée par au moins un cas : sur la fixture d'audit PAN-OS, ou,
pour les règles qu'un import PAN-OS ne permet pas d'évaluer (faits non modélisés par le parseur),
sur un NIR modifié à la main.
"""

from datetime import timedelta

import pytest

from fwaudit.audit.engine import evaluate
from fwaudit.audit.loader import RulePack
from fwaudit.audit.result import Status
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import RuleHits

from .conftest import (
    IMPORTED_AT,
    NOW,
    PAN_FIXTURES,
    SYNTHETIC,
    parse_file,
    replace_context,
    replace_meta,
)

CLEANUP_CASES = SYNTHETIC / "audit" / "cleanup_cases.xml"
EXPECTED_AUDIT_CASES = {
    ("ANSSI-ADM-001", "ethernet1/2"),
    ("ANSSI-ADM-002", "administration"),
    ("ANSSI-ADM-003", "administration"),
    ("ANSSI-FLT-001", "tout-ouvert"),
    ("ANSSI-FLT-002", "web-tous-ports"),
    ("ANSSI-FLT-003", "https-partout"),
    ("ANSSI-FLT-004", "tout-ouvert"),
    ("ANSSI-FLT-005", "security"),
    ("ANSSI-FLT-006", "ancienne-regle"),
    ("ANSSI-FLT-007", "tout-ouvert"),
    ("ANSSI-FLT-009", "regle-masquee"),
    ("ANSSI-FLT-010", "smb-entrant"),
    ("ANSSI-FLT-010", "tout-ouvert"),
    ("ANSSI-FLT-011", "adresse-inutilisee"),
    ("ANSSI-FLT-012", "service-inutilise"),
    ("PAN-BP-001", "tout-ouvert"),
    ("PAN-BP-002", "tout-ouvert"),
    ("PAN-BP-003", "web-tous-ports"),
    ("PAN-BP-004", "admin"),
    ("PAN-BP-005", "tout-ouvert"),
}
# AAA et syslog : non modélisés par le parseur PAN-OS, donc indéterminés sur un import.
NOT_EVALUABLE_ON_PANOS = {"ANSSI-ADM-004", "ANSSI-LOG-001"}
# Contrôles exercés par :func:`test_new_controls`, sur une configuration construite pour eux.
EXERCISED_BELOW = {
    "ANSSI-FLT-008",
    "ANSSI-FLT-013",
    "ANSSI-FLT-014",
    "ANSSI-FLT-015",
    "ANSSI-FLT-016",
    "FWA-VPN-001",
}


def findings(document: NirDocument, packs: list[RulePack]) -> set[tuple[str, str]]:
    result = evaluate(document, packs, now=NOW)
    assert all(o.error is None for o in result.controls)
    return {(f.rule_id, f.element_name) for f in result.of_status(Status.NON_COMPLIANT)}


def test_audit_cases_fixture(packs: list[RulePack], audit_cases: NirDocument) -> None:
    assert findings(audit_cases, packs) == EXPECTED_AUDIT_CASES


def test_every_shipped_rule_is_exercised(packs: list[RulePack]) -> None:
    shipped = {r.id for p in packs for r in p.rules}
    exercised = {rule_id for rule_id, _ in EXPECTED_AUDIT_CASES}
    assert shipped == exercised | NOT_EVALUABLE_ON_PANOS | EXERCISED_BELOW
    assert not exercised & NOT_EVALUABLE_ON_PANOS


def test_rules_not_evaluable_on_panos(packs: list[RulePack], audit_cases: NirDocument) -> None:
    """Avec un parseur qui modélise AAA, syslog et dates de plages, ces règles se déclenchent."""
    document = replace_meta(parse_file(PAN_FIXTURES / "multi_vsys.xml"), parser="synthetic")
    context = next(c for c in document.devices[0].contexts if c.name == "vsys1")
    schedules = tuple(
        s.model_copy(update={"end": IMPORTED_AT - timedelta(days=30)}) for s in context.schedules
    )
    document = replace_context(document, "vsys1", schedules=schedules)
    found = findings(document, packs)
    assert ("ANSSI-FLT-008", "admin-interne") in found
    assert ("ANSSI-ADM-004", "administration") in found
    assert ("ANSSI-LOG-001", "administration") in found
    assert not {r for r, _ in findings(audit_cases, packs)} & NOT_EVALUABLE_ON_PANOS


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        (
            "multi_vsys.xml",
            {
                ("PAN-BP-004", "admin"),
                ("ANSSI-ADM-002", "administration"),
                ("ANSSI-FLT-005", "security"),
                ("ANSSI-FLT-006", "dns-sortant"),
                ("ANSSI-FLT-007", "admin-interne"),
                ("ANSSI-FLT-007", "rejet-final"),
                ("ANSSI-FLT-007", "lab-dns"),
                ("ANSSI-FLT-011", "grp-dynamique"),
                ("ANSSI-FLT-011", "impairs"),
                ("ANSSI-FLT-011", "lan-mal-ecrit"),
                ("ANSSI-FLT-011", "site-mise-a-jour"),
            },
        ),
        (
            "single_vsys.xml",
            {
                ("ANSSI-ADM-003", "administration"),
                ("ANSSI-FLT-005", "security"),
                ("ANSSI-FLT-007", "snmp-supervision"),
                ("ANSSI-FLT-007", "zone-fantome"),
                ("ANSSI-FLT-012", "sg-vide-ref"),
            },
        ),
    ],
)
def test_parser_fixtures(
    packs: list[RulePack], fixture: str, expected: set[tuple[str, str]]
) -> None:
    assert findings(parse_file(PAN_FIXTURES / fixture), packs) == expected


def test_secondary_vsys_is_not_reported_without_ntp(packs: list[RulePack]) -> None:
    """Régression : l'administration globale PAN-OS n'est décrite que dans le premier vsys."""
    result = evaluate(parse_file(PAN_FIXTURES / "edge_cases.xml"), packs, now=NOW)
    ntp = [f for f in result.of_status(Status.NON_COMPLIANT) if f.rule_id == "ANSSI-ADM-003"]
    assert [f.context for f in ntp] == ["vsys1"]


def test_panorama_export_is_audited_per_firewall(packs: list[RulePack]) -> None:
    """Pare-feu gérés et Panorama sont audités ; un objet hérité n'est jamais « inutilisé »."""
    document = parse_file(SYNTHETIC / "parsers" / "panorama" / "panorama.xml")
    result = evaluate(document, packs, now=NOW)
    failed = result.of_status(Status.NON_COMPLIANT)
    found = {(f.rule_id, f.device, f.element_name) for f in failed}
    (telnet,) = [
        f for f in failed if f.rule_id == "ANSSI-ADM-001"
    ]  # via un template, compté une fois
    assert telnet.element_name == "ethernet1/2" and len(telnet.affected) == 2
    assert any(device == "panorama-lab" for _, device, _ in found)
    assert not [
        f
        for f in result.of_status(Status.NON_COMPLIANT)
        if f.rule_id in {"ANSSI-FLT-011", "ANSSI-FLT-012"}
    ]
    assert any("paloalto.panorama" in note for note in result.notes)


def test_new_controls(packs: list[RulePack]) -> None:
    """Redondance par réunion, plages ponctuelles, doublons, usage incertain, VPN, compteurs."""
    document = parse_file(CLEANUP_CASES)
    context = document.devices[0].contexts[0]
    base = context.rulebases[0]
    counts = {"moitie-basse": 0, "moitie-haute": 12}  # compteurs d'une archive tech-support
    rules = tuple(
        r.model_copy(update={"hits": RuleHits(count=counts[r.name])}) if r.name in counts else r
        for r in base.rules
    )
    bases = (base.model_copy(update={"rules": rules}), *context.rulebases[1:])
    result = evaluate(replace_context(document, "vsys1", rulebases=bases), packs, now=NOW)

    def of(status: Status) -> set[tuple[str, str]]:
        return {
            (f.rule_id, f.element_name)
            for f in result.of_status(status)
            if f.rule_id in EXERCISED_BELOW | {"ANSSI-FLT-011"}
        }

    assert of(Status.NON_COMPLIANT) == {
        ("ANSSI-FLT-008", "campagne-terminee"),
        ("ANSSI-FLT-011", "par-etiquette"),
        ("ANSSI-FLT-011", "reseau-copie"),
        ("ANSSI-FLT-013", "reunion-redondante"),
        ("ANSSI-FLT-014", "moitie-basse"),
        ("ANSSI-FLT-015", "reseau-copie"),
        ("ANSSI-FLT-016", "doublon-web"),
        ("FWA-VPN-001", "vpn-ancien"),
    }
    assert of(Status.UNDETERMINED) == {
        ("ANSSI-FLT-008", "campagne-illisible"),
        ("ANSSI-FLT-011", "etiquete"),  # peut entrer dans le groupe dynamique
        ("ANSSI-FLT-013", "campagne-illisible"),  # deux plages horaires différentes
        ("ANSSI-FLT-013", "vers-nom"),  # un nom de domaine peut être dans le réseau
    }
    redundant = next(f for f in result.findings if f.rule_id == "ANSSI-FLT-013")
    proof = {e.label: e.value for e in redundant.evidence}
    assert proof["Règles précédentes"] == "moitie-basse, moitie-haute"


def test_never_used_requires_counters(packs: list[RulePack], audit_cases: NirDocument) -> None:
    """Sans compteur dans l'import, « jamais utilisée » ne s'applique à aucune règle."""
    control = next(
        c for c in evaluate(audit_cases, packs, now=NOW).controls if c.rule_id == "ANSSI-FLT-014"
    )
    assert control.status is Status.NOT_APPLICABLE and control.examined == 0
