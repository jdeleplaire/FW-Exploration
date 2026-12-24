"""Constats attendus des packs livrés sur les fixtures synthétiques.

Chaque règle livrée doit être vérifiée par au moins un cas : sur la fixture d'audit PAN-OS, ou,
pour les règles qu'un import PAN-OS ne permet pas d'évaluer (faits non modélisés par le parseur),
sur un NIR modifié à la main.
"""

from datetime import timedelta
from pathlib import Path

import pytest

from fwaudit.audit.engine import evaluate
from fwaudit.audit.loader import RulePack
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Action

from .conftest import (
    IMPORTED_AT,
    NOW,
    PAN_FIXTURES,
    SYNTHETIC,
    parse_file,
    replace_context,
    replace_meta,
)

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
# Non évaluables sur un import PAN-OS (dates des plages horaires, AAA et syslog non modélisés).
NOT_EVALUABLE_ON_PANOS = {"ANSSI-FLT-008", "ANSSI-ADM-004", "ANSSI-LOG-001"}

# Vérifiées par les tests propres à Check Point, en fin de fichier.
CHECKPOINT_RULES = {"CP-BP-001", "CP-BP-002", "CP-BP-003"}
# Vérifiées par les tests propres à Cisco, en fin de fichier.
CISCO_RULES = {"CSCO-BP-001", "CSCO-BP-002", "CSCO-BP-003", "CSCO-BP-004"}
# Vérifiées par les tests propres à Juniper, en fin de fichier.
JUNIPER_RULES = {f"JNPR-BP-00{number}" for number in range(1, 6)}


def findings(document: NirDocument, packs: list[RulePack]) -> set[tuple[str, str]]:
    result = evaluate(document, packs, now=NOW)
    assert all(o.error is None for o in result.outcomes)
    return {(f.rule_id, f.element_name) for f in result.findings}


def test_audit_cases_fixture(packs: list[RulePack], audit_cases: NirDocument) -> None:
    assert findings(audit_cases, packs) == EXPECTED_AUDIT_CASES


def test_every_shipped_rule_is_exercised(packs: list[RulePack]) -> None:
    shipped = {r.id for p in packs for r in p.rules}
    exercised = {rule_id for rule_id, _ in EXPECTED_AUDIT_CASES}
    fortinet = {rule_id for rule_id, _, _ in EXPECTED_FORTIGATE if rule_id.startswith("FTNT-")}
    others = fortinet | CHECKPOINT_RULES | CISCO_RULES | JUNIPER_RULES
    assert shipped == exercised | NOT_EVALUABLE_ON_PANOS | others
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
    ntp = [f for f in result.findings if f.rule_id == "ANSSI-ADM-003"]
    assert [f.context for f in ntp] == ["vsys1"]


def test_panorama_export_is_audited_per_firewall(packs: list[RulePack]) -> None:
    """Pare-feu gérés et Panorama sont audités ; un objet hérité n'est jamais « inutilisé »."""
    document = parse_file(SYNTHETIC / "parsers" / "panorama" / "panorama.xml")
    result = evaluate(document, packs, now=NOW)
    found = {(f.rule_id, f.device, f.element_name) for f in result.findings}
    assert ("ANSSI-ADM-001", "fw-site-a-01", "ethernet1/2") in found  # telnet via template
    assert ("ANSSI-ADM-001", "SN-LAB-0002", "ethernet1/2") in found
    assert any(device == "panorama-lab" for _, device, _ in found)
    assert not [f for f in result.findings if f.rule_id in {"ANSSI-FLT-011", "ANSSI-FLT-012"}]
    assert any("paloalto.panorama" in note for note in result.notes)


FORTINET_FIXTURES = SYNTHETIC / "parsers" / "fortinet"
EXPECTED_FORTIGATE = {
    ("ANSSI-ADM-001", "root", "port2"),  # telnet et http d'administration
    ("ANSSI-ADM-002", "root", "administration"),
    ("ANSSI-ADM-004", "root", "administration"),
    ("ANSSI-FLT-001", "root", "tout-autorise"),
    ("ANSSI-FLT-004", "root", "tout-autorise"),
    ("ANSSI-FLT-005", "root", "security"),
    ("ANSSI-FLT-006", "root", "admin-telnet"),
    ("ANSSI-FLT-007", "root", "5"),
    ("ANSSI-FLT-007", "root", "lan-vers-internet"),
    ("ANSSI-FLT-007", "root", "publication-web"),
    ("ANSSI-FLT-007", "root", "tout-autorise"),
    ("ANSSI-FLT-008", "root", "admin-telnet"),  # plage ponctuelle échue
    ("ANSSI-FLT-009", "root", "5"),  # masquée par « tout-autorise »
    ("ANSSI-FLT-010", "root", "tout-autorise"),
    ("ANSSI-FLT-011", "root", "obsolete"),
    ("ANSSI-FLT-011", "root", "plage-dhcp"),
    ("ANSSI-FLT-011", "root", "srv6-web"),
    ("ANSSI-FLT-012", "root", "tcp-8443-src"),
    ("FTNT-BP-001", "root", "publication-web"),
    ("FTNT-BP-001", "root", "tout-autorise"),
    ("FTNT-BP-002", "root", "admin"),
    ("FTNT-BP-003", "root", "tout-autorise"),
}


def test_fortigate_fixture(packs: list[RulePack]) -> None:
    """Sauvegarde FortiOS : packs ANSSI et Fortinet ; objets prédéfinis jamais « inutilisés »."""
    result = evaluate(parse_file(FORTINET_FIXTURES / "fortigate.conf"), packs, now=NOW)
    assert all(o.error is None for o in result.outcomes)
    found = {(f.rule_id, f.context, f.element_name) for f in result.findings}
    assert found == EXPECTED_FORTIGATE
    assert not [f for f in result.findings if f.rule_id.startswith("PAN-")]


def test_fortinet_secondary_vdom_has_no_global_admin_findings(packs: list[RulePack]) -> None:
    """Administration FortiOS globale : évaluée dans le seul VDOM d'administration."""
    result = evaluate(parse_file(FORTINET_FIXTURES / "multi_vdom.conf"), packs, now=NOW)
    admin = [f for f in result.findings if f.rule_id.startswith(("ANSSI-ADM", "ANSSI-LOG"))]
    assert admin
    assert {f.context for f in admin} == {"root"}
    found = {(f.rule_id, f.context, f.element_name) for f in result.findings}
    assert ("ANSSI-FLT-011", "client-a", "joker") in found
    assert ("FTNT-BP-003", "client-a", "vers-sdwan") in found


CHECKPOINT_FIXTURES = SYNTHETIC / "parsers" / "checkpoint"


def test_gaia_fixture(packs: list[RulePack]) -> None:
    """Système Gaia : administration non chiffrée, SNMP, compte par défaut, délai trop long."""
    assert findings(parse_file(CHECKPOINT_FIXTURES / "gaia_configuration.txt"), packs) == {
        ("ANSSI-ADM-001", "eth0"),
        ("ANSSI-ADM-001", "eth1"),
        ("ANSSI-ADM-001", "lo"),
        ("ANSSI-ADM-002", "administration Gaia"),
        ("CP-BP-001", "admin"),
        ("CP-BP-003", "administration Gaia"),
    }


def test_checkpoint_policy_fixture(packs: list[RulePack]) -> None:
    """Politique par passerelle : seuls les objets cités nulle part sont « inutilisés »."""
    document = parse_file(CHECKPOINT_FIXTURES / "management_export.json")
    result = evaluate(document, packs, now=NOW)
    assert all(o.error is None for o in result.outcomes)
    found = {(f.rule_id, f.device, f.element_name) for f in result.findings}
    unused = {name for rule, _, name in found if rule in {"ANSSI-FLT-011", "ANSSI-FLT-012"}}
    assert unused == {"srv-ancien"}
    assert ("ANSSI-FLT-004", "gw-siege", "Tout autoriser") in found
    assert ("ANSSI-FLT-008", "gw-siege", "Siège seul") in found
    # Couche applicative complémentaire : « tout accepter » et l'absence de rejet y sont normaux.
    assert not {f for f in found if f[2] in {"Application", "Le reste"}} - {
        ("ANSSI-FLT-007", "gw-siege", "Le reste"),
        ("ANSSI-FLT-007", "gw-agence", "Le reste"),
    }


def test_checkpoint_implicit_accept(packs: list[RulePack]) -> None:
    """CP-BP-002 : l'acceptation implicite n'est tolérée que dans une couche complémentaire."""
    document = parse_file(CHECKPOINT_FIXTURES / "multi_domain.json")
    device = next(d for d in document.devices if d.name == "gw-a")
    context = device.contexts[0]
    base = context.rulebases[0].model_copy(update={"implicit_action": Action.ALLOW})
    device = device.model_copy(
        update={"contexts": (context.model_copy(update={"rulebases": (base,)}),)}
    )
    changed = document.model_copy(update={"devices": (device,)})
    assert ("CP-BP-002", "Global Network") in findings(changed, packs)
    assert "CP-BP-002" not in {rule_id for rule_id, _ in findings(document, packs)}


CISCO_FIXTURES = SYNTHETIC / "parsers" / "cisco"


def test_asa_fixture(packs: list[RulePack]) -> None:
    """Administration ouverte, délai trop long, et rejet final jugé sur la seule ACL globale."""
    found = findings(parse_file(CISCO_FIXTURES / "asa.txt"), packs)
    assert {
        ("CSCO-BP-001", "default"),
        ("CSCO-BP-003", "administration"),
        ("ANSSI-ADM-001", "GigabitEthernet0/1"),
        ("ANSSI-FLT-001", "inside_in #8"),
        ("ANSSI-FLT-008", "inside_in #3"),
    } <= found
    # L'ACL globale suit celles des interfaces : elle seule doit finir par un rejet.
    assert {name for rule, name in found if rule == "ANSSI-FLT-005"} == {"globale (global)"}
    # Les objets cités par une commande conservée (VPN) ou développés dans une règle servent.
    assert {name for rule, name in found if rule in {"ANSSI-FLT-011", "ANSSI-FLT-012"}} == {
        "srv-ancien",
        "lan-v6",
    }


def test_asa_contexts(packs: list[RulePack]) -> None:
    """Niveau de sécurité sans access-list ; NTP réglé dans le contexte système."""
    result = evaluate(parse_file(CISCO_FIXTURES / "multi_context.txt"), packs, now=NOW)
    found = {(f.rule_id, f.context) for f in result.findings}
    assert ("CSCO-BP-002", "client-a") in found
    assert ("CSCO-BP-002", "client-b") not in found
    assert "ANSSI-ADM-003" not in {rule_id for rule_id, _ in found}


def test_fmc_default_action(packs: list[RulePack]) -> None:
    document = parse_file(CISCO_FIXTURES / "fmc_export.json")
    found = findings(document, packs)
    assert "CSCO-BP-004" not in {rule_id for rule_id, _ in found}
    # « Refus final journalisé » : le rejet explicite du parent termine la politique.
    assert "ANSSI-FLT-005" not in {rule_id for rule_id, _ in found}
    base = document.devices[0].contexts[0].rulebases[0]
    changed = replace_context(
        document, "default", rulebases=(base.model_copy(update={"implicit_action": Action.ALLOW}),)
    )
    assert ("CSCO-BP-004", "Agence") in findings(changed, packs)


JUNIPER_FIXTURES = SYNTHETIC / "parsers" / "juniper"


def test_srx_fixture(packs: list[RulePack]) -> None:
    found = findings(parse_file(JUNIPER_FIXTURES / "srx.set"), packs)
    assert {("JNPR-BP-002", "default"), ("JNPR-BP-004", "administration")} <= found
    # Telnet est admis par une zone, mais éteint sous « system services » : rien à reprocher.
    assert "ANSSI-ADM-001" not in {rule for rule, _ in found}
    # La politique globale « rejet-final » termine la base ; root ne peut pas se connecter en SSH.
    assert not {"ANSSI-FLT-005", "JNPR-BP-001", "JNPR-BP-003", "JNPR-BP-005"} & {
        r for r, _ in found
    }


def test_srx_logical_systems(packs: list[RulePack]) -> None:
    """Réglages globaux absents d'un système logique : non reprochés à celui-ci."""
    result = evaluate(parse_file(JUNIPER_FIXTURES / "systemes_logiques.set"), packs, now=NOW)
    found = {(f.rule_id, f.context) for f in result.findings}
    assert ("JNPR-BP-005", "client-a") in found
    assert {c for rule, c in found if rule == "JNPR-BP-005"} == {"client-a"}
    assert {c for rule, c in found if rule.startswith("ANSSI-ADM")} == {"default"}


def test_srx_packet_mode_and_root_login(packs: list[RulePack], tmp_path: Path) -> None:
    risky = (
        b"\nset security forwarding-options family inet6 mode packet-based"
        b"\nset system services ssh root-login allow\n"
    )
    data = (JUNIPER_FIXTURES / "srx.set").read_bytes()
    path = tmp_path / "srx.set"
    path.write_bytes(data.replace(b"set system services ssh root-login deny\n", b"") + risky)
    found = findings(parse_file(path), packs)
    assert {("JNPR-BP-001", "default"), ("JNPR-BP-003", "administration")} <= found
