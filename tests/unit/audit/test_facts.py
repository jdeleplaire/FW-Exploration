"""Tests du calcul des faits sur le NIR (masquage, expiration, usage des objets, couverture)."""

from datetime import timedelta

import pytest

from fwaudit.audit import shadowing as module
from fwaudit.audit.catalog import CATALOG
from fwaudit.audit.facts import SubjectCollector, SubjectView
from fwaudit.audit.rules import Subject
from fwaudit.audit.usage import referenced_ids
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Action

from .conftest import IMPORTED_AT, PAN_FIXTURES, parse_file, replace_context, replace_meta


@pytest.fixture(scope="module")
def multi() -> NirDocument:
    return parse_file(PAN_FIXTURES / "multi_vsys.xml")


def view(
    collector: SubjectCollector, kind: Subject, name: str, context: str = "vsys1"
) -> SubjectView:
    return next(s for s in collector.subjects(kind) if s.name == name and s.context == context)


def test_every_subject_exposes_its_catalog(multi: NirDocument) -> None:
    collector = SubjectCollector(multi)
    for kind, catalog in CATALOG.items():
        subjects = collector.subjects(kind)
        assert subjects or kind is Subject.CRYPTO_PROFILE, kind
        for subject in subjects:
            assert set(subject.facts) == set(catalog), (kind, subject.name)
    assert collector.subjects(Subject.RULEBASE) is collector.subjects(Subject.RULEBASE)


def test_rule_facts(audit_cases: NirDocument) -> None:
    collector = SubjectCollector(audit_cases)
    everything = view(collector, Subject.SECURITY_RULE, "tout-ouvert").facts
    assert everything["source_is_any"] and everything["destination_is_any"]
    assert everything["service_is_any"] and everything["application_is_any"]
    assert everything["logged"] is False and everything["has_comment"] is False
    assert everything["applications"] == ("any",)
    assert everything["position"] == 5 and everything["rulebase"] == "security"
    smb = view(collector, Subject.SECURITY_RULE, "smb-entrant").facts
    assert smb["service_is_any"] is False and smb["has_profiles"] is True
    by_default = view(collector, Subject.SECURITY_RULE, "regle-masquee").facts
    assert by_default["application_default"] is True
    assert by_default["services"] is None and by_default["service_is_any"] is False


def test_shadowing(audit_cases: NirDocument) -> None:
    collector = SubjectCollector(audit_cases)
    hidden = view(collector, Subject.SECURITY_RULE, "regle-masquee").facts
    assert hidden["shadowed"] is True
    assert hidden["shadowed_by"] == "tout-ouvert"
    assert hidden["redundant"] is False  # refus masqué par une autorisation
    first = view(collector, Subject.SECURITY_RULE, "smb-entrant").facts
    assert first["shadowed"] is False and first["shadowed_by"] is None
    disabled = view(collector, Subject.SECURITY_RULE, "ancienne-regle").facts
    assert disabled["shadowed"] is None


def test_rules_of_the_fixture_are_not_shadowed(multi: NirDocument) -> None:
    collector = SubjectCollector(multi)
    for subject in collector.subjects(Subject.SECURITY_RULE):
        if subject.facts["enabled"]:
            assert subject.facts["shadowed"] is False, subject.name
    scheduled = view(collector, Subject.SECURITY_RULE, "admin-interne").facts
    assert scheduled["has_schedule"] is True and scheduled["expired"] is False


def test_redundant_rule(multi: NirDocument) -> None:
    """Une copie exacte d'une règle placée après elle est masquée et redondante."""
    context = next(c for c in multi.devices[0].contexts if c.name == "vsys1")
    rulebase = context.rulebases[0]
    admin = rulebase.rules[1]
    copy = admin.model_copy(update={"id": admin.id + "-copie", "name": "admin-copie"})
    rules = (*rulebase.rules[:2], copy, *rulebase.rules[2:])
    document = replace_context(
        multi, "vsys1", rulebases=(rulebase.model_copy(update={"rules": rules}),)
    )
    collector = SubjectCollector(document)
    facts = view(collector, Subject.SECURITY_RULE, "admin-copie").facts
    assert facts["shadowed"] is True and facts["redundant"] is True
    assert facts["shadowed_by"] == "admin-interne"
    # Ports par défaut des mêmes applications des deux côtés : la copie est bien masquée.
    web = rulebase.rules[0]
    copy = web.model_copy(update={"id": web.id + "-copie", "name": "web-copie"})
    rules = (web, copy, *rulebase.rules[1:])
    document = replace_context(
        multi, "vsys1", rulebases=(rulebase.model_copy(update={"rules": rules}),)
    )
    facts = view(SubjectCollector(document), Subject.SECURITY_RULE, "web-copie").facts
    assert facts["shadowed"] is True


def test_shadow_analysis_is_skipped_on_huge_rulebases(
    audit_cases: NirDocument, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "MAX_RULES", 2)
    collector = SubjectCollector(audit_cases)
    assert all(s.facts["shadowed"] is None for s in collector.subjects(Subject.SECURITY_RULE))
    assert len(collector.notes) == 1 and "analyse de masquage non effectuée" in collector.notes[0]


def test_expired_schedule(multi: NirDocument) -> None:
    context = next(c for c in multi.devices[0].contexts if c.name == "vsys1")
    schedules = tuple(
        s.model_copy(update={"end": IMPORTED_AT - timedelta(days=1)}) for s in context.schedules
    )
    document = replace_context(multi, "vsys1", schedules=schedules)
    facts = view(SubjectCollector(document), Subject.SECURITY_RULE, "admin-interne").facts
    assert facts["expired"] is True
    # Le fuseau de l'équipement est inconnu : à quelques heures près, le doute demeure.
    close = tuple(
        s.model_copy(update={"end": IMPORTED_AT - timedelta(hours=2)}) for s in context.schedules
    )
    document = replace_context(multi, "vsys1", schedules=close)
    facts = view(SubjectCollector(document), Subject.SECURITY_RULE, "admin-interne").facts
    assert facts["expired"] is None
    future = tuple(
        s.model_copy(update={"end": IMPORTED_AT + timedelta(days=1)}) for s in context.schedules
    )
    document = replace_context(multi, "vsys1", schedules=future)
    facts = view(SubjectCollector(document), Subject.SECURITY_RULE, "admin-interne").facts
    assert facts["expired"] is False


def test_rulebase_facts(multi: NirDocument, audit_cases: NirDocument) -> None:
    explicit = view(SubjectCollector(multi), Subject.RULEBASE, "security").facts
    assert explicit["ends_with_explicit_deny"] is True
    assert explicit["final_deny_logged"] is True
    implicit = view(SubjectCollector(audit_cases), Subject.RULEBASE, "security").facts
    assert implicit["ends_with_explicit_deny"] is False
    assert implicit["implicit_action"] == Action.DENY.value
    assert implicit["final_deny_logged"] is False
    context = next(c for c in audit_cases.devices[0].contexts if c.name == "vsys1")
    logged = context.rulebases[0].model_copy(update={"implicit_log": True})
    document = replace_context(audit_cases, "vsys1", rulebases=(logged,))
    facts = view(SubjectCollector(document), Subject.RULEBASE, "security").facts
    assert facts["final_deny_logged"] is True


def test_object_usage(multi: NirDocument) -> None:
    collector = SubjectCollector(multi)
    used = {
        s.name for s in collector.subjects(Subject.ADDRESS_OBJECT) if s.facts["referenced"] is True
    }
    # Directement, via un groupe imbriqué, via le NAT, ou objet partagé utilisé ailleurs.
    assert {"srv-web", "plage-clients", "grp-imbrique", "net-doc-3", "dns-public"} <= used
    unused = {
        s.name for s in collector.subjects(Subject.ADDRESS_OBJECT) if s.facts["referenced"] is False
    }
    assert {"lan-mal-ecrit", "impairs"} <= unused
    group = view(collector, Subject.ADDRESS_OBJECT, "grp-web").facts
    assert group["is_group"] is True and group["kind"] == "group"
    service = view(collector, Subject.SERVICE_OBJECT, "tcp-8443").facts
    assert service["protocol"] == 6 and service["referenced"] is True


def test_referenced_ids_follow_nested_groups(multi: NirDocument) -> None:
    context = next(c for c in multi.devices[0].contexts if c.name == "vsys1")
    ids = referenced_ids(context)
    nested = next(a for a in context.addresses if a.name == "plage-clients")
    assert nested.id in ids


def test_admin_facts_and_coverage_notes(multi: NirDocument) -> None:
    collector = SubjectCollector(multi)
    first = view(collector, Subject.ADMIN_ACCESS, "administration").facts
    assert first["ntp_count"] == 2 and first["snmp_versions"] == ("v2c",)
    assert first["has_banner"] is True and first["session_timeout"] == 10
    # Non modélisés par le parseur PAN-OS : inconnus, jamais « zéro ».
    assert first["syslog_count"] is None and first["aaa_count"] is None
    assert any("faits non analysés" in note for note in collector.notes)
    account = view(collector, Subject.LOCAL_ACCOUNT, "admin").facts
    assert account["has_password"] is True
    service = view(collector, Subject.ADMIN_SERVICE, "ethernet1/2.10").facts
    assert set(service["protocols"]) == {"https", "ssh", "ping"}  # type: ignore[arg-type]
    assert service["zone"] == "trust"


def test_secondary_context_admin_facts_are_unknown() -> None:
    """Contexte secondaire PAN-OS : seuls les services d'interface y sont décrits."""
    collector = SubjectCollector(parse_file(PAN_FIXTURES / "edge_cases.xml"))
    second = next(s for s in collector.subjects(Subject.ADMIN_ACCESS) if s.context == "vsys2").facts
    assert second["ntp_count"] is None and second["local_account_count"] is None
    assert second["snmp_versions"] is None and second["has_banner"] is None


def test_admin_facts_of_a_parser_that_models_everything(multi: NirDocument) -> None:
    document = replace_meta(multi, parser="synthetic.parser")
    collector = SubjectCollector(document)
    facts = view(collector, Subject.ADMIN_ACCESS, "administration").facts
    assert facts["syslog_count"] == 0 and facts["aaa_count"] == 0
    assert collector.notes == []


def test_context_facts(multi: NirDocument) -> None:
    facts = view(SubjectCollector(multi), Subject.CONTEXT, "vsys1").facts
    assert facts["rulebase_count"] == 1 and facts["has_admin_access"] is True
    assert isinstance(facts["unparsed_count"], int)


def test_contexts_without_admin_access(multi: NirDocument) -> None:
    document = replace_context(multi, "vsys2", admin_access=None)
    collector = SubjectCollector(document)
    for kind in (Subject.ADMIN_ACCESS, Subject.ADMIN_SERVICE, Subject.LOCAL_ACCOUNT):
        assert all(s.context == "vsys1" for s in collector.subjects(kind))
