"""Tests du renderer PAN-OS sur des NIR sans extension PAN-OS (futures conversions)."""

from datetime import UTC, datetime

import pytest
from hypothesis import HealthCheck, given, settings

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.objects import (
    AddressKind,
    AddressObject,
    Interface,
    PortRange,
    Schedule,
    SecretRef,
    SecurityProfileRef,
    ServiceObject,
    Zone,
)
from fwaudit.model.policy import (
    Action,
    AdminAccess,
    Context,
    Device,
    LocalAccount,
    NatEvaluation,
    NatRule,
    NatRulebase,
    NatType,
    Route,
    Rulebase,
    SecurityRule,
    UnparsedBlock,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.paloalto import PanosParser
from fwaudit.renderers import registry
from fwaudit.renderers.paloalto import PanosRenderer
from fwaudit.renderers.paloalto.tree import ensure_steps
from fwaudit.renderers.registry import get_renderer
from tests.unit.model.strategies import META, documents

CTX = "ctx"


def ident(kind: str, name: str) -> str:
    return make_id(kind, CTX, name)


def foreign_document() -> NirDocument:
    """Document construit à la main, comme le produirait un autre parseur."""
    web = AddressObject(
        id=ident("address", "web"), name="web", kind=AddressKind.HOST, value="192.0.2.10"
    )
    anything = AddressObject(id=ident("address", "tout"), name="tout", kind=AddressKind.ANY)
    https = ServiceObject(
        id=ident("service", "https"),
        name="https",
        protocol=6,
        destination_ports=(PortRange(start=443, end=443),),
    )
    every_tcp = ServiceObject(id=ident("service", "tcp-all"), name="tcp-all", protocol=6)
    icmp = ServiceObject(id=ident("service", "ping"), name="ping", protocol=1, icmp_type=8)
    inside = Interface(id=ident("interface", "port1"), name="port1", addresses=("192.0.2.1/24",))
    zone = Zone(id=ident("zone", "lan"), name="lan", interface_ids=(inside.id,))
    profile = SecurityProfileRef(id=ident("profile", "av"), name="av", profile_type="virus")
    rule = SecurityRule(
        id=ident("rule", "r1"),
        name="r1",
        action=Action.REJECT,
        source_zones=(zone.id,),
        destinations=(web.id,),
        services=(https.id,),
        profile_ids=(profile.id,),
    )
    nat = NatRule(
        id=ident("nat_rule", "n1"),
        name="n1",
        nat_type=NatType.BIDIRECTIONAL,
        original_sources=(web.id,),
        translated_source_id=anything.id,
        translated_destination_id=web.id,
    )
    admin = AdminAccess(
        id=ident("admin", "admin"),
        name="administration",
        local_accounts=(
            LocalAccount(
                name="root",
                role="superuser",
                password=SecretRef(
                    secret_type="password_hash",  # noqa: S106 - type de secret, pas une valeur
                    fingerprint="0" * 16,
                    location="x",
                ),
            ),
        ),
        ntp_servers=("192.0.2.123",),
        snmp_versions=("v2c", "v3"),
        snmp_communities=(
            SecretRef(secret_type="snmp", fingerprint="1" * 16, location="y"),  # noqa: S106 - type
        ),
        session_timeout_minutes=15,
    )
    context = Context(
        id=make_id("context", "", CTX),
        name="root",
        interfaces=(inside,),
        zones=(zone,),
        routes=(
            Route(
                id=ident("route", "default"),
                name="default",
                destination="0.0.0.0/0",
                gateway="192.0.2.254",
                interface_id=inside.id,
                metric=5,
            ),
        ),
        addresses=(web, anything),
        services=(https, every_tcp, icmp),
        security_profiles=(profile,),
        rulebases=(Rulebase(id=ident("rulebase", "main"), name="main", rules=(rule,)),),
        nat_rulebases=(
            NatRulebase(
                id=ident("nat_rulebase", "nat"),
                name="nat",
                evaluation=NatEvaluation.BEFORE_POLICY,
                rules=(nat,),
            ),
        ),
        admin_access=admin,
        unparsed=(
            UnparsedBlock(id=ident("unparsed", "u"), name="u", text="config system x", reason="r"),
        ),
    )
    device = Device(
        id=make_id("device", "", "fw"),
        name="fw-convert",
        vendor=Vendor.FORTINET,
        contexts=(context,),
    )
    return NirDocument(meta=META, devices=(device,))


def reparse(text: str) -> NirDocument:
    request = ParseRequest(text.encode(), "out.xml", datetime(2026, 12, 19, tzinfo=UTC), bytes(32))
    return PanosParser().parse(request).document


def test_foreign_document_renders_and_reports_losses() -> None:
    result = PanosRenderer().render(foreign_document())
    features = {issue.feature for issue in result.report.issues}
    assert {"address.any", "object.unsupported", "unparsed", "secret.marker"} <= features
    losses = [i for i in result.report.issues if i.severity == Severity.LOSS]
    assert len(losses) == 3
    root = xml.parse_bytes(result.text.encode())
    assert root.get("version") == "11.1.0"
    assert root.findtext("devices/entry/deviceconfig/system/hostname") == "fw-convert"
    assert root.find("devices/entry/network/interface/ethernet/entry/layer3") is not None
    rule = root.find("devices/entry/vsys/entry/rulebase/security/rules/entry")
    assert rule is not None
    assert rule.findtext("action") == "reset-both"
    assert rule.findtext("log-end") == "no"
    assert rule.find("profile-setting/profiles/virus") is not None
    service = root.find("devices/entry/vsys/entry/service/entry[@name='tcp-all']")
    assert service is not None and service.findtext("protocol/tcp/port") == "0-65535"
    nat = root.find("devices/entry/vsys/entry/rulebase/nat/rules/entry")
    assert nat is not None and nat.findtext("source-translation/static-ip/bi-directional") == "yes"
    assert nat.findtext("service") == "any"
    assert "config system x" not in result.text


def test_foreign_document_rendering_reparses() -> None:
    document = reparse(PanosRenderer().render(foreign_document()).text)
    ctx = document.devices[0].contexts[0]
    assert ctx.name == "root"
    assert {r.name for r in ctx.rulebases[0].rules} == {"r1"}
    assert ctx.admin_access is not None and ctx.admin_access.session_timeout_minutes == 15
    assert ctx.admin_access.local_accounts[0].password is not None
    assert ctx.admin_access.local_accounts[0].password.fingerprint == "0" * 16


@settings(deadline=3000, max_examples=60, suppress_health_check=[HealthCheck.too_slow])
@given(documents())
def test_generated_documents_render_to_valid_panos(document: NirDocument) -> None:
    text = PanosRenderer().render(document).text
    reparsed = reparse(text)
    assert reparsed.devices[0].contexts


def test_render_requires_a_device() -> None:
    with pytest.raises(ValidationError, match="sans équipement"):
        PanosRenderer().render(NirDocument(meta=META, devices=()))


def test_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    assert get_renderer(Vendor.PALOALTO).name == "paloalto.panos"
    assert {get_renderer(vendor).vendor for vendor in Vendor} == set(Vendor)
    monkeypatch.setattr(registry, "RENDERERS", ())
    with pytest.raises(ValidationError, match="aucun renderer"):
        get_renderer(Vendor.JUNIPER)


def test_ensure_steps_rejects_malformed_paths() -> None:
    root = xml.new_element("config")
    assert ensure_steps(root, []) is None
    assert ensure_steps(root, [["other", None]]) is None
    assert ensure_steps(root, [["config", None], "bad"]) is None
    assert ensure_steps(root, [["config", None], ["entry", 3]]) is None
    node = ensure_steps(root, [["config", None], ["devices", None], ["entry", "d"]])
    assert node is not None and node.get("name") == "d"
    assert ensure_steps(root, [["config", None], ["devices", None], ["entry", "d"]]) is node


def test_schedule_without_panos_definition_is_reported() -> None:
    document = foreign_document()
    context = document.devices[0].contexts[0]
    schedules = (
        Schedule(id=ident("schedule", "s1"), name="s1", recurrence="lundi 8h-19h"),
        Schedule(
            id=ident("schedule", "s2"),
            name="s2",
            recurrence="<bad",
            vendor_extensions={"paloalto.schedule_xml": True},
        ),
        Schedule(id=ident("schedule", "s3"), name="s3"),
    )
    patched = context.model_copy(update={"schedules": schedules})
    device = document.devices[0].model_copy(update={"contexts": (patched,)})
    result = PanosRenderer().render(document.model_copy(update={"devices": (device,)}))
    lost = [i.element_id for i in result.report.issues if i.feature == "schedule.definition"]
    assert lost == [schedules[0].id, schedules[1].id]
