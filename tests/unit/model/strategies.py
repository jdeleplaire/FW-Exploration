"""Stratégies hypothesis produisant des documents NIR valides et synthétiques (RFC 5737)."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

from hypothesis import strategies as st

from fwaudit.model.base import SourceRef, Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    PortRange,
    ServiceGroup,
    ServiceObject,
    Zone,
)
from fwaudit.model.policy import (
    Action,
    Context,
    Device,
    ImportMeta,
    NatEvaluation,
    NatRule,
    NatRulebase,
    NatType,
    Rulebase,
    SecurityRule,
)

SCOPE = "ctx"
META = ImportMeta(
    file_sha256="0" * 64,
    imported_at=datetime(2026, 12, 19, tzinfo=UTC),
    parser="synthetic",
    parser_version="0",
    detected_vendor=Vendor.PALOALTO,
)


def address_object(index: int, octet: int, kind: AddressKind) -> AddressObject:
    """Objet adresse synthétique dans 192.0.2.0/24 ou 2001:db8::/32."""
    values: dict[AddressKind, tuple[str | None, str | None]] = {
        AddressKind.HOST: (f"192.0.2.{octet}", None),
        AddressKind.NETWORK: (f"198.51.100.{octet & 0xF0}/28", None),
        AddressKind.RANGE: (f"203.0.113.{octet // 2}", f"203.0.113.{octet // 2 + 10}"),
        AddressKind.FQDN: (f"host{octet}.example.com", None),
        AddressKind.WILDCARD: ("192.0.2.0", str(ipaddress.IPv4Address(0b101))),  # masque calculé
        AddressKind.ANY: (None, None),
    }
    value, value_end = values[kind]
    name = f"addr{index}"
    return AddressObject(
        id=make_id("address", SCOPE, name),
        name=name,
        kind=kind,
        value=value,
        value_end=value_end,
        source_ref=SourceRef(file="synthetic.conf", line_start=index + 1),
    )


@st.composite
def contexts(draw: st.DrawFn) -> Context:
    """Contexte aléatoire : objets, groupes acycliques, services, zones, règles et NAT."""
    kinds = draw(st.lists(st.sampled_from(list(AddressKind)), min_size=1, max_size=6))
    octets = draw(st.lists(st.integers(1, 230), min_size=len(kinds), max_size=len(kinds)))
    objects = tuple(
        address_object(i, o, k) for i, (k, o) in enumerate(zip(kinds, octets, strict=True))
    )
    groups = _groups(draw, [o.id for o in objects], "address")
    address_groups = tuple(
        AddressGroup(id=ident, name=name, member_ids=members) for ident, name, members in groups
    )
    ports = draw(st.lists(st.integers(1, 1024), min_size=1, max_size=4))
    service_objects = tuple(
        ServiceObject(
            id=make_id("service", SCOPE, f"svc{i}"),
            name=f"svc{i}",
            protocol=6 if i % 2 else 17,
            destination_ports=(PortRange(start=p, end=p + i),),
        )
        for i, p in enumerate(ports)
    )
    service_groups = tuple(
        ServiceGroup(id=ident, name=name, member_ids=members)
        for ident, name, members in _groups(draw, [s.id for s in service_objects], "service")
    )
    zones = tuple(Zone(id=make_id("zone", SCOPE, n), name=n) for n in ("trust", "untrust"))
    address_ids = [o.id for o in objects] + [g.id for g in address_groups]
    service_ids = [s.id for s in service_objects] + [g.id for g in service_groups]
    rules = _rules(draw, address_ids, service_ids, [z.id for z in zones])
    nat = NatRule(
        id=make_id("nat", SCOPE, "nat0"),
        name="nat0",
        nat_type=NatType.SOURCE,
        original_sources=(address_ids[0],),
        translated_source_id=objects[0].id,
    )
    return Context(
        id=make_id("context", "device", SCOPE),
        name=SCOPE,
        zones=zones,
        addresses=objects,
        address_groups=address_groups,
        services=service_objects,
        service_groups=service_groups,
        rulebases=(Rulebase(id=make_id("rulebase", SCOPE, "main"), name="main", rules=rules),),
        nat_rulebases=(
            NatRulebase(
                id=make_id("natrulebase", SCOPE, "nat"),
                name="nat",
                evaluation=NatEvaluation.BEFORE_POLICY,
                rules=(nat,),
            ),
        ),
    )


def _groups(
    draw: st.DrawFn, base_ids: list[str], kind: str
) -> list[tuple[str, str, tuple[str, ...]]]:
    """Groupes acycliques : chaque groupe ne référence que des éléments déjà créés."""
    available = list(base_ids)
    result: list[tuple[str, str, tuple[str, ...]]] = []
    for index in range(draw(st.integers(0, 3))):
        members = draw(st.lists(st.sampled_from(available), min_size=1, max_size=3, unique=True))
        name = f"{kind}-group{index}"
        ident = make_id(f"{kind}_group", SCOPE, name)
        result.append((ident, name, tuple(members)))
        available.append(ident)
    return result


def _rules(
    draw: st.DrawFn, address_ids: list[str], service_ids: list[str], zone_ids: list[str]
) -> tuple[SecurityRule, ...]:
    def refs(ids: list[str]) -> st.SearchStrategy[tuple[str, ...] | str]:
        return st.one_of(
            st.just("any"),
            st.lists(st.sampled_from(ids), min_size=1, max_size=3, unique=True).map(tuple),
        )

    count = draw(st.integers(1, 4))
    return tuple(
        SecurityRule(
            id=make_id("rule", SCOPE, f"rule{i}"),
            name=f"rule{i}",
            action=draw(st.sampled_from(list(Action))),
            source_zones=draw(refs(zone_ids)),
            sources=draw(refs(address_ids)),
            destinations=draw(refs(address_ids)),
            services=draw(refs(service_ids)),
        )
        for i in range(count)
    )


@st.composite
def documents(draw: st.DrawFn) -> NirDocument:
    """Document NIR valide à un équipement et un contexte."""
    device = Device(
        id=make_id("device", "", "fw1"),
        name="fw1",
        vendor=draw(st.sampled_from(list(Vendor))),
        contexts=(draw(contexts()),),
        vendor_extensions={"paloalto.synthetic": {"flag": True, "values": [1, 2]}},
    )
    return NirDocument(meta=META, devices=(device,))
