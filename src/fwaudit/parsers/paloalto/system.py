"""Synthèse neutre du système PAN-OS : haute disponibilité, VPN, routage dynamique.

Lecture seule : rien n'est marqué compris ici. Le détail complet, valeur par valeur, reste dans les
sections de configuration (:mod:`fwaudit.parsers.paloalto.capture`).
"""

from __future__ import annotations

from typing import Any, Final

from fwaudit.core.xml import Element
from fwaudit.model.base import Origin, OriginLevel, make_id
from fwaudit.model.report import Severity
from fwaudit.model.system import (
    CryptoProfile,
    CryptoProtocol,
    HighAvailability,
    IkeGateway,
    RoutingProtocol,
    VpnTunnel,
)
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.vendors.paloalto import EXT_PREDEFINED, EXT_UNRESOLVED, YES

ROUTING_PROTOCOLS: Final = ("bgp", "ospf", "ospfv3", "rip")
#: Profils cryptographiques livrés avec PAN-OS, absents de la configuration s'ils sont inchangés.
PREDEFINED_CRYPTO: Final = frozenset({"default", "Suite-B-GCM-128", "Suite-B-GCM-256"})
_SECONDS: Final = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400}


def _text(node: Element | None, path: str) -> str | None:
    """Texte non vide de ``path`` sous ``node``."""
    return ((node.findtext(path) or "").strip() or None) if node is not None else None


def _flag(node: Element | None, path: str) -> bool | None:
    value = _text(node, path)
    return None if value is None else value == YES


def _members(node: Element, path: str) -> tuple[str, ...]:
    """Membres d'une liste, ou valeur unique (``dh-group`` d'un profil IPsec)."""
    members = [(m.text or "").strip() for m in node.findall(f"{path}/member")]
    single = _text(node, path)
    return tuple(members) or ((single,) if single else ())


def _first_tag(node: Element | None, path: str) -> str | None:
    """Balise du premier enfant de ``path`` (choix exprimé par une balise)."""
    found = node.find(path) if node is not None else None
    return str(found[0].tag) if found is not None and len(found) else None


def _named(container: Element | None, path: str) -> list[Element]:
    """Entrées nommées sous ``path``, sans doublon (la première l'emporte)."""
    found: dict[str, Element] = {}
    for entry in container.findall(f"{path}/entry") if container is not None else ():
        if entry.get("name"):
            found.setdefault(entry.get("name", ""), entry)
    return list(found.values())


def _fields(state: ParseState, entry: Element) -> dict[str, Any]:
    return {
        "name": entry.get("name", ""),
        "comment": _text(entry, "comment"),
        "source_ref": state.source(entry),
        "origin": state.provenance(entry),
    }


def parse_system(state: ParseState, ctx: ContextBuilder, device: Element) -> None:
    """Ajoute au contexte ``ctx`` la synthèse du système de l'équipement ``device``."""
    _high_availability(state, ctx, device.find("deviceconfig/high-availability"))
    ike = device.find("network/ike")
    _crypto_profiles(state, ctx, ike)
    _gateways(state, ctx, ike)
    _tunnels(state, ctx, device)
    _routing(state, ctx, device)


def _high_availability(state: ParseState, ctx: ContextBuilder, node: Element | None) -> None:
    if node is None:
        return
    group = node.find("group")
    legacy = group.find("entry") if group is not None else None  # avant PAN-OS 8.1
    detail = legacy if legacy is not None else group
    encrypted = _flag(node, "interface/ha1/encryption/enabled")
    ctx.high_availability = HighAvailability(
        id=make_id("ha", ctx.context_id, "ha"),
        name="high-availability",
        enabled=bool(_flag(node, "enabled")),
        mode=_first_tag(detail, "mode"),
        group_id=legacy.get("name") if legacy is not None else _text(group, "group-id"),
        peer_address=_text(detail, "peer-ip"),
        encrypted=encrypted,
        source_ref=state.source(node),
        origin=state.provenance(node),
    )


def _lifetime(entry: Element) -> int | None:
    for unit, factor in _SECONDS.items():
        value = _text(entry, f"lifetime/{unit}")
        if value is not None and value.isdecimal():
            return int(value) * factor
    return None


def _crypto_profiles(state: ParseState, ctx: ContextBuilder, ike: Element | None) -> None:
    for entry in _named(ike, "crypto-profiles/ike-crypto-profiles"):
        ctx.crypto_profiles.append(
            CryptoProfile(
                id=_crypto_id(ctx, CryptoProtocol.IKE, entry.get("name", "")),
                protocol=CryptoProtocol.IKE,
                encryption=_members(entry, "encryption"),
                authentication=_members(entry, "hash"),
                dh_groups=_members(entry, "dh-group"),
                lifetime_seconds=_lifetime(entry),
                **_fields(state, entry),
            )
        )
    for entry in _named(ike, "crypto-profiles/ipsec-crypto-profiles"):
        ctx.crypto_profiles.append(
            CryptoProfile(
                id=_crypto_id(ctx, CryptoProtocol.IPSEC, entry.get("name", "")),
                protocol=CryptoProtocol.IPSEC,
                encryption=_members(entry, "esp/encryption"),
                authentication=_members(entry, "esp/authentication")
                or _members(entry, "ah/authentication"),
                dh_groups=_members(entry, "dh-group"),
                lifetime_seconds=_lifetime(entry),
                **_fields(state, entry),
            )
        )


def _crypto_id(ctx: ContextBuilder, protocol: CryptoProtocol, name: str) -> str:
    return make_id("crypto", ctx.context_id, f"{protocol.value}:{name}")


def _crypto_ref(
    state: ParseState, ctx: ContextBuilder, protocol: CryptoProtocol, name: str | None
) -> str | None:
    """Profil cité ; un nom absent devient un profil livré avec PAN-OS, ou non résolu et signalé."""
    if name is None:
        return None
    ident = _crypto_id(ctx, protocol, name)
    if any(profile.id == ident for profile in ctx.crypto_profiles):
        return ident
    known = name in PREDEFINED_CRYPTO
    ctx.crypto_profiles.append(
        CryptoProfile(
            id=ident,
            name=name,
            protocol=protocol,
            origin=Origin(level=OriginLevel.PREDEFINED) if known else None,
            vendor_extensions={EXT_PREDEFINED if known else EXT_UNRESOLVED: True},
        )
    )
    if not known:
        _unresolved(state, "crypto-profile", name, ident)
    return ident


def _unresolved(state: ParseState, kind: str, name: str, ident: str) -> None:
    state.issue(
        Severity.WARNING,
        f"{kind}.unresolved",
        f"« {name} » ({kind}) cité par le VPN mais non défini dans la configuration.",
        ident,
    )


def _gateways(state: ParseState, ctx: ContextBuilder, ike: Element | None) -> None:
    for entry in _named(ike, "gateway"):
        names = [
            _text(entry, f"protocol/{version}/ike-crypto-profile") for version in ("ikev1", "ikev2")
        ]
        refs = [_crypto_ref(state, ctx, CryptoProtocol.IKE, name) for name in names]
        peer = _text(entry, "peer-address/ip") or _text(entry, "peer-address/fqdn")
        ctx.ike_gateways.append(
            IkeGateway(
                id=make_id("gateway", ctx.context_id, entry.get("name", "")),
                version=_text(entry, "protocol/version"),
                enabled=not _flag(entry, "disabled"),
                peer=peer or _first_tag(entry, "peer-address"),
                local_interface=_text(entry, "local-address/interface"),
                authentication=_first_tag(entry, "authentication"),
                crypto_profile_ids=tuple(dict.fromkeys(ref for ref in refs if ref is not None)),
                **_fields(state, entry),
            )
        )


def _gateway_ref(state: ParseState, ctx: ContextBuilder, name: str) -> str:
    ident = make_id("gateway", ctx.context_id, name)
    if all(gateway.id != ident for gateway in ctx.ike_gateways):
        ctx.ike_gateways.append(
            IkeGateway(id=ident, name=name, vendor_extensions={EXT_UNRESOLVED: True})
        )
        _unresolved(state, "ike-gateway", name, ident)
    return ident


def _tunnels(state: ParseState, ctx: ContextBuilder, device: Element) -> None:
    for entry in _named(device, "network/tunnel/ipsec"):
        gateways = [g.get("name", "") for g in _named(entry, "auto-key/ike-gateway")]
        ctx.vpn_tunnels.append(
            VpnTunnel(
                id=make_id("tunnel", ctx.context_id, entry.get("name", "")),
                enabled=not _flag(entry, "disabled"),
                tunnel_interface=_text(entry, "tunnel-interface"),
                gateway_ids=tuple(_gateway_ref(state, ctx, name) for name in gateways),
                crypto_profile_id=_crypto_ref(
                    state,
                    ctx,
                    CryptoProtocol.IPSEC,
                    _text(entry, "auto-key/ipsec-crypto-profile"),
                ),
                **_fields(state, entry),
            )
        )


def logical_routers(device: Element) -> list[tuple[str, Element]]:
    """Instances de routage des routeurs logiques, nommées ``routeur/vrf``."""
    return [
        (f"{router.get('name')}/{vrf.get('name')}", vrf)
        for router in _named(device, "network/logical-router")
        for vrf in _named(router, "vrf")
    ]


def _routing(state: ParseState, ctx: ContextBuilder, device: Element) -> None:
    """Protocoles dynamiques des routeurs virtuels et logiques."""
    routers = [
        (router.get("name", ""), router.find("protocol"))
        for router in _named(device, "network/virtual-router")
    ]
    routers.extend(logical_routers(device))
    for router, container in routers:
        for protocol in ROUTING_PROTOCOLS:
            node = container.find(protocol) if container is not None else None
            if node is None:
                continue
            ctx.routing_protocols.append(
                RoutingProtocol(
                    id=make_id("routing", ctx.context_id, f"{router}\x1f{protocol}"),
                    name=f"{router} {protocol}",
                    protocol=protocol,
                    router=router,
                    enabled=_flag(node, "enable"),
                    source_ref=state.source(node),
                    origin=state.provenance(node),
                )
            )
