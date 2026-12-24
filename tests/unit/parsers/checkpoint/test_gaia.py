"""Système Gaia : lecture, conservation des lignes et régénération."""

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.document import NirDocument
from fwaudit.model.equivalence import nir_equivalent
from fwaudit.parsers.checkpoint import GaiaParser
from fwaudit.parsers.registry import detect_parser
from fwaudit.vendors.checkpoint import join_words
from fwaudit.vendors.checkpoint_gaia import split_words

from .helpers import FIXTURES, features, parse_gaia, render, request

TEXT = (FIXTURES / "gaia_configuration.txt").read_text(encoding="utf-8")


def test_detection() -> None:
    assert detect_parser(TEXT.encode()).name == "checkpoint.gaia"
    assert not GaiaParser().detect(b"set system host-name x")


def test_modeled_facts() -> None:
    device = parse_gaia(TEXT).document.devices[0]
    context, admin = device.contexts[0], device.contexts[0].admin_access
    assert device.name == "gw-siege"
    assert [(i.name, i.enabled, i.addresses) for i in context.interfaces] == [
        ("eth0", True, ("203.0.113.1/24", "2001:db8::1/64")),
        ("eth1", False, ("198.51.100.1/24",)),
        ("lo", True, ("127.0.0.1/8",)),
    ]
    assert [(r.destination, r.gateway, r.metric) for r in context.routes] == [
        ("0.0.0.0/0", "203.0.113.254", 0),
        ("192.0.2.0/24", "198.51.100.254", 2),
        ("192.0.2.128/25", None, 0),
        ("::/0", "2001:db8::ffff", 0),
    ]
    assert admin is not None
    assert admin.ntp_servers == ("192.0.2.123", "192.0.2.124")
    assert admin.syslog_servers == ("192.0.2.50",)
    assert admin.aaa_servers == ("192.0.2.60", "192.0.2.61")
    assert admin.snmp_versions == ("v1", "v2c", "v3")
    assert admin.session_timeout_minutes == 30
    assert admin.banner == "Acces reserve aux administrateurs"
    assert [(a.name, a.role, a.password is not None) for a in admin.local_accounts] == [
        ("auditeur", "monitorRole", True),
        ("admin", "adminRole", True),
    ]
    assert len(admin.services) == 3


def test_secrets_are_masked_everywhere() -> None:
    dumped = parse_gaia(TEXT).document.model_dump_json()
    for secret in ("NotAReal", "synthetic-community", "synthetic-trap"):
        assert secret in TEXT
        assert secret not in dumped


def test_unchanged_configuration_is_rewritten_line_by_line() -> None:
    text = render(parse_gaia(TEXT).document).text
    original = [line for line in TEXT.splitlines() if line]
    written = text.splitlines()
    assert len(written) == len(original)
    assert all(
        new == old or "FWAUDIT-SECRET-REF:" in new
        for new, old in zip(written, original, strict=True)
    )


def _renamed(document: NirDocument, **admin: object) -> NirDocument:
    device = document.devices[0]
    context = device.contexts[0]
    assert context.admin_access is not None
    changed = context.model_copy(
        update={"admin_access": context.admin_access.model_copy(update=admin)}
    )
    device = device.model_copy(update={"name": "gw-durci", "contexts": (changed,)})
    return document.model_copy(update={"devices": (device,)})


def test_modified_configuration_is_regenerated() -> None:
    document = _renamed(
        parse_gaia(TEXT).document,
        services=(),
        session_timeout_minutes=10,
        snmp_versions=("v3",),
        banner=None,
    )
    result = render(document)
    assert "gaia.regenerated" in features(result)
    for line in (
        "set hostname gw-durci",
        "set net-access telnet off",
        "set inactivity-timeout 10",
        "set snmp agent-version v3-Only",
        "set message banner off",
        "set static-route 192.0.2.128/25 nexthop gateway logical eth1 on",
        "set static-route 192.0.2.64/26 nexthop blackhole",
    ):
        assert line in result.text.splitlines()
    again = parse_gaia(result.text).document.devices[0]
    before, after = document.devices[0].contexts[0], again.contexts[0]
    assert again.name == "gw-durci"
    assert [i.addresses for i in after.interfaces] == [i.addresses for i in before.interfaces]
    assert [r.destination for r in after.routes] == [r.destination for r in before.routes]
    assert after.admin_access is not None and not after.admin_access.services
    assert after.admin_access.session_timeout_minutes == 10


def test_regeneration_keeps_banner_and_telnet() -> None:
    document = _renamed(parse_gaia(TEXT).document, banner="ligne 1\nligne 2")
    text = render(document).text
    admin = parse_gaia(text).document.devices[0].contexts[0].admin_access
    assert admin is not None and admin.banner == "ligne 1\nligne 2" and admin.services


@pytest.mark.parametrize(
    "line",
    [
        "set hostname",
        "set interface eth0 mtu 1500",
        "set interface eth0 ipv4-address pas-une-adresse mask-length 24",
        "set static-route default nexthop gateway address 192.0.2.1 off",
        "set static-route default nexthop gateway address 192.0.2.1 metric 2 on",
        "set static-route 2001:db8::/32 nexthop gateway address 192.0.2.1 on",
        "set static-route default nexthop reject",
        "set ntp autre",
        "set inactivity-timeout beaucoup",
        "set message banner peut-etre",
        "set snmp location baie",
        "set net-access telnet peut-etre",
        "add aaa radius-servers priority 1",
        "add aaa radius-servers priority 1 host",
        "add user",
        "set user admin shell /bin/bash",
        "add rba user admin domain-type System",
        "add syslog log-remote-address",
    ],
)
def test_unread_commands_are_kept(line: str) -> None:
    result = parse_gaia(f"set hostname gw\n{line}\n")
    (block,) = result.document.devices[0].contexts[0].unparsed
    assert block.text == line
    assert "unparsed" in features(result)


def test_disabled_services_and_defaults() -> None:
    text = "set ntp server primary 192.0.2.1 version 4\nset ntp active off\nset snmp agent off\n"
    device = parse_gaia(text).document.devices[0]
    admin = device.contexts[0].admin_access
    assert device.name == "gaia"
    assert admin is not None and not admin.ntp_servers and not admin.snmp_versions
    only = parse_gaia("set snmp agent on\nset snmp agent-version v3-Only\n").document
    access = only.devices[0].contexts[0].admin_access
    assert access is not None and access.snmp_versions == ("v3",)


def test_words_round_trip() -> None:
    words = ["set", "message", 'a "b" c', "back\\slash", "", "simple"]
    assert split_words(join_words(words)) == words


def test_round_trip_and_invalid_encoding() -> None:
    document = parse_gaia(TEXT).document
    assert nir_equivalent(document, parse_gaia(render(document).text).document)
    with pytest.raises(ValidationError, match="UTF-8"):
        GaiaParser().parse(request(b"set hostname \xff"))


def test_empty_device_renders_nothing() -> None:
    document = parse_gaia("set hostname x\n").document
    device = document.devices[0].model_copy(update={"contexts": ()})
    assert render(document.model_copy(update={"devices": (device,)})).text == ""
