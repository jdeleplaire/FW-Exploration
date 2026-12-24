"""Lecture des trois écritures Junos, secrets et groupes de configuration."""

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.document import iter_elements
from fwaudit.model.report import Severity
from fwaudit.parsers.juniper import JunosParser, lexer, parser, tree
from fwaudit.parsers.registry import detect_parser
from fwaudit.vendors import juniper
from tests.unit.parsers.cisco.helpers import context, features, names, rules
from tests.unit.parsers.juniper.helpers import BASE, FIXTURES, fixture, junos, parse, policy

KEY = bytes(32)
BRACES = """
system { host-name fw; services { ssh; } }
security {
    policies {
        from-zone trust to-zone untrust {
            policy web {
                match { source-address any; destination-address any; application [ a b ]; }
                then { permit; }
            }
        }
    }
}
"""


def _words(text: str) -> list[str]:
    return [s.text for s in lexer.read(text, KEY).statements]


@pytest.mark.parametrize("path", sorted(FIXTURES.iterdir()), ids=lambda p: p.name)
def test_detection_and_no_secret(path: object) -> None:
    data = (FIXTURES / str(getattr(path, "name", ""))).read_bytes()
    assert isinstance(detect_parser(data), JunosParser)
    dumped = parse(data).document.model_dump_json()
    assert "NotAReal" not in dumped
    assert "FWAUDIT-SECRET-REF" in dumped or b"NotAReal" not in data


@pytest.mark.parametrize(
    "text",
    [
        "set hostname gw-1\nset interface eth0 state on\n",  # Gaia
        "config system global\nend\n",
        "hostname fw\ninterface GigabitEthernet0/0\n",
        "<config><devices/></config>",
        "<configuration><other/></configuration>",
        "",
    ],
)
def test_other_formats_are_not_junos(text: str) -> None:
    assert not JunosParser().detect(text.encode())


def test_braces_give_the_same_statements_as_set() -> None:
    found = _words(BRACES)
    prefix = "set " + "security policies from-zone trust to-zone untrust policy web"
    assert found == [
        "set system host-name fw",
        "set system services ssh",
        f"{prefix} match source-address any",
        f"{prefix} match destination-address any",
        f"{prefix} match application a",
        f"{prefix} match application b",
        f"{prefix} then permit",
    ]


def test_three_writings_agree_on_the_same_configuration() -> None:
    """Le même extrait en XML, en accolades et en « set » donne les mêmes règles."""
    xml = context(fixture("srx.xml"))
    text = "\n".join(
        line
        for element in iter_elements(xml)
        for _, line in juniper.source_lines(element)
        if line.startswith("set")
    )
    again = context(parse(text))
    assert [r.name for r in rules(again).values()] == ["navigation", "ancienne"]
    assert names(again, rules(again)["navigation"].services) == ["junos-http", "junos-https"]


def test_inactive_and_quoted_words() -> None:
    text = 'inactive: system { login { message "a \\"b\\"\\nc"; } }\nsecurity { alg; }\n'
    assert _words(text) == [
        'set system login message "a \\"b\\"\\nc"',
        "set security alg",
        "deactivate system",
    ]
    reading = lexer.read('set system login message "a \\"b\\"\\nc"\n', KEY)
    assert reading.statements[0].words[-1] == 'a "b"\nc'
    assert juniper.split_command(reading.statements[0].text)[-1] == 'a "b"\nc'


@pytest.mark.parametrize(
    "text",
    [
        "security { policies {",
        "security { } }\n",
        "\xff".encode("latin-1") + b"\nset security x y\n",
        b"<configuration><security></configuration>",
    ],
)
def test_unreadable_files_are_refused(text: str | bytes) -> None:
    with pytest.raises(ValidationError):
        parse(text)


def test_bounds() -> None:
    with pytest.raises(ValidationError, match="trop longue"):
        lexer.read("set a " + "b " * 300 + "\n", KEY)
    many = "[ " + "x " * 200 + "]"
    with pytest.raises(ValidationError, match="liste trop longue"):
        lexer.read(f"security {{ a {many} {many}; }}", KEY)
    with pytest.raises(ValidationError):
        lexer.read("a { " * 100 + "} " * 100, KEY)


def test_script_and_broken_lines_are_reported() -> None:
    result = parse(
        "user@fw> show configuration | display set\n"
        "set system host-name fw\ndelete security policies\nset\nn'importe quoi\n"
    )
    found = {i.feature: i.severity for i in result.report.issues}
    assert found["file.script"] is Severity.BLOCKING
    assert "file.unreadable" in found
    assert result.document.devices[0].name == "fw"


def test_secret_annotation_masks_the_value() -> None:
    result = parse(
        'system { host-name fw; x { y "NotARealHidden"; ## SECRET-DATA\n } }\nsecurity { alg; }\n'
    )
    assert "NotARealHidden" not in result.document.model_dump_json()
    assert "secrets.masked" in features(result)


def test_incoherent_document_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_: object) -> None:
        raise ValueError("boucle")

    monkeypatch.setattr(parser, "read_routes", broken)
    with pytest.raises(ValidationError, match="incohérente : boucle"):
        junos()
    monkeypatch.setattr(parser, "read_routes", lambda _: parser._read(None))  # type: ignore[arg-type]
    with pytest.raises(AttributeError):
        junos()


# --- Groupes -------------------------------------------------------------------------------------


def test_groups_are_inherited() -> None:
    result = fixture("groupes.conf")
    ctx = context(result)
    assert result.document.devices[0].name == "fw-grappe-a"
    found = rules(ctx)
    assert list(found) == ["sortie-web", "tout-sortir", "rejet-commun"]
    assert all(rule.log.at_end for rule in list(found.values())[:2])  # groupe à jokers
    assert not found["tout-sortir"].enabled
    assert found["rejet-commun"].vendor_extensions[juniper.EXT_SOURCE] == []
    assert found["rejet-commun"].vendor_extensions[juniper.EXT_INHERITED] == ["socle"]
    assert {"groups.applied", "groups.node", "policy.inherited"} <= features(result)
    ports = {i.name: i.addresses for i in ctx.interfaces}
    assert ports["fxp0.0"] == ("192.0.2.201/26",)


def test_groups_missing_nested_excepted_and_local_priority() -> None:
    result = junos(
        "groups a system host-name du-groupe",
        "groups a system ntp server 192.0.2.9",
        "groups a apply-groups b",
        "groups b system ntp server 192.0.2.8",
        "apply-groups a",
        "apply-groups absent",
        "system host-name local",
        "system apply-groups-except b",
        *policy("p"),
    )
    assert result.document.devices[0].name == "local"
    assert {"groups.missing", "groups.nested"} <= features(result)
    admin = context(result).admin_access
    assert admin is not None and admin.ntp_servers == ("192.0.2.9",)


def test_group_exception_is_honoured() -> None:
    result = junos(
        "groups a system ntp server 192.0.2.9",
        "apply-groups a",
        "system apply-groups-except a",
        "system host-name x",
        *policy("p"),
    )
    assert context(result).admin_access is None


def test_too_many_inherited_statements(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tree, "MAX_INHERITED", 1)
    with pytest.raises(ValidationError):
        fixture("groupes.conf")


def test_logical_systems_and_tenants() -> None:
    result = fixture("systemes_logiques.set")
    contexts = result.document.devices[0].contexts
    assert [(c.name, c.kind) for c in contexts] == [
        ("default", "default"),
        ("client-a", "logical-system"),
        ("client-b", "tenant"),
    ]
    assert contexts[1].rulebases[0].implicit_action.value == "allow"
    admin = contexts[1].admin_access
    assert admin is not None and admin.vendor_extensions[juniper.EXT_SERVICES_ONLY]
    twice = junos(
        "logical-systems x security alg ftp disable", "tenants x security alg ftp disable"
    )
    assert [c.name for c in twice.document.devices[0].contexts] == ["default", "x", "x_2"]
    assert len(BASE) == 4
