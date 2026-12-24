"""Lecteur CLI FortiOS : découpage, arbre, erreurs de structure et écriture canonique."""

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.vendors import fortinet_cli as cli

SAMPLE = """#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0
#conf_file_ver=1
config system global
    set hostname "fgt \\"lab\\""
    set admintimeout 15
    unset timezone
end
# commentaire ignoré
config firewall address
    edit "a"
        set subnet 192.0.2.0 255.255.255.0
        append member "x"
    next
    edit "a"
        set comment "doublon"
    next
end
"""


def test_parse_builds_tree_and_header() -> None:
    root = cli.parse(SAMPLE)
    assert root.header == [
        "#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0",
        "#conf_file_ver=1",
    ]
    system = root.config("system global")
    assert system is not None
    assert system.value("hostname") == 'fgt "lab"'
    assert system.value("absent", "défaut") == "défaut"
    assert system.text("absent") is None
    assert system.settings["unset:timezone"].command == "unset"
    address = root.config("firewall address")
    assert address is not None
    entries = address.entries()
    assert [e.name for e in entries] == ["a"]  # le doublon n'est pas rendu
    assert not address.children[1].consumed
    assert entries[0].text("subnet") == "192.0.2.0 255.255.255.0"
    assert cli.path_names(entries[0]) == ["firewall address"]


def test_append_extends_previous_setting() -> None:
    root = cli.parse(
        'config firewall addrgrp\nedit "g"\nset member "a"\nappend member "b"\nnext\nend'
    )
    group = root.children[0].children[0]
    assert group.values("member") == ["a", "b"]


def test_quoted_value_may_span_lines() -> None:
    root = cli.parse(
        'config system global\nset post-login-banner "ligne 1\nligne 2"\nend\nconfig x\nend'
    )
    assert root.children[0].value("post-login-banner") == "ligne 1\nligne 2"
    assert root.children[1].line_start == 5


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('config system global\nset hostname "x\n', "guillemet non fermé"),
        ("config system global\n", "non fermé"),
        ("edit 1\nnext\n", "mal placé"),
        ("config\nend\n", "mal placé"),
        ("config a\nnext\n", "sans bloc"),
        ("end\n", "sans bloc"),
        ("set hostname x\n", "hors bloc"),
        ("config a\nset\nend\n", "hors bloc"),
        ("config a\nexecute reboot\nend\n", "commande inconnue"),
        ("config a\n" * 40, "imbrication"),
    ],
)
def test_malformed_structure_is_rejected(text: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        cli.parse(text)


def test_extras_keeps_unread_settings_and_blocks() -> None:
    root = cli.parse(
        'config firewall policy\nedit 1\nset name "p"\nset uuid u-1\nunset comments\n'
        "config sub\nset k v\nend\nnext\nend\n"
    )
    entry = root.children[0].children[0]
    assert entry.value("name") == "p"
    extras = entry.extras()
    assert extras == {
        "uuid": ["u-1"],
        "unset:comments": [],
        cli.BLOCKS_KEY: ["config sub\n    set k v\nend"],
    }
    assert entry.extras() == {}  # une seconde lecture ne rend plus rien
    target = cli.new_entry(cli.new_config(cli.Node("root"), "firewall policy"), "1")
    cli.restore(target, extras)
    cli.restore(target, "ignoré")
    assert cli.dump(target) == cli.dump(entry).replace('    set name "p"\n', "")


def test_dump_is_canonical() -> None:
    root = cli.parse(SAMPLE)
    text = cli.dump(root)
    assert text.startswith("#config-version=")
    assert '    set hostname "fgt \\"lab\\""' in text
    assert "    set subnet 192.0.2.0 255.255.255.0" in text
    assert cli.dump(cli.parse(text)) == text


def test_render_token_quotes_when_needed() -> None:
    assert cli.render_token(cli.Token("simple")) == "simple"
    assert cli.render_token(cli.Token("deux mots")) == '"deux mots"'
    assert cli.render_token(cli.Token("")) == '""'
    assert cli.render_token(cli.Token("a\\b", quoted=True)) == '"a\\\\b"'


def test_builders() -> None:
    root = cli.Node("root")
    config = cli.new_config(root, "firewall address")
    assert cli.new_config(root, "firewall address") is config
    assert config.tokens == cli.tokens(["firewall", "address"])
    numbered = cli.new_entry(config, "7")
    named = cli.new_entry(config, "srv")
    cli.put(named, "subnet", ["192.0.2.1", "255.255.255.255"])
    cli.put(named, "comment", [])  # valeur vide : réglage non écrit
    cli.put(named, "associated-interface", ["port1"], quoted=True)
    assert cli.dump(numbered) == "edit 7\nnext"
    assert cli.dump(named) == (
        'edit "srv"\n    set subnet 192.0.2.1 255.255.255.255\n'
        '    set associated-interface "port1"\nnext'
    )


def test_parse_fragment_reads_isolated_entries() -> None:
    nodes = cli.parse_fragment('edit "x"\n    set k v\nnext\nedit "y"\nnext')
    assert [n.name for n in nodes] == ["x", "y"]
    assert all(n.parent is None for n in nodes)
    assert [n.name for n in cli.parse_fragment("config a\nend")] == ["a"]
    assert cli.parse_fragment("") == []
