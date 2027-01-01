"""Présentation des valeurs : texte, liens, secrets."""

import pytest

from fwaudit.explore.present import MASKED, Item, items, origin_text, remarks, service_text
from fwaudit.explore.views import VIEWS
from fwaudit.web.i18n import translate


def service(protocol: int, **values: object) -> dict[str, object]:
    base = {"source_ports": [], "destination_ports": [], "icmp_type": None, "icmp_code": None}
    return {"protocol": protocol, **base, **values}


@pytest.mark.parametrize(
    ("data", "text"),
    [
        (
            service(6, destination_ports=[{"start": 80, "end": 80}, {"start": 90, "end": 99}]),
            "tcp/80,90-99",
        ),
        (service(17, source_ports=[{"start": 53, "end": 53}]), "udp (ports source 53)"),
        (service(1, icmp_type=8, icmp_code=0), "icmp type 8 code 0"),
        (service(47), "protocole IP 47"),
    ],
)
def test_service_text(data: dict[str, object], text: str) -> None:
    assert service_text(data) == text


def test_secrets_are_never_shown() -> None:
    reference = {"secret_type": "psk", "fingerprint": "0" * 16, "location": "x"}
    account = {"name": "admin", "role": None, "password": reference}
    assert items([reference], {}) == [Item(MASKED)]
    assert items([account], {}) == [Item(f"name : admin ; password : {MASKED}")]
    assert items("cle FWAUDIT-SECRET-REF:" + "a" * 16, {}) == [Item(f"cle {MASKED}")]


def test_values() -> None:
    assert items(None, {}) == items([], {}) == []
    assert items(True, {}) == [Item("oui")] and items(False, {}) == [Item("non")]
    assert items(True, {}, "enabled") == [Item("active")]
    assert items(["zone-1", "any"], {"zone-1": "interne"}) == [
        Item("interne", "zone-1"),
        Item("any"),
    ]


def test_origin_and_remarks() -> None:
    origin = {"level": "device_group", "name": "site-a", "pushed": True}
    assert origin_text(origin) == "device group « site-a » (poussé par Panorama)"
    assert origin_text(None) == ""
    data = {
        "unmodeled": ["x"],
        "schedule_id": "s",
        "source_hip": ["h"],
        "rule_type": "intrazone",
        "overridden_by": {"level": "vsys", "name": "v", "pushed": False},
    }
    assert len(remarks(data)) == 5
    assert remarks({}) == []


def test_every_label_exists() -> None:
    for view in VIEWS:
        assert translate(f"view.{view.key}") != f"view.{view.key}"
        for column in view.columns:
            assert translate(f"field.{column.key}") != f"field.{column.key}"
