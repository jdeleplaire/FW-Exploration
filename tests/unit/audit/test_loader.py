"""Tests du chargement et de la validation des packs de règles."""

from pathlib import Path
from typing import Any

import pytest

from fwaudit.audit import loader
from fwaudit.audit.loader import PackError, load_pack, load_packs, read_yaml
from fwaudit.audit.rules import Referential

from .conftest import RULES, manifest_data, rule_data, write_pack


def condition(match: dict[str, Any], subject: str = "security_rule") -> dict[str, Any]:
    return {"subject": subject, "match": match}


def test_shipped_packs_are_valid() -> None:
    packs = load_packs(RULES)
    assert [p.manifest.id for p in packs] == [
        "anssi",
        "fwaudit",
        "paloalto",
    ]
    for pack in packs:
        assert pack.rules, pack.manifest.id
        assert [r.id for r in pack.rules] == sorted(r.id for r in pack.rules)
        assert {r.referential for r in pack.rules} == {pack.manifest.referential}


def test_shipped_rules_still_needing_a_reference_check() -> None:
    """Règles que le document cité ne couvre pas entièrement (docs/referentiels/README.md)."""
    rules = [r for p in load_packs(RULES) for r in p.rules]
    assert {r.id for r in rules if r.reference_a_verifier} == {
        "ANSSI-ADM-002",
        "ANSSI-FLT-004",
        "ANSSI-FLT-009",
        "ANSSI-FLT-010",
        "ANSSI-FLT-014",
        "FWA-VPN-001",
    }
    for rule in rules:
        # Hors du pack « fwaudit », chaque contrôle cite un document du catalogue.
        cited = rule.reference.section and rule.reference.version and rule.reference.url
        assert cited or (rule.referential is Referential.FWAUDIT and rule.reference_a_verifier)


def test_load_pack_returns_sorted_rules(tmp_path: Path) -> None:
    directory = write_pack(
        tmp_path,
        {"b.yaml": rule_data(id="ANSSI-TST-002"), "a.yaml": rule_data(id="ANSSI-TST-001")},
    )
    pack = load_pack(directory)
    assert pack.manifest.referential is Referential.ANSSI
    assert [r.id for r in pack.rules] == ["ANSSI-TST-001", "ANSSI-TST-002"]


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (rule_data(condition=condition({"fact": "nope", "is": True})), "fait inconnu"),
        (rule_data(condition=condition({"fact": "name", "gt": 1})), "opérateur gt non permis"),
        (
            rule_data(condition=condition({"fact": "extensions", "has_key": "x"})),
            "réservé aux règles vendor_specific",
        ),
        (
            rule_data(
                condition=condition(
                    {"fact": "services", "overlaps": [{"protocol": "gre", "ports": "1"}]}
                )
            ),
            "protocole inconnu",
        ),
        (rule_data(referential="paloalto"), "référentiel paloalto ≠ pack anssi"),
        (rule_data(vendors=["paloalto", "acme"]), "constructeurs inconnus : acme"),
        (rule_data(severity="urgent"), "severity"),
    ],
)
def test_inconsistent_rules_are_refused(tmp_path: Path, rule: dict[str, Any], message: str) -> None:
    directory = write_pack(tmp_path, {"r.yaml": rule})
    with pytest.raises(PackError, match=message):
        load_pack(directory)


def test_vendor_specific_rules_may_read_extensions(tmp_path: Path) -> None:
    rule = rule_data(
        vendor_specific=True,
        vendors=["paloalto"],
        condition=condition({"fact": "extensions", "has_key": "paloalto.service"}),
    )
    assert load_pack(write_pack(tmp_path, {"r.yaml": rule})).rules[0].vendor_specific


def test_all_problems_are_reported_together(tmp_path: Path) -> None:
    directory = write_pack(
        tmp_path,
        {
            "a.yaml": rule_data(),
            "b.yaml": rule_data(),
            "c.yaml": rule_data(id="ANSSI-TST-003", referential="paloalto"),
        },
        manifest=manifest_data(nir=[9]),
    )
    with pytest.raises(PackError) as caught:
        load_pack(directory)
    text = str(caught.value)
    assert "identifiant en double : ANSSI-TST-001" in text
    assert "référentiel paloalto" in text
    assert "NIR" in text


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("id: [", "YAML invalide"),
        ("- liste\n- pas une table\n", "une table YAML est attendue"),
        ("!!python/object/apply:os.system ['true']\n", "YAML invalide"),
    ],
)
def test_bad_yaml_is_refused(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "r.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PackError, match=message):
        read_yaml(path)


def test_non_utf8_yaml_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "r.yaml"
    path.write_bytes(b"title: \xff\xfe\n")
    with pytest.raises(PackError, match="YAML invalide"):
        read_yaml(path)


def test_oversized_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_FILE_BYTES", 10)
    path = tmp_path / "r.yaml"
    path.write_text("title: une valeur assez longue\n", encoding="utf-8")
    with pytest.raises(PackError, match="trop volumineux"):
        read_yaml(path)


def test_too_many_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_RULES", 1)
    rules = {"a.yaml": rule_data(), "b.yaml": rule_data(id="ANSSI-TST-002")}
    with pytest.raises(PackError, match="plus de 1 règles"):
        load_pack(write_pack(tmp_path, rules))


def test_invalid_rule_file_is_reported(tmp_path: Path) -> None:
    directory = write_pack(tmp_path, {"r.yaml": rule_data()})
    (directory / "bad.yaml").write_text("id: [", encoding="utf-8")
    with pytest.raises(PackError, match=r"bad\.yaml : YAML invalide"):
        load_pack(directory)


def test_manifest_problems(tmp_path: Path) -> None:
    missing = tmp_path / "vide"
    missing.mkdir()
    with pytest.raises(PackError, match=r"pack\.yaml absent"):
        load_pack(missing)
    with pytest.raises(PackError, match="version"):
        load_pack(write_pack(tmp_path, {}, manifest=manifest_data(version="v1"), name="v"))
    with pytest.raises(PackError, match="identifiant anssi ≠ répertoire autre"):
        load_pack(write_pack(tmp_path, {}, manifest=manifest_data("anssi"), name="autre"))


def test_load_packs_selection_and_errors(tmp_path: Path) -> None:
    with pytest.raises(PackError, match="introuvable"):
        load_packs(tmp_path / "absent")
    write_pack(tmp_path, {"r.yaml": rule_data()})
    write_pack(
        tmp_path,
        {"r.yaml": rule_data(id="PAN-TST-001", referential="paloalto")},
        manifest=manifest_data("paloalto", referential="paloalto"),
        name="paloalto",
    )
    (tmp_path / "pas-un-pack").mkdir()
    assert [p.manifest.id for p in load_packs(tmp_path)] == ["anssi", "paloalto"]
    assert [p.manifest.id for p in load_packs(tmp_path, only=["paloalto"])] == ["paloalto"]
    with pytest.raises(PackError, match="packs introuvables : cis"):
        load_packs(tmp_path, only=["anssi", "cis"])


def test_rule_id_shared_by_two_packs_is_refused(tmp_path: Path) -> None:
    write_pack(tmp_path, {"r.yaml": rule_data()})
    write_pack(tmp_path, {"r.yaml": rule_data()}, manifest=manifest_data("anssi2"), name="anssi2")
    with pytest.raises(PackError, match="présente dans anssi et anssi2"):
        load_packs(tmp_path)
