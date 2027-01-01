"""Onglets Sécurité et Système : tableaux, filtres, recherche, usages, filtres enregistrés."""

from __future__ import annotations

import html
import re
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwaudit.auth.rbac import Role
from fwaudit.core.clock import FixedClock
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import ConfigImportRow, ElementRow, Project, SavedFilterRow
from fwaudit.explore import saved as saved_module
from fwaudit.explore.query import PAGE_SIZE, Criteria, Explorer
from fwaudit.explore.saved import SavedFilters
from fwaudit.explore.views import VIEWS, Tab, View, find_view, tab_views
from fwaudit.imports.index import ModelIndex
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.paloalto import PanosParser

from .helpers import make_user
from .test_web import _login

pytestmark = pytest.mark.integration
FIXTURES = Path("tests/fixtures/synthetic/parsers/paloalto")
Importer = Callable[[bytes], ConfigImportRow]


def rulebase(count: int) -> bytes:
    """Configuration synthétique de ``count`` règles."""
    rules = "".join(
        f'<entry name="regle-{i:05}"><from><member>any</member></from><to><member>any</member></to>'
        "<source><member>any</member></source><destination><member>any</member></destination>"
        "<application><member>any</member></application><service><member>any</member></service>"
        "<action>allow</action></entry>"
        for i in range(1, count + 1)
    )
    template = (FIXTURES / "snippets" / "device_template.xml").read_text()
    tree = (
        f'<vsys><entry name="vsys1"><rulebase><security><rules>{rules}</rules></security>'
        "</rulebase></entry></vsys>"
    )
    return template.replace("__TREE__", tree).encode()


def crossed(count: int) -> bytes:
    """``count`` règles citant chacune un objet distinct, pour mesurer les jointures."""
    objects = "".join(
        f'<entry name="hote-{i}"><ip-netmask>2001:db8::{i:x}</ip-netmask></entry>'
        for i in range(1, count + 1)
    )
    data = rulebase(count).decode().replace("<rulebase>", f"<address>{objects}</address><rulebase>")
    numbers = iter(range(1, count + 1))
    source = "<source><member>any</member></source>"
    return re.sub(
        source, lambda _: f"<source><member>hote-{next(numbers)}</member></source>", data
    ).encode()


@pytest.fixture
def load(db: Session, projects: dict[str, Project], clock: FixedClock) -> Importer:
    """Enregistre dans le projet A une configuration analysée et indexée."""

    def run(data: bytes) -> ConfigImportRow:
        now = clock.now()
        result = PanosParser().parse(ParseRequest(data, "c.xml", now, bytes(range(32))))
        row = ConfigImportRow(
            project=projects["a"],
            filename="c.xml",
            sha256="0" * 64,
            size=len(data),
            original=b"x",
            status="succeeded",
            parser="paloalto.panos",
            created_at=now,
            updated_at=now,
        )
        db.add(row)
        db.flush()
        ModelIndex.of(row.id, result.document).store(db)
        db.commit()
        return row

    return run


@pytest.fixture
def multi(load: Importer) -> ConfigImportRow:
    """Configuration multi-vsys."""
    return load((FIXTURES / "multi_vsys.xml").read_bytes())


@pytest.fixture
def full(load: Importer) -> ConfigImportRow:
    """Configuration avec VPN, HA, profils et listes."""
    return load((FIXTURES / "full_system.xml").read_bytes())


def view(key: str) -> View:
    return next(v for v in VIEWS if v.key == key)


def found(db: Session, row: ConfigImportRow, key: str, **params: str) -> list[str]:
    """Noms trouvés dans la vue ``key``."""
    target = view(key)
    page = Explorer(db, row.id).page(target, Criteria.parse(target, params))
    assert page.total == len(page.rows)
    return [r.name for r in page.rows]


# --- Requêtes -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"f_name": "WEB"}, ["web-entrant"]),
        ({"f_enabled": "no"}, ["dns-sortant"]),
        ({"f_enabled": "peut-être"}, None),
        ({"f_action": "reject"}, ["rejet-final"]),
        ({"f_stage": "default", "f_context": "fw-lab-01 / vsys1"}, ["intra", "inter"]),
        ({"f_destinations": "grp-web"}, ["web-entrant"]),
        ({"f_destinations": "%"}, []),
        ({"f_name": "' OR 1=1 --"}, []),
        ({"q": "srv-web"}, ["web-entrant", "admin-interne"]),  # par son groupe, puis directement
        ({"q": "web-entrant", "f_action": "deny"}, []),
    ],
)
def test_rule_filters(
    db: Session, multi: ConfigImportRow, params: dict[str, str], expected: list[str] | None
) -> None:
    names = found(db, multi, "rules", **params)
    if expected is None:
        assert len(names) == len(found(db, multi, "rules"))  # valeur inconnue : filtre ignoré
    elif expected == ["intra", "inter"]:
        assert names == ["intrazone-default", "interzone-default"]
    else:
        assert names == expected


def test_address_search_goes_through_groups(db: Session, multi: ConfigImportRow) -> None:
    address = db.scalars(select(ElementRow).where(ElementRow.name == "srv-web")).first()
    assert address is not None
    value = address.data["value"]
    assert "srv-web" in found(db, multi, "objects", q=value)
    assert "srv-web" in found(db, multi, "objects", f_value=value)
    assert "srv-web" in found(db, multi, "objects", f_value=value[:6])
    assert "web-entrant" in found(db, multi, "rules", q=value)
    assert "web-entrant" in found(db, multi, "rules", f_destinations=value)
    assert found(db, multi, "rules", f_destinations="203.0.113.77") == []
    assert found(db, multi, "objects", f_value="inexistant") == []


def test_any_log_and_hits_filters(db: Session, full: ConfigImportRow) -> None:
    assert "profil-absent" in found(db, full, "rules", f_sources="any")
    assert "sortie-web" not in found(db, full, "rules", f_sources="any")
    ended = found(db, full, "rules", f_log="end")
    assert "interzone-default" in ended
    assert not set(ended) & set(found(db, full, "rules", f_log="none"))
    assert found(db, full, "rules", f_log="start") == []
    assert len(found(db, full, "rules", f_hits="unknown")) == 4
    assert found(db, full, "rules", f_hits="used") == found(db, full, "rules", f_hits="unused")


def test_other_views(db: Session, full: ConfigImportRow) -> None:
    assert found(db, full, "urls", f_entries="interdit.example") == ["urls-bloquees"]
    assert found(db, full, "crypto", f_protocol="ike", f_encryption="3DES") == ["ike-faible"]
    assert found(db, full, "vpn", f_enabled="no") == ["gw-dynamique"]
    assert found(db, full, "objects", f_origin="shared") == ["edl-ip", "edl-url"]
    assert found(db, full, "ha")[0].startswith("deviceconfig/high")
    assert found(db, full, "policies") == ["rulebase/decryption"]


def test_every_element_is_in_a_view(db: Session, full: ConfigImportRow) -> None:
    """Rien n'est caché : chaque élément indexé figure dans une vue au moins."""
    shown: set[str] = set()
    explorer = Explorer(db, full.id)
    for item in VIEWS:
        page = explorer.page(item, Criteria())
        shown |= {r.element_id for r in page.rows}
        assert explorer.counts("").get(item.key, 0) == page.total
        assert page.total <= PAGE_SIZE
    stored = db.scalars(select(ElementRow.element_id).where(ElementRow.import_id == full.id))
    assert set(stored) == shown


def test_criteria_ignore_unknown_and_absurd_parameters() -> None:
    rules = view("rules")
    parsed = Criteria.parse(
        rules, {"q": " x " + "y" * 500, "f_inconnu": "1", "f_stage": "x", "page": "-3"}
    )
    assert len(parsed.search) == 200 and parsed.filters == {} and parsed.page == 1
    assert Criteria.parse(rules, {"page": "9" * 50}).page == 1
    assert Criteria.parse(rules, {"page": "3", "f_name": "a"}).params(3) == {
        "f_name": "a",
        "page": "3",
    }
    assert find_view(Tab.SYSTEM, "rules") is None
    assert tab_views(Tab.SECURITY)[0].key == "rules"


# --- Pages ----------------------------------------------------------------------------------


@pytest.fixture
def reader(client: TestClient, db: Session, clock: FixedClock, projects: dict[str, Project]) -> str:
    """Lecteur du projet A connecté ; donne son jeton CSRF."""
    make_user(db, "lecteur", role=Role.READER, project_id=projects["a"].id)
    db.commit()
    return _login(client, clock, "lecteur")


@pytest.mark.usefixtures("reader")
def test_all_views_render(client: TestClient, full: ConfigImportRow) -> None:
    for item in VIEWS:
        response = client.get(f"/imports/{full.id}/{item.tab.value}", params={"view": item.key})
        assert response.status_code == 200, item.key
        text = response.text
        # Aucun libellé manquant, aucun secret, aucun script ni style en ligne.
        assert not re.search(r">\s*(view|field|explore)\.[a-z_.]+", text), item.key
        assert "FWAUDIT-SECRET-REF" not in text
        assert not re.search(r"\son[a-z]+=|\sstyle=|hx-on|<style|javascript:", text, re.IGNORECASE)
        assert text.lower().count("<script") == 1
        assert '<script src="/static/htmx.min.js" defer></script>' in text
    assert client.get(f"/imports/{full.id}/security", params={"view": "ha"}).status_code == 404


@pytest.mark.usefixtures("reader")
def test_every_element_page_renders(client: TestClient, db: Session, full: ConfigImportRow) -> None:
    for element_id in db.scalars(select(ElementRow.element_id)).all():
        response = client.get(f"/imports/{full.id}/elements/{element_id}")
        assert response.status_code == 200, element_id
        assert not re.search(r">\s*(view|field|explore)\.[a-z_.]+", response.text), element_id
        assert "FWAUDIT-SECRET-REF" not in response.text
    missing = f"/imports/{full.id}/elements/rule-" + "0" * 24
    assert client.get(missing).status_code == 404
    assert client.get(f"/imports/{full.id}/elements/x'--").status_code == 400


@pytest.mark.usefixtures("reader")
def test_usages_of_an_object(client: TestClient, db: Session, multi: ConfigImportRow) -> None:
    web = db.scalars(select(ElementRow).where(ElementRow.name == "srv-web")).first()
    assert web is not None
    usages, total = Explorer(db, multi.id).usages(web.element_id)
    assert total == len(usages)
    by_name = {u.row.name: u.direct for u in usages}
    assert by_name["grp-web"] is True and by_name["web-entrant"] is False
    text = client.get(f"/imports/{multi.id}/elements/{web.element_id}").text
    assert "grp-web" in text and "indirectement" in text


@pytest.mark.usefixtures("reader")
def test_unresolved_references_are_reported(client: TestClient, full: ConfigImportRow) -> None:
    """Signalées sur l'élément et partout où il est cité."""
    text = client.get(f"/imports/{full.id}/system", params={"view": "vpn"}).text
    assert "gw-absente (non résolu)" in text and "ipsec-absent (non résolu)" in text
    assert "gw-site (non résolu)" not in text
    assert text.count("référence non résolue") == 1


@pytest.mark.usefixtures("reader")
def test_imported_names_are_escaped(client: TestClient, load: Importer) -> None:
    name = "&lt;img src=x onerror=alert(1)&gt;"
    data = rulebase(1).replace(b"regle-00001", name.encode())
    text = client.get(f"/imports/{load(data).id}/security").text
    assert "<img" not in text and name in text


@pytest.mark.usefixtures("reader")
def test_ten_thousand_rules_are_paged(client: TestClient, load: Importer) -> None:
    row = load(rulebase(10_000))
    url = f"/imports/{row.id}/security"
    text = client.get(url, params={"page": "100"}).text
    assert "regle-09900" not in text and "regle-09901" in text
    assert "10002 résultat(s)" in text and "page 100 / 101" in text
    last = client.get(url, params={"page": "99999"})
    assert "interzone-default" in last.text
    assert last.headers["hx-push-url"].endswith("page=101")
    # Le rang affiché est celui de la politique, pas celui du résultat filtré.
    filtered = client.get(url, params={"f_name": "regle-04242"}).text
    assert ">4242</td>" in filtered and "1 résultat(s)" in filtered


def test_searches_stay_fast_on_a_large_policy(db: Session, load: Importer) -> None:
    """Chaque requête garde le verrou de la base : aucune ne doit croître avec règles x objets."""
    explorer = Explorer(db, load(crossed(10_000)).id)
    rules = view("rules")
    for params, total in (
        ({"f_sources": "hote-99"}, 111),
        ({"f_sources": "2001:db8::/32"}, 10_000),
        ({"q": "2001:db8::/32"}, 10_000),
        ({"q": "hote-"}, 10_000),
    ):
        start = time.perf_counter()
        assert explorer.page(rules, Criteria.parse(rules, params)).total == total
        assert time.perf_counter() - start < 3, params  # environ 0,2 s ; 30 s sans les bons index


def test_old_import_without_index_says_so(
    client: TestClient, db: Session, reader: str, multi: ConfigImportRow
) -> None:
    assert reader
    db.query(ElementRow).delete()
    db.commit()
    assert "réimportez-la" in client.get(f"/imports/{multi.id}/security").text


def test_expired_session_redirects_the_whole_page(
    client: TestClient, multi: ConfigImportRow
) -> None:
    response = client.get(f"/imports/{multi.id}/security", headers={"HX-Request": "true"})
    assert (response.status_code, response.headers["hx-redirect"]) == (204, "/login")


# --- Accès et filtres enregistrés -------------------------------------------------------------


def test_access_to_an_analysed_import(
    client: TestClient,
    db: Session,
    clock: FixedClock,
    projects: dict[str, Project],
    multi: ConfigImportRow,
) -> None:
    make_user(db, "etranger", role=Role.AUDITOR, project_id=projects["b"].id)
    element = db.scalars(select(ElementRow.element_id)).first()
    db.commit()
    csrf = _login(client, clock, "etranger")
    for path in ("security", "system", f"elements/{element}"):
        assert client.get(f"/imports/{multi.id}/{path}").status_code == 404
    form = {"csrf_token": csrf, "view": "rules", "name": "x", "query": "q=x"}
    assert client.post(f"/imports/{multi.id}/filters", data=form).status_code == 404


def test_element_of_another_import_is_not_found(
    client: TestClient, db: Session, reader: str, multi: ConfigImportRow, load: Importer
) -> None:
    assert reader
    other = load(rulebase(1))
    stmt = select(ElementRow.element_id).where(
        ElementRow.import_id == other.id, ElementRow.name == "regle-00001"
    )
    path = f"elements/{db.scalar(stmt)}"
    assert client.get(f"/imports/{other.id}/{path}").status_code == 200
    assert client.get(f"/imports/{multi.id}/{path}").status_code == 404


def test_saved_filters(
    client: TestClient, db: Session, reader: str, multi: ConfigImportRow
) -> None:
    base = f"/imports/{multi.id}"
    query = "f_action=deny&f_name=dns&inconnu=1&page=4"
    form = {"csrf_token": reader, "view": "rules", "name": "  Refus   DNS ", "query": query}
    response = client.post(f"{base}/filters", data=form)
    assert response.status_code == 303
    location = response.headers["location"]
    assert location == f"{base}/security?view=rules&f_name=dns&f_action=deny"
    page = client.get(location).text
    assert "Refus DNS" in page and "dns-sortant" in page and "web-entrant" not in page
    assert html.escape("f_name=dns&f_action=deny") in page

    assert client.post(f"{base}/filters", data={**form, "query": "f_name=web"}).status_code == 303
    row = db.scalars(select(SavedFilterRow)).one()  # même nom : remplacé
    assert row.params == {"f_name": "web"}
    assert "Refus DNS" not in client.get(f"{base}/security?view=nat").text
    for bad in ({"query": ""}, {"name": " "}, {"name": "x" * 90}):
        assert client.post(f"{base}/filters", data={**form, **bad}).status_code == 400
    assert client.post(f"{base}/filters", data={**form, "view": "x"}).status_code == 404

    other = make_user(db, "autre")
    db.commit()
    foreign = SavedFilterRow(
        user_id=other.id, view="rules", name="Privé", params={"q": "x"}, updated_at=row.updated_at
    )
    db.add(foreign)
    db.commit()
    assert "Privé" not in client.get(f"{base}/security").text
    token = {"csrf_token": reader}
    assert client.post(f"{base}/filters/{foreign.id}/delete", data=token).status_code == 404
    assert client.post(f"{base}/filters/{row.id}/delete", data=token).status_code == 303
    assert [f.name for f in db.scalars(select(SavedFilterRow))] == ["Privé"]


def test_saved_filters_are_bounded(
    db: Session, clock: FixedClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(saved_module, "MAX_PER_USER", 1)
    service = SavedFilters(db, clock, make_user(db, "u").id)
    service.save(view("rules"), "a", Criteria("x"))
    with pytest.raises(ValidationError, match="Trop de filtres"):
        service.save(view("rules"), "b", Criteria("x"))


def test_project_page_links_to_its_latest_configuration(
    client: TestClient, reader: str, multi: ConfigImportRow
) -> None:
    assert reader
    assert f"/imports/{multi.id}/security" in client.get(f"/projects/{multi.project_id}").text
    assert f"/imports/{multi.id}/system" in client.get(f"/imports/{multi.id}").text
