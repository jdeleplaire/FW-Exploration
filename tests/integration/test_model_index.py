"""Index SQLite du modèle neutre : tri, recherche, références, adresses, suppression."""

from __future__ import annotations

from ipaddress import ip_address
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthService
from fwaudit.cli import main as cli
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.models import AddressRangeRow, ConfigImportRow, ElementRow, Project, ReferenceRow
from fwaudit.imports.index import ModelIndex
from fwaudit.imports.service import ImportService
from fwaudit.model.document import from_json

from .helpers import full_login, make_user

pytestmark = pytest.mark.integration
FIXTURES = Path("tests/fixtures/synthetic/parsers/paloalto")
KEYS = cli.worker_keys(bytes(range(32)))


@pytest.fixture(autouse=True)
def _wire(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(cli, "session_factory_for", lambda _s: session_factory)


@pytest.fixture
def imported(
    db: Session,
    clock: FixedClock,
    box: SecretBox,
    settings: Settings,
    projects: dict[str, Project],
) -> tuple[ImportService, ConfigImportRow]:
    """Import analysé par le worker."""
    make_user(db, "auditeur", role=Role.AUDITOR, project_id=projects["a"].id)
    auth = full_login(AuthService(db, clock, box, settings), "auditeur", clock, box)[1]
    service = ImportService(db, clock, auth)
    data = (FIXTURES / "multi_vsys.xml").read_bytes()
    row = service.create(projects["a"].id, "c.xml", data, box)
    db.commit()
    assert cli.run_worker_once(settings, KEYS)
    db.refresh(row)
    assert row.status == "succeeded", row.error
    return service, row


def test_rules_are_listed_in_evaluation_order(
    db: Session, imported: tuple[ImportService, ConfigImportRow]
) -> None:
    rows = db.execute(
        select(ElementRow.name, ElementRow.stage, ElementRow.enabled, ElementRow.action)
        .where(ElementRow.kind == "rule", ElementRow.context == "vsys1")
        .order_by(ElementRow.seq)
    ).all()
    assert [tuple(r) for r in rows] == [
        ("web-entrant", "main", True, "allow"),
        ("admin-interne", "main", True, "allow"),
        ("dns-sortant", "main", False, "deny"),
        ("rejet-final", "main", True, "reject"),
        ("intrazone-default", "default", True, "allow"),
        ("interzone-default", "default", True, "deny"),
    ]


def test_search_usage_and_address_lookup(
    db: Session, imported: tuple[ImportService, ConfigImportRow]
) -> None:
    found = db.scalars(select(ElementRow.name).where(ElementRow.search.contains("externe")))
    assert "net-doc-3" in set(found)  # par son étiquette
    web = db.scalars(
        select(ElementRow).where(ElementRow.name == "srv-web", ElementRow.context == "vsys1")
    ).one()
    assert (web.kind, web.origin_level, web.origin_name) == ("address", "vsys", "vsys1")
    users = db.scalars(
        select(ElementRow.name)
        .join(
            ReferenceRow,
            (ReferenceRow.source_id == ElementRow.element_id)
            & (ReferenceRow.import_id == ElementRow.import_id),
        )
        .where(ReferenceRow.target_id == web.element_id)
    )
    assert "grp-web" in set(users)
    wanted = f"{int(ip_address('192.0.2.120')):032x}"
    covering = db.scalars(
        select(ElementRow.name)
        .join(AddressRangeRow, AddressRangeRow.element_id == ElementRow.element_id)
        .where(AddressRangeRow.first <= wanted, AddressRangeRow.last >= wanted)
    )
    assert {"plage-clients", "lan-mal-ecrit"} <= set(covering)


def test_index_is_replaced_and_deleted_with_its_import(
    db: Session, imported: tuple[ImportService, ConfigImportRow]
) -> None:
    service, row = imported
    tables = (ElementRow, ReferenceRow, AddressRangeRow)
    counts = [db.scalar(select(func.count()).select_from(t)) for t in tables]
    assert all(counts)
    document = from_json(service.export_nir(row.id).content)
    ModelIndex.of(row.id, document).store(db)
    assert [db.scalar(select(func.count()).select_from(t)) for t in tables] == counts
    db.commit()
    service.delete(row.id)
    db.commit()
    assert [db.scalar(select(func.count()).select_from(t)) for t in tables] == [0, 0, 0]
