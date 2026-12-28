"""Service sans équivalent PAN-OS dans un document natif : signalé par le renderer lui-même."""

from __future__ import annotations

from fwaudit.model.base import Vendor
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import ServiceObject
from fwaudit.renderers.registry import get_renderer

from ..conversion.helpers import load


def test_native_service_with_another_protocol_is_reported() -> None:
    """Un protocole IP ajouté à un document PAN-OS n'est pas écrit, et le rapport le dit."""
    document = load("paloalto/single_vsys.xml")
    service = next(
        s for s in iter_elements(document) if isinstance(s, ServiceObject) and s.name == "udp-161"
    )
    changed = service.model_copy(
        update={"protocol": 47, "destination_ports": (), "source_ports": ()}
    )
    device = document.devices[0]
    contexts = tuple(
        c.model_copy(
            update={"services": tuple(changed if s.id == service.id else s for s in c.services)}
        )
        for c in device.contexts
    )
    document = document.model_copy(
        update={"devices": (device.model_copy(update={"contexts": contexts}),)}
    )
    report = get_renderer(Vendor.PALOALTO).render(document).report
    assert "service.protocol" in {i.feature for i in report.issues}
