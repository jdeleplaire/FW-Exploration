"""Contenu des rapports : synthèse, détail borné, réserves."""

from dataclasses import replace

from fwaudit.audit.result import Status
from fwaudit.reports.content import (
    ELEMENTS_MAX,
    EXCEPTIONS_MAX,
    NOTES_MAX,
    Block,
    Bullets,
    Heading,
    Paragraph,
    Table,
    report_blocks,
)
from fwaudit.reports.view import FollowUp, ReportData, build_view, follow_up_text, reference_text

from .conftest import EXCEPTION, INFO, excepted, with_result


def text_of(blocks: list[Block]) -> str:
    """Texte de tous les blocs, espaces insécables ramenées à des espaces."""
    found: list[str] = []
    for block in blocks:
        match block:
            case Heading(text, _) | Paragraph(text, _):
                found.append(text)
            case Bullets(items):
                found += items
            case Table(headers, rows, widths, severities):
                assert abs(sum(widths) - 1) < 1e-9
                assert all(len(row) == len(widths) for row in rows)
                assert not headers or len(headers) == len(widths)
                assert len(severities) in {0, len(rows)}
                found += ["|".join(headers), *("|".join(row) for row in rows)]
    return "\n".join(found).replace("\u00a0", " ")


def test_sections_and_figures(data: ReportData) -> None:
    blocks = report_blocks(data)
    parts = [b.text for b in blocks if isinstance(b, Heading) and b.level == 1]
    assert parts == ["Synthèse pour la direction", "Détail technique", "Méthode et limites"]
    text = text_of(blocks)
    view = build_view(data)
    assert f"Score de conformité : {view.score.value} / 100" in text
    assert "Critique|1|1|0" in text and "Haute|5|6|0" in text
    assert "2 contrôles indéterminés et 0 contrôle sous exception" in text
    assert "14 autres contrôles non conformes, dans le détail technique." in text
    assert "À traiter|20" in text
    assert "critique 10, haute 5, moyenne 2, basse 1" in text
    for title in ("Points à vérifier à la main", "Points non examinés", "Références à vérifier"):
        assert title in text
    assert "Exceptions en vigueur" not in text and "copie de travail" not in text
    for control in data.result.controls:
        assert control.rule_id in text


def test_exception_leaves_the_score_and_the_risks(data: ReportData) -> None:
    covered = excepted(data, "ANSSI-FLT-001")
    before, after = build_view(data).score, build_view(covered).score
    assert before.value is not None and after.value is not None and after.value > before.value
    assert after.exceptions == 1
    text = text_of(report_blocks(covered))
    assert "Critique|1|1|1" in text and "1 contrôle sous exception" in text
    assert "ANSSI-FLT-001|tout-ouvert|Banc de test isolé|2027-03-01" in text
    assert "Non conforme (sous exception)" in text
    risks = text.split("Principaux risques")[1].split("Traitement des constats")[0]
    assert "Critique" not in risks


def test_warnings(data: ReportData) -> None:
    stale = replace(data, info=replace(INFO, working_copy=True, stale=True))
    text = text_of(report_blocks(stale))
    assert "porte sur une copie de travail" in text and "relancer l'analyse" in text


def test_long_lists_are_bounded_and_counted(data: ReportData) -> None:
    first = data.result.findings[0]
    many = tuple(
        first.model_copy(update={"element_id": f"rule-{i}"}) for i in range(EXCEPTIONS_MAX + 7)
    )
    notes = tuple(f"note {i}" for i in range(NOTES_MAX + 3))
    big = with_result(data, findings=many, notes=notes)
    big = replace(big, follow_ups={(f.rule_id, f.element_id): EXCEPTION for f in many})
    text = text_of(report_blocks(big))
    assert f"{len(many) - ELEMENTS_MAX} constats non affichés ici" in text
    assert "7 constats non affichés ici" in text
    assert "3 autres remarques, dans l'application." in text


def test_empty_and_failed_results(data: ReportData) -> None:
    broken = data.result.controls[0].model_copy(
        update={"status": Status.UNDETERMINED, "error": "ValueError : boum", "findings": 0}
    )
    text = text_of(report_blocks(with_result(data, findings=(), notes=(), controls=(broken,))))
    assert "Score de conformité : non calculable" in text
    assert "Aucun constat." in text and "Aucun contrôle non conforme hors exception." in text
    assert "Contrôles en erreur" in text and "ValueError : boum" in text
    assert "Points non examinés" not in text


def test_labels(data: ReportData) -> None:
    reference = data.result.controls[0].reference
    bare = reference.model_copy(update={"section": None, "version": None})
    assert reference_text(bare) == reference.document
    assert follow_up_text(EXCEPTION) == "Exception jusqu'au 2027-03-01"
    assert follow_up_text(FollowUp("À traiter", expired=True)) == "À traiter (exception échue)"
