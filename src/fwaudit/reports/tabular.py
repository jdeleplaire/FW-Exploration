"""Rapports CSV (un constat par ligne) et JSON (résultat complet, revalidable).

CSV : séparateur ``;`` et UTF-8 avec BOM, pour une ouverture directe dans un tableur configuré
en français. Toute cellule qui commence par ``=``, ``+``, ``-``, ``@``, une tabulation ou un
retour chariot est préfixée d'une apostrophe : un nom d'objet importé ne doit jamais devenir une
formule exécutée par le tableur (injection CSV, CWE-1236).
"""

from __future__ import annotations

import csv
import io

from fwaudit.audit.result import AuditResult
from fwaudit.reports.view import SEVERITY_LABELS, STATUS_LABELS, reference_text

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
CSV_COLUMNS = (
    "statut",
    "severite",
    "regle",
    "titre",
    "referentiel",
    "reference",
    "reference_a_verifier",
    "equipement",
    "contexte",
    "type_element",
    "element",
    "constat",
    "remediation",
)


def neutralize(value: str) -> str:
    """Neutralise une cellule qui serait interprétée comme une formule par un tableur."""
    return "'" + value if value.startswith(FORMULA_PREFIXES) else value


def csv_report(result: AuditResult) -> bytes:
    """Constats au format CSV (``;``, UTF-8 avec BOM, fins de ligne CRLF)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";", lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    controls = {c.rule_id: c for c in result.controls}
    for finding in result.findings:
        control = controls[finding.rule_id]
        row = (
            STATUS_LABELS[finding.status],
            SEVERITY_LABELS[finding.severity],
            finding.rule_id,
            control.title,
            control.referential.value,
            reference_text(control.reference),
            "oui" if control.reference_a_verifier else "non",
            finding.device,
            finding.context,
            control.subject.value,
            finding.element_name,
            finding.message,
            control.remediation,
        )
        writer.writerow([neutralize(cell) for cell in row])
    return buffer.getvalue().encode("utf-8-sig")


def json_report(result: AuditResult) -> bytes:
    """Résultat complet en JSON indenté (relisible par ``AuditResult.model_validate_json``)."""
    return result.model_dump_json(indent=2).encode("utf-8")
