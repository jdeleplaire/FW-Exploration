"""Plan d'action CSV (un constat par ligne) et résultat JSON (complet, revalidable).

CSV : séparateur ``;`` et UTF-8 avec BOM, pour une ouverture directe dans un tableur configuré
en français. Toute cellule qui commence par ``=``, ``+``, ``-``, ``@``, une tabulation ou un
retour chariot est préfixée d'une apostrophe : un nom d'objet importé ne doit jamais devenir une
formule exécutée par le tableur (injection CSV, CWE-1236).
"""

from __future__ import annotations

import csv
import io

from fwaudit.reports.plan import COLUMNS, plan_rows
from fwaudit.reports.view import ReportData

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
#: Variantes pleine chasse, que certains tableurs lisent comme les signes ordinaires.
WIDE_PREFIXES = ("\uff1d", "\uff0b", "\uff0d", "\uff20")


def neutralize(value: str) -> str:
    """Neutralise une cellule qui serait interprétée comme une formule par un tableur."""
    start = value.lstrip(" ")
    risky = value.startswith(FORMULA_PREFIXES) or start.startswith(FORMULA_PREFIXES + WIDE_PREFIXES)
    return "'" + value if risky else value


def csv_report(data: ReportData) -> bytes:
    """Plan d'action au format CSV (``;``, UTF-8 avec BOM, fins de ligne CRLF)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";", lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow([name for name, _width in COLUMNS])
    writer.writerows([neutralize(cell) for cell in row] for row in plan_rows(data))
    return buffer.getvalue().encode("utf-8-sig")


def json_report(data: ReportData) -> bytes:
    """Résultat complet en JSON indenté (relisible par ``AuditResult.model_validate_json``)."""
    return data.result.model_dump_json(indent=2).encode("utf-8")
