"""Contenu du rapport, indépendant du format : synthèse, détail technique, méthode et limites.

Le rapport est une suite de blocs (titres, paragraphes, listes, tableaux) que les rendus PDF, Word
et HTML mettent en forme. Les listes longues sont bornées, et le nombre d'éléments non affichés
est toujours écrit ; le plan d'action Excel ou CSV est complet.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from fwaudit.audit.levels import LevelScores, level_name
from fwaudit.audit.result import Finding, Status
from fwaudit.audit.rules import Severity
from fwaudit.audit.score import Score
from fwaudit.reports.view import (
    SEVERITY_LABELS,
    ControlView,
    ReportData,
    ReportView,
    build_view,
    clean,
    concerned,
    control_reference,
    defined_in,
    evidence_text,
    follow_up_text,
    source_text,
    timestamp,
)

TOP_RISKS: Final = 5
ELEMENTS_MAX: Final = 50
EXCEPTIONS_MAX: Final = 200
NOTES_MAX: Final = 100
LEVELS_MAX: Final = 100
CELL_MAX: Final = 300
COMPLETE: Final = "le plan d'action Excel ou CSV est complet"


class Tone(StrEnum):
    """Importance d'un paragraphe."""

    NORMAL = "normal"
    STRONG = "strong"
    SCORE = "score"
    WARNING = "warning"


@dataclass(frozen=True, slots=True)
class Heading:
    """Titre de niveau 1 (partie), 2 ou 3 ; une partie commence une page."""

    text: str
    level: int = 2


@dataclass(frozen=True, slots=True)
class Paragraph:
    """Paragraphe."""

    text: str
    tone: Tone = Tone.NORMAL


@dataclass(frozen=True, slots=True)
class Bullets:
    """Liste à puces."""

    items: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Table:
    """Tableau.

    Attributes:
        headers: en-têtes ; vides pour un tableau « libellé, valeur ».
        rows: lignes.
        widths: part de chaque colonne dans la largeur, de somme 1.
        severities: sévérité de chaque ligne, pour colorer sa première cellule (le texte la dit
            toujours).
    """

    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    widths: tuple[float, ...]
    severities: tuple[Severity, ...] = ()


Block = Heading | Paragraph | Bullets | Table


def report_blocks(data: ReportData) -> list[Block]:
    """Blocs du rapport complet, textes nettoyés des caractères non imprimables."""
    view = build_view(data)
    return [
        _cleaned(block) for part in (_cover, _summary, _details, _method) for block in part(view)
    ]


def _cleaned(block: Block) -> Block:
    match block:
        case Heading(text, level):
            return Heading(_typeset(text), level)
        case Paragraph(text, tone):
            return Paragraph(_typeset(text), tone)
        case Bullets(items):
            return Bullets(tuple(_typeset(item) for item in items))
        case Table(headers, rows, widths, severities):
            cells = tuple(tuple(_typeset(cell) for cell in row) for row in rows)
            return Table(headers, cells, widths, severities)


def _typeset(text: str) -> str:
    """Texte nettoyé, sans guillemet ni ponctuation double rejetés à la ligne."""
    text = clean(text).replace("« ", "«\u00a0").replace(" »", "\u00a0»")
    return (
        text.replace(" ;", "\u00a0;").replace(" :", "\u00a0:").replace(" / 100", "\u00a0/\u00a0100")
    )


def _short(text: str) -> str:
    return text if len(text) <= CELL_MAX else text[: CELL_MAX - 1] + "…"


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    """Nombre accordé : 0 et 1 au singulier."""
    return f"{count} {singular if count <= 1 else plural or singular + 's'}"


def _facts(*rows: tuple[str, str]) -> Table:
    return Table((), rows, (0.27, 0.73))


# --- Synthèse direction ---------------------------------------------------------------------------


def _cover(view: ReportView) -> Iterator[Block]:
    info, result = view.data.info, view.data.result
    yield _facts(
        ("Projet", info.project),
        ("Configuration auditée", f"{info.source_name} {info.reference}".strip()),
        ("Équipements", _short(", ".join(result.document.devices))),
        ("Analysée le", timestamp(result.evaluated_at)),
        ("Rapport produit le", f"{timestamp(info.generated_at)} par {info.generated_by}"),
    )
    if info.working_copy:
        yield Paragraph(
            "Ce rapport porte sur une copie de travail, et non sur la configuration en service.",
            Tone.WARNING,
        )
    if info.stale:
        yield Paragraph(
            "La copie de travail a été modifiée depuis cette analyse : relancer l'analyse.",
            Tone.WARNING,
        )


def _summary(view: ReportView) -> Iterator[Block]:
    score, counts = view.score, view.score.counts
    yield Heading("Synthèse pour la direction", 1)
    yield Paragraph(
        "Score de conformité : non calculable"
        if score.value is None
        else f"Score de conformité : {score.value} / 100",
        Tone.SCORE,
    )
    judged = counts[Status.COMPLIANT] + counts[Status.NON_COMPLIANT]
    yield Paragraph(
        f"Sur {_plural(judged, 'contrôle')} comptant dans le score, {counts[Status.COMPLIANT]} "
        f"sont conformes et {counts[Status.NON_COMPLIANT]} ne le sont pas. À part, hors score : "
        f"{_plural(counts[Status.UNDETERMINED], 'contrôle indéterminé', 'contrôles indéterminés')} "
        f"et {_plural(score.exceptions, 'contrôle')} sous exception."
    )
    if view.levels is not None:
        yield from _level_summary(view.levels)
    yield Heading("Constats par gravité")
    yield _by_severity(view)
    open_controls = sorted(
        (c for c in view.failed if not c.covered),
        key=lambda c: (-list(Severity).index(c.control.severity), c.excepted - len(c.failed)),
    )
    yield Heading("Principaux risques")
    if not open_controls:
        yield Paragraph("Aucun contrôle non conforme hors exception.")
    else:
        yield _risks(open_controls[:TOP_RISKS])
        if len(open_controls) > TOP_RISKS:
            rest = len(open_controls) - TOP_RISKS
            others = _plural(rest, "autre contrôle non conforme", "autres contrôles non conformes")
            yield Paragraph(f"{others}, dans le détail technique.")
    yield Heading("Traitement des constats")
    tracked = Counter(
        follow_up_text(view.data.follow_up(f)).split(" jusqu'au ")[0]
        for c in view.failed
        for f in c.failed
    )
    yield Table(
        ("Suivi", "Constats non conformes"),
        tuple((label, str(count)) for label, count in tracked.most_common())
        or (("Aucun constat", "0"),),
        (0.5, 0.5),
    )


def _value(score: Score) -> str:
    return "non calculable" if score.value is None else f"{score.value} / 100"


def _level_summary(levels: LevelScores) -> Iterator[Block]:
    """Score moyen des pare-feu et score de chaque niveau de Panorama."""
    average = "non calculable" if levels.average is None else f"{levels.average} / 100"
    yield Paragraph(f"Score moyen des pare-feu : {average}", Tone.SCORE)
    yield Paragraph(
        f"Moyenne simple de {_plural(levels.averaged, 'pare-feu', 'pare-feu')}, chacun sur sa "
        "configuration complète. Chaque constat hérité est compté une fois, au niveau qui le "
        "définit."
    )
    audited = [level for level in levels.levels if level.audited]
    yield Heading("Score par device group, template et pile")
    yield Table(
        ("Niveau", "Score propre", "Avec l'héritage", "Constats propres", "Hérités"),
        tuple(
            (
                level_name(level.scope.ref),
                _value(level.own),
                _value(level.total),
                str(level.own_findings),
                str(level.inherited_findings),
            )
            for level in audited[:LEVELS_MAX]
        ),
        (0.36, 0.17, 0.17, 0.16, 0.14),
    )
    if len(audited) > LEVELS_MAX:
        yield _hidden_levels(len(audited) - LEVELS_MAX)
    unused = [level_name(level.scope.ref) for level in levels.levels if not level.audited]
    if unused:
        yield Paragraph(_short(f"Sans pare-feu, donc non audités : {', '.join(unused)}."))


def _hidden_levels(count: int) -> Paragraph:
    return Paragraph(f"{count} autres, dans l'application et l'export Excel.", Tone.STRONG)


def _firewall_scores(levels: LevelScores) -> Iterator[Block]:
    """Score de chaque pare-feu, du plus faible au plus élevé."""
    ranked = sorted(levels.firewalls, key=lambda f: -1 if f.score.value is None else f.score.value)
    yield Heading("Score par pare-feu")
    yield Table(
        ("Équipement", "Score", "Constats"),
        tuple(
            (
                f.firewall.name + (" (console, hors moyenne)" if f.firewall.console else ""),
                _value(f.score),
                str(f.findings),
            )
            for f in ranked[:LEVELS_MAX]
        ),
        (0.56, 0.22, 0.22),
    )
    if len(ranked) > LEVELS_MAX:
        yield _hidden_levels(len(ranked) - LEVELS_MAX)


def _by_severity(view: ReportView) -> Table:
    severities = tuple(reversed(Severity))
    rows = []
    for severity in severities:
        controls = [c for c in view.failed if c.control.severity is severity]
        found, excepted = sum(len(c.failed) for c in controls), sum(c.excepted for c in controls)
        rows.append((SEVERITY_LABELS[severity], str(len(controls)), str(found), str(excepted)))
    return Table(
        ("Gravité", "Contrôles non conformes", "Constats", "Dont sous exception"),
        tuple(rows),
        (0.25, 0.25, 0.25, 0.25),
        severities,
    )


def _risks(controls: Sequence[ControlView]) -> Table:
    return Table(
        ("Gravité", "Risque", "Constats", "Action recommandée"),
        tuple(
            (
                SEVERITY_LABELS[c.control.severity],
                f"{c.control.title}. {c.control.description}",
                str(len(c.failed) - c.excepted),
                c.control.remediation,
            )
            for c in controls
        ),
        (0.12, 0.42, 0.11, 0.35),
        tuple(c.control.severity for c in controls),
    )


# --- Détail technique -----------------------------------------------------------------------------


def _details(view: ReportView) -> Iterator[Block]:
    yield Heading("Détail technique", 1)
    yield Heading("Contrôles non conformes")
    if not view.failed:
        yield Paragraph("Aucun constat.")
    for item in view.failed:
        yield from _control(view, item)
    if view.doubtful:
        yield Heading("Points à vérifier à la main")
        yield Paragraph(
            "Ces contrôles ne peuvent pas conclure pour les éléments suivants. Ils ne comptent ni "
            "comme conformes ni comme non conformes."
        )
    for item in view.doubtful:
        yield Heading(f"{item.control.rule_id} — {item.control.title}", 3)
        yield from _elements(view, item.doubtful)
    yield from _exceptions(view)
    if view.levels is not None:
        yield from _firewall_scores(view.levels)
    yield Heading("Résultat de chaque contrôle")
    yield Table(
        ("Gravité", "Contrôle", "Résultat", "Examinés", "Constats"),
        tuple(
            (
                SEVERITY_LABELS[c.control.severity],
                f"{c.control.rule_id} — {c.control.title}",
                c.status_label,
                str(c.control.examined),
                str(len(c.failed)),
            )
            for c in view.controls
        ),
        (0.13, 0.46, 0.19, 0.11, 0.11),
        tuple(c.control.severity for c in view.controls),
    )


def _control(view: ReportView, item: ControlView) -> Iterator[Block]:
    control = item.control
    severity = SEVERITY_LABELS[control.severity]
    yield Heading(f"{control.rule_id} — {control.title} ({severity.lower()})", 3)
    yield _facts(
        ("Risque", control.description),
        ("Recommandation", control.remediation),
        ("Référence", control_reference(control)),
    )
    yield from _elements(view, item.failed)


def _elements(view: ReportView, findings: Sequence[Finding]) -> Iterator[Block]:
    """Constats d'un contrôle, bornés ; le reste est compté."""
    shown = findings[:ELEMENTS_MAX]
    yield Table(
        ("Constat", "Emplacement", "Preuve", "Suivi"),
        tuple(
            (
                _short(f.message),
                _short(_place(view, f)),
                _short(evidence_text(f)),
                follow_up_text(view.data.follow_up(f)),
            )
            for f in shown
        ),
        (0.33, 0.24, 0.29, 0.14),
    )
    if len(findings) > len(shown):
        yield _not_shown(len(findings) - len(shown), "constat")


def _place(view: ReportView, finding: Finding) -> str:
    """Où se trouve l'élément : niveau et pare-feu concernés, puis fichier."""
    if finding.definer is None:
        where = f"{finding.device} / {finding.context}"
    else:
        names = concerned(view.data.result, finding)
        more = f" et {len(names) - 1} autres" if len(names) > 1 else ""
        where = f"{defined_in(finding)}\n{names[0]}{more}"
    return "\n".join(filter(None, (where, source_text(finding))))


def _not_shown(count: int, noun: str) -> Paragraph:
    hidden = _plural(count, f"{noun} non affiché", f"{noun}s non affichés")
    return Paragraph(f"{hidden} ici : {COMPLETE}.", Tone.STRONG)


def _exceptions(view: ReportView) -> Iterator[Block]:
    accepted = [
        (f, view.data.follow_up(f))
        for c in view.failed
        for f in c.failed
        if view.data.follow_up(f).excepted
    ]
    if not accepted:
        return
    yield Heading("Exceptions en vigueur")
    yield Table(
        ("Contrôle", "Élément", "Justification", "Dernier jour"),
        tuple(
            (f.rule_id, _short(f.element_name), up.justification, str(up.until))
            for f, up in accepted[:EXCEPTIONS_MAX]
        ),
        (0.18, 0.24, 0.43, 0.15),
    )
    if len(accepted) > EXCEPTIONS_MAX:
        yield _not_shown(len(accepted) - EXCEPTIONS_MAX, "constat")


# --- Méthode et limites ---------------------------------------------------------------------------


def _method(view: ReportView) -> Iterator[Block]:
    result = view.data.result
    document = result.document
    yield Heading("Méthode et limites", 1)
    yield Heading("Périmètre")
    yield Paragraph(
        "L'audit lit un fichier de configuration exporté, hors ligne. Il ne se connecte à aucun "
        "équipement et ne teste ni le trafic réel ni les vulnérabilités du système."
    )
    yield _facts(
        ("Empreinte SHA-256", document.file_sha256),
        ("Importé le", timestamp(document.imported_at)),
        ("Lecture", f"{document.parser} {document.parser_version}"),
        ("Moteur d'audit", result.engine_version),
        ("Packs de contrôles", ", ".join(f"{p.title} ({p.id} {p.version})" for p in result.packs)),
    )
    yield Heading("Résultats et score")
    weighting = ", ".join(
        f"{SEVERITY_LABELS[s].lower()} {view.data.weights[s]}"
        for s in reversed(Severity)
        if view.data.weights.get(s)
    )
    yield Bullets(
        (
            "Conforme, non conforme, non applicable, ou indéterminé quand la configuration ne "
            "permet pas de conclure.",
            "Score = 100 x (1 - poids des contrôles non conformes / poids des contrôles "
            f"applicables), arrondi vers le bas. Poids : {weighting}.",
            "Un contrôle compte une fois, quel que soit le nombre de ses constats. Les contrôles "
            "indéterminés ou entièrement couverts par une exception valide ne comptent pas.",
            "Le suivi et les exceptions sont ceux du jour du rapport. « Corrigé » est déclaratif : "
            "seule une nouvelle analyse change le résultat d'un contrôle.",
        )
    )
    yield from _reserves(view)


def _reserves(view: ReportView) -> Iterator[Block]:
    controls = [c.control for c in view.controls if c.control.status is not Status.NOT_APPLICABLE]
    notes = view.data.result.notes
    hidden = len(notes) - NOTES_MAX
    more = (_plural(hidden, "autre remarque", "autres remarques") + ", dans l'application.",)
    for title, intro, items in (
        (
            "Contrôles en erreur",
            "Ces contrôles n'ont pas pu être évalués : leurs constats éventuels manquent.",
            [f"{c.rule_id} : {c.error}" for c in controls if c.error],
        ),
        (
            "Points non examinés",
            "",
            [_short(note) for note in notes[:NOTES_MAX]] + list(more if hidden > 0 else ()),
        ),
        (
            "Limites connues des contrôles",
            "",
            [f"{c.rule_id} : {' '.join(c.false_positives)}" for c in controls if c.false_positives],
        ),
        (
            "Références à vérifier",
            "La référence exacte de ces contrôles n'a pas été confirmée sur le document source.",
            [f"{c.rule_id} : {c.title}" for c in controls if c.reference_a_verifier],
        ),
    ):
        if items:
            yield Heading(title)
            if intro:
                yield Paragraph(intro)
            yield Bullets(tuple(items))
