"""Écriture PDF minimale, sans dépendance : texte, tableaux et signets sur des pages A4.

Le générateur n'utilise que Helvetica et Helvetica-Bold, deux des 14 polices standard que tout
lecteur PDF fournit : rien n'est embarqué, et leurs chasses publiées donnent des retours à la ligne
exacts. Le texte est encodé en WinAnsi (cp1252) ; un caractère hors de ce jeu devient ``?``, ce que
:attr:`PdfBuilder.replaced` signale. La sortie est déterministe : mêmes entrées, mêmes octets.

Seul le strict nécessaire de la norme ISO 32000 est produit.
"""

from __future__ import annotations

import zlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

PAGE_WIDTH: Final = 595
PAGE_HEIGHT: Final = 842
MARGIN: Final = 50
BOTTOM: Final = 56
FOOTER_Y: Final = 30
CONTENT_WIDTH: Final = PAGE_WIDTH - 2 * MARGIN
LEADING: Final = 1.3
CELL_PADDING: Final = 4.0
FIRST_PRINTABLE: Final = 0x20
LAST_PRINTABLE: Final = 0x7E
# fmt: off
#: Chasses des caractères 32 à 255 en WinAnsi, en millièmes de cadratin (métriques AFM d'Adobe).
REGULAR: Final = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
    350, 556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350,
    222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667, 278, 333, 556,
    556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556,
    537, 278, 333, 333, 365, 556, 834, 834, 834, 611, 667, 667, 667, 667, 667, 667, 1000, 722, 667,
    667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722,
    722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278,
    278, 556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
)
BOLD: Final = (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
    350, 556, 350, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350,
    278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 350, 500, 667, 278, 333, 556,
    556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 611,
    556, 278, 333, 333, 365, 556, 834, 834, 834, 611, 722, 722, 722, 722, 722, 722, 1000, 722, 667,
    667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722,
    722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278,
    278, 611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556,
)
# fmt: on
#: Équivalents lisibles de signes absents de WinAnsi.
SUBSTITUTES: Final = str.maketrans({"≤": "<=", "≥": ">=", "→": "->", "\u2212": "-"})

Color = tuple[float, float, float]
BLACK: Final[Color] = (0.0, 0.0, 0.0)
RULE: Final[Color] = (0.75, 0.77, 0.8)
HEADER_FILL: Final[Color] = (0.91, 0.93, 0.96)


@dataclass(frozen=True, slots=True)
class Style:
    """Style d'un texte.

    Attributes:
        size: corps, en points.
        bold: graisse.
        color: couleur RVB (composantes de 0 à 1).
    """

    size: float = 9.5
    bold: bool = False
    color: Color = BLACK


NORMAL: Final = Style()
CELL: Final = Style(8)
CELL_HEADER: Final = Style(8, bold=True)


def encode(text: str) -> bytes:
    """Texte en WinAnsi ; un caractère hors du jeu devient ``?``."""
    return text.translate(SUBSTITUTES).encode("cp1252", errors="replace")


def text_width(text: str, style: Style = NORMAL) -> float:
    """Largeur de ``text``, en points."""
    widths = BOLD if style.bold else REGULAR
    return sum(widths[max(byte - 32, 0)] for byte in encode(text)) * style.size / 1000


def _pieces(word: str, width: float, style: Style) -> list[str]:
    """Découpe un mot plus large que la ligne."""
    pieces = [""]
    for char in word:
        if pieces[-1] and text_width(pieces[-1] + char, style) > width:
            pieces.append("")
        pieces[-1] += char
    return pieces


def wrap(text: str, width: float, style: Style = NORMAL) -> list[str]:
    """Découpe ``text`` en lignes d'au plus ``width`` points (sauts de ligne conservés)."""
    lines: list[str] = []
    space = text_width(" ", style)
    for paragraph in text.split("\n"):
        line, used = "", 0.0
        for word in filter(None, paragraph.split(" ")):
            size = text_width(word, style)
            if line and used + space + size <= width:
                line, used = f"{line} {word}", used + space + size
                continue
            if line:
                lines.append(line)
            *full, line = _pieces(word, width, style) if size > width else [word]
            lines += full
            used = text_width(line, style)
        lines.append(line)
    return lines


def pdf_string(text: str) -> bytes:
    """Chaîne littérale PDF ``(…)`` encodée en WinAnsi, caractères spéciaux échappés."""
    out = bytearray(b"(")
    for byte in encode(text):
        if byte in b"()\\":
            out += b"\\" + bytes([byte])
        elif FIRST_PRINTABLE <= byte <= LAST_PRINTABLE:
            out.append(byte)
        else:
            out += f"\\{byte:03o}".encode("ascii")
    return bytes(out + b")")


def unicode_string(text: str) -> bytes:
    """Chaîne de texte PDF en UTF-16BE hexadécimal (informations et signets)."""
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode("ascii") + b">"


def _rgb(color: Color) -> str:
    return " ".join(f"{c:.3f}" for c in color)


@dataclass(frozen=True, slots=True)
class Cell:
    """Cellule de tableau.

    Attributes:
        text: contenu.
        style: style du texte.
    """

    text: str
    style: Style = CELL


@dataclass
class PdfBuilder:
    """Met en page texte et tableaux sur des pages A4 et produit le fichier PDF.

    Attributes:
        title: titre du document (informations et pied de page).
        pages: flux de contenu (non compressés) des pages.
        bookmarks: signets, avec l'indice de leur page.
        replaced: un caractère absent de WinAnsi a été remplacé.
    """

    title: str
    pages: list[bytearray] = field(default_factory=list)
    bookmarks: list[tuple[str, int]] = field(default_factory=list)
    replaced: bool = False
    _y: float = 0.0

    def new_page(self) -> None:
        """Commence une page."""
        self.pages.append(bytearray())
        self._y = PAGE_HEIGHT - MARGIN

    @property
    def _blank(self) -> bool:
        return not self.pages or self._y >= PAGE_HEIGHT - MARGIN

    def part(self) -> None:
        """Commence une page, sauf si la page courante est encore vide."""
        if not self._blank:
            self.new_page()

    def ensure(self, height: float) -> None:
        """Passe à la page suivante si ``height`` points ne tiennent plus sur la page."""
        if not self.pages or (self._y - height < BOTTOM and not self._blank):
            self.new_page()

    def space(self, height: float) -> None:
        """Espace vertical (ignoré en haut de page)."""
        if not self._blank:
            self._y -= height

    def _draw(self, text: str, x: float, y: float, style: Style) -> None:
        """Écrit une ligne de texte à une position."""
        if not text:
            return
        encoded = text.translate(SUBSTITUTES)
        self.replaced |= encode(text).count(b"?") > encoded.count("?")
        font = "F2" if style.bold else "F1"
        head = f"{_rgb(style.color)} rg BT /{font} {style.size:g} Tf {x:.2f} {y:.2f} Td "
        self.pages[-1] += head.encode("ascii") + pdf_string(text) + b" Tj ET\n"

    def text(self, text: str, style: Style = NORMAL, *, indent: float = 0) -> None:
        """Paragraphe, réparti sur autant de pages que nécessaire."""
        step = style.size * LEADING
        for line in wrap(text, CONTENT_WIDTH - indent, style):
            self.ensure(step)
            self._y -= step
            self._draw(line, MARGIN + indent, self._y, style)

    def bullet(self, text: str, style: Style = NORMAL) -> None:
        """Élément de liste à puce."""
        step = style.size * LEADING
        self.ensure(step)
        self._draw("•", MARGIN + 4, self._y - step, style)
        self.text(text, style, indent=14)
        self.space(2)

    def heading(self, text: str, style: Style) -> None:
        """Titre, jamais isolé en bas de page."""
        self.space(style.size * 0.9)
        self.ensure(style.size * LEADING + 60)
        self.text(text, style)
        self.space(style.size * 0.35)

    def bookmark(self, text: str) -> None:
        """Ajoute un signet vers la page courante."""
        self.ensure(0)
        self.bookmarks.append((text, len(self.pages) - 1))

    # --- Tableaux -------------------------------------------------------------------------------

    def table(
        self, header: Sequence[str], rows: Sequence[Sequence[Cell]], widths: Sequence[float]
    ) -> None:
        """Tableau ; l'en-tête est répété sur chaque page.

        Args:
            header: en-têtes de colonnes, ou rien.
            rows: lignes de cellules.
            widths: part de chaque colonne dans la largeur utile.
        """
        columns = [width * CONTENT_WIDTH for width in widths]
        titles = [Cell(text, CELL_HEADER) for text in header]
        top = self._height(self._lines(titles, columns)) if titles else 0.0
        self.ensure(top + 40)
        if titles:
            self._header(titles, columns)
        for row in rows:
            lines = self._lines(row, columns)
            height = self._height(lines)
            if self._y - height < BOTTOM and height <= PAGE_HEIGHT - MARGIN - BOTTOM - top:
                self._next(titles, columns)
            self._row(row, lines, columns, titles)
        self.space(8)

    def _next(self, titles: Sequence[Cell], columns: Sequence[float]) -> None:
        self.new_page()
        if titles:
            self._header(titles, columns)

    def _header(self, titles: Sequence[Cell], columns: Sequence[float]) -> None:
        lines = self._lines(titles, columns)
        height = self._height(lines)
        box = f"{MARGIN} {self._y - height:.2f} {CONTENT_WIDTH} {height:.2f}"
        self.pages[-1] += f"{_rgb(HEADER_FILL)} rg {box} re f\n".encode("ascii")
        self._slice(titles, lines, columns)

    @staticmethod
    def _lines(row: Sequence[Cell], columns: Sequence[float]) -> list[list[str]]:
        return [
            wrap(cell.text, width - 2 * CELL_PADDING, cell.style)
            for cell, width in zip(row, columns, strict=True)
        ]

    @staticmethod
    def _height(lines: Sequence[Sequence[str]]) -> float:
        return max(len(cell) for cell in lines) * CELL.size * LEADING + 2 * CELL_PADDING

    def _row(
        self,
        row: Sequence[Cell],
        lines: list[list[str]],
        columns: Sequence[float],
        titles: Sequence[Cell],
    ) -> None:
        """Écrit une ligne ; plus haute qu'une page, elle se poursuit sur les suivantes."""
        rest = lines
        while True:
            room = int((self._y - BOTTOM - 2 * CELL_PADDING) / (CELL.size * LEADING))
            if room < 1:
                self._next(titles, columns)
                continue
            self._slice(row, [cell[:room] for cell in rest], columns)
            rest = [cell[room:] for cell in rest]
            if not any(rest):
                return
            self._next(titles, columns)

    def _slice(
        self, row: Sequence[Cell], lines: Sequence[Sequence[str]], columns: Sequence[float]
    ) -> None:
        height = self._height(lines)
        x = float(MARGIN)
        for cell, found, width in zip(row, lines, columns, strict=True):
            y = self._y - CELL_PADDING
            for line in found:
                y -= CELL.size * LEADING
                self._draw(line, x + CELL_PADDING, y + 2, cell.style)
            x += width
        self._y -= height
        line = f"{MARGIN} {self._y:.2f} m {PAGE_WIDTH - MARGIN} {self._y:.2f} l S\n"
        self.pages[-1] += f"{_rgb(RULE)} RG 0.5 w {line}".encode("ascii")

    # --- Fichier ----------------------------------------------------------------------------------

    def _footer(self, number: int) -> bytes:
        style = Style(8)
        label = f"page {number} / {len(self.pages)}"
        x = PAGE_WIDTH - MARGIN - text_width(label, style)
        title = wrap(self.title, CONTENT_WIDTH - 80, style)[0]
        return (
            f"{_rgb(BLACK)} rg BT /F1 8 Tf {MARGIN} {FOOTER_Y} Td ".encode("ascii")
            + pdf_string(title)
            + f" Tj ET BT /F1 8 Tf {x:.2f} {FOOTER_Y} Td ".encode("ascii")
            + pdf_string(label)
            + b" Tj ET\n"
        )

    def build(self, *, created: str) -> bytes:
        """Produit le fichier PDF complet.

        Args:
            created: date de création au format PDF (``D:AAAAMMJJHHmmSSZ``).
        """
        if not self.pages:
            self.new_page()
        font = "<< /Type /Font /Subtype /Type1 /BaseFont /{} /Encoding /WinAnsiEncoding >>"
        objects: list[bytes] = [
            b"",  # catalogue et arbre des pages, complétés plus bas
            b"",
            font.format("Helvetica").encode("ascii"),
            font.format("Helvetica-Bold").encode("ascii"),
            b"<< /Title "
            + unicode_string(self.title)
            + b" /Producer (fwaudit) /CreationDate "
            + pdf_string(created)
            + b" >>",
        ]
        kids: list[str] = []
        for number, content in enumerate(self.pages, start=1):
            kids.append(f"{len(objects) + 1} 0 R")
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}]"
                " /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >>"
                f" /Contents {len(objects) + 2} 0 R >>".encode("ascii")
            )
            stream = zlib.compress(bytes(content) + self._footer(number), 9)
            objects.append(
                f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + stream
                + b"\nendstream"
            )
        outlines = self._outlines(objects, kids)
        objects[0] = f"<< /Type /Catalog /Pages 2 0 R /Lang (fr-FR){outlines} >>".encode("ascii")
        objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>".encode(
            "ascii"
        )
        return _serialize(objects)

    def _outlines(self, objects: list[bytes], kids: Sequence[str]) -> str:
        """Ajoute les signets ; retourne l'entrée du catalogue qui les désigne."""
        if not self.bookmarks:
            return ""
        root = len(objects) + 1
        count = len(self.bookmarks)
        objects.append(
            f"<< /Type /Outlines /First {root + 1} 0 R /Last {root + count} 0 R"
            f" /Count {count} >>".encode("ascii")
        )
        for index, (text, page) in enumerate(self.bookmarks, start=1):
            links = f" /Parent {root} 0 R /Dest [{kids[page]} /Fit]"
            if index > 1:
                links += f" /Prev {root + index - 1} 0 R"
            if index < count:
                links += f" /Next {root + index + 1} 0 R"
            objects.append(b"<< /Title " + unicode_string(text) + f"{links} >>".encode("ascii"))
        return f" /Outlines {root} 0 R /PageMode /UseOutlines"


def _serialize(objects: list[bytes]) -> bytes:
    """Assemble en-tête, objets numérotés, table des références croisées et fin de fichier."""
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii")
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode("ascii")
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 5 0 R >>\n"
        f"startxref\n{xref}\n%%EOF\n"
    ).encode("ascii")
    return bytes(out)
