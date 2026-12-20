"""Écriture PDF minimale, sans dépendance (ADR-0014) : texte seul, pages A4, polices standard.

Le générateur n'utilise que les polices Courier et Courier-Bold, deux des 14 polices standard
que tout lecteur PDF fournit : rien n'est embarqué, et la chasse fixe (600/1000 em) rend le
calcul des retours à la ligne exact. Le texte est encodé en WinAnsi (cp1252) ; un caractère hors
de ce jeu devient ``?``. Les flux de contenu sont compressés (zlib). La sortie est déterministe :
mêmes entrées, mêmes octets.

Seul le strict nécessaire de la norme ISO 32000 est produit : catalogue, arbre de pages, deux
polices, dictionnaire d'informations, une page et un flux par page, table de références croisées.
"""

from __future__ import annotations

import textwrap
import zlib
from dataclasses import dataclass, field

PAGE_WIDTH = 595
PAGE_HEIGHT = 842
MARGIN = 50
FOOTER_Y = 28
CHAR_EM = 0.6  # chasse de Courier : 600/1000 em
LEADING = 1.3
MAX_PAGES = 2000
FONTS = {False: "F1", True: "F2"}
FIRST_PRINTABLE = 0x20
LAST_PRINTABLE = 0x7E

Color = tuple[float, float, float]


@dataclass(frozen=True, slots=True)
class Style:
    """Style d'un paragraphe.

    Attributes:
        size: corps, en points.
        bold: graisse.
        color: couleur RVB (composantes de 0 à 1) ; noir si absente.
    """

    size: float = 9
    bold: bool = False
    color: Color | None = None


NORMAL = Style()


def chars_per_line(size: float, indent: float = 0) -> int:
    """Nombre de caractères Courier de taille ``size`` qui tiennent sur une ligne."""
    return max(1, int((PAGE_WIDTH - 2 * MARGIN - indent) / (size * CHAR_EM)))


def wrap(text: str, width: int, hanging: int = 0) -> list[str]:
    """Découpe ``text`` en lignes d'au plus ``width`` caractères (sauts de ligne conservés).

    Args:
        text: texte ; les caractères non imprimables deviennent des espaces.
        width: largeur maximale, en caractères.
        hanging: retrait des lignes de continuation, en caractères.
    """
    lines: list[str] = []
    indent = " " * min(hanging, width // 2)
    for paragraph in text.splitlines() or [""]:
        clean = "".join(c if c.isprintable() else " " for c in paragraph)
        found = textwrap.wrap(clean, width, subsequent_indent=indent, break_on_hyphens=False)
        lines.extend(found or [""])
    return lines


def pdf_string(text: str) -> bytes:
    """Chaîne littérale PDF ``(…)`` encodée en WinAnsi, caractères spéciaux échappés."""
    out = bytearray(b"(")
    for byte in text.encode("cp1252", errors="replace"):
        if byte in b"()\\":
            out += b"\\" + bytes([byte])
        elif FIRST_PRINTABLE <= byte <= LAST_PRINTABLE:
            out.append(byte)
        else:
            out += f"\\{byte:03o}".encode("ascii")
    out += b")"
    return bytes(out)


def unicode_string(text: str) -> bytes:
    """Chaîne de texte PDF en UTF-16BE hexadécimal (dictionnaire d'informations)."""
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode("ascii") + b">"


def _color(color: Color) -> bytes:
    return " ".join(f"{c:.3f}" for c in color).encode("ascii") + b" rg\n"


@dataclass
class PdfBuilder:
    """Met en page du texte sur des pages A4 et produit le fichier PDF.

    Attributes:
        title: titre du document (dictionnaire d'informations et pied de page).
        pages: flux de contenu (non compressés) des pages terminées.
    """

    title: str
    pages: list[bytearray] = field(default_factory=list)
    _current: bytearray | None = None
    _y: float = 0.0

    @property
    def full(self) -> bool:
        """Vrai quand le nombre maximal de pages est atteint (le rapport doit être tronqué)."""
        return len(self.pages) >= MAX_PAGES

    def _page(self) -> bytearray:
        if self._current is None:
            self._current = bytearray()
            self.pages.append(self._current)
            self._y = PAGE_HEIGHT - MARGIN
        return self._current

    def new_page(self) -> None:
        """Termine la page courante ; le texte suivant commence une nouvelle page."""
        self._current = None

    def ensure(self, height: float) -> None:
        """Passe à la page suivante si ``height`` points ne tiennent plus sur la page."""
        self._page()
        if self._y - height < MARGIN:
            self.new_page()
            self._page()

    def space(self, height: float) -> None:
        """Espace vertical (ignoré en haut de page)."""
        if self._current is not None and self._y < PAGE_HEIGHT - MARGIN:
            self._y -= height

    def text(
        self,
        text: str,
        style: Style = NORMAL,
        *,
        indent: float = 0,
        hanging: int = 0,
    ) -> None:
        """Paragraphe, découpé en lignes et réparti sur autant de pages que nécessaire.

        Args:
            text: texte du paragraphe.
            style: corps, graisse et couleur.
            indent: retrait gauche, en points.
            hanging: retrait des lignes de continuation, en caractères.
        """
        size, bold, color = style.size, style.bold, style.color
        step = size * LEADING
        for line in wrap(text, chars_per_line(size, indent), hanging):
            self.ensure(step)
            page = self._page()
            self._y -= step
            if color is not None:
                page += _color(color)
            x, y = MARGIN + indent, self._y
            page += f"BT /{FONTS[bold]} {size:g} Tf {x:.2f} {y:.2f} Td ".encode("ascii")
            page += pdf_string(line) + b" Tj ET\n"
            if color is not None:
                page += b"0 g\n"

    def heading(self, text: str, size: float = 13) -> None:
        """Titre de section, jamais isolé en bas de page."""
        self.space(size)
        self.ensure(size * LEADING * 3)
        self.text(text, Style(size, bold=True))
        self.space(size * 0.4)

    def _footer(self, number: int, total: int) -> bytes:
        label = f"{self.title} - page {number} / {total}"
        width = len(label) * 8 * CHAR_EM
        x = (PAGE_WIDTH - width) / 2
        return (
            f"BT /F1 8 Tf {x:.2f} {FOOTER_Y} Td ".encode("ascii")
            + pdf_string(label)
            + (b" Tj ET\n")
        )

    def build(self, *, created: str) -> bytes:
        """Produit le fichier PDF complet.

        Args:
            created: date de création au format PDF (``D:AAAAMMJJHHmmSSZ``).
        """
        if not self.pages:
            self._page()
        total = len(self.pages)
        objects: list[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"",  # arbre des pages, complété plus bas
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>",
            b"<< /Title "
            + unicode_string(self.title)
            + b" /Producer (fwaudit) /CreationDate "
            + pdf_string(created)
            + b" >>",
        ]
        kids: list[str] = []
        for number, content in enumerate(self.pages, start=1):
            page_id, content_id = len(objects) + 1, len(objects) + 2
            kids.append(f"{page_id} 0 R")
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}]"
                " /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >>"
                f" /Contents {content_id} 0 R >>".encode("ascii")
            )
            stream = zlib.compress(bytes(content) + self._footer(number, total), 9)
            objects.append(
                f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + stream
                + b"\nendstream"
            )
        objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {total} >>".encode("ascii")
        return _serialize(objects)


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
