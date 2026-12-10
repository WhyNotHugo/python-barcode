"""Module: barcode.codabar

:Provided barcodes: Codabar (NW-7)
"""

from __future__ import annotations

__docformat__ = "restructuredtext en"

from typing import TYPE_CHECKING

from barcode.base import Barcode
from barcode.charsets import codabar
from barcode.errors import BarcodeError
from barcode.errors import IllegalCharacterError

if TYPE_CHECKING:
    from barcode.writer import BaseWriter


class CODABAR(Barcode):
    """Initializes a new CODABAR instance.

    :param code: Codabar (NW-7) string that matches [ABCD][0-9$:/.+-]+[ABCD]
    :param writer: The writer to render the barcode (default: SVGWriter).
    :param narrow: Width of the narrow elements (default: 2)
    :param wide: Width of the wide elements (default: 5).
        wide/narrow must be in the range 2..3
    """

    name = "Codabar (NW-7)"

    def __init__(
        self,
        code: str,
        writer: BaseWriter | None = None,
        narrow: int = 2,
        wide: int = 5,
    ) -> None:
        if len(code) < 3:
            raise BarcodeError(
                "Codabar requires a start character, data and a stop character"
            )
        self.code = code
        self.writer = writer or self.default_writer()
        self.narrow = narrow
        self.wide = wide

    def __str__(self) -> str:
        return self.code

    def get_fullcode(self) -> str:
        return self.code

    def build(self) -> list[str]:
        try:
            data = (
                codabar.STARTSTOP[self.code[0]] + "n"
            )  # Start with [A-D], followed by a narrow space

        except KeyError:
            raise BarcodeError("Codabar should start with either A,B,C or D") from None

        try:
            data += "n".join(
                [codabar.CODES[c] for c in self.code[1:-1]]
            )  # separated by a narrow space
        except KeyError:
            raise IllegalCharacterError(
                "Codabar can only contain numerics or $:/.+-"
            ) from None

        try:
            data += "n" + codabar.STARTSTOP[self.code[-1]]  # End with [A-D]
        except KeyError:
            raise BarcodeError("Codabar should end with either A,B,C or D") from None

        raw = ""
        for e in data:
            if e == "W":
                raw += "1" * self.wide
            if e == "w":
                raw += "0" * self.wide
            if e == "N":
                raw += "1" * self.narrow
            if e == "n":
                raw += "0" * self.narrow
        return [raw]
