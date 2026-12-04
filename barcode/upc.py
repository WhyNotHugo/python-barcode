"""Module: barcode.upc

:Provided barcodes: UPC-A
"""

from __future__ import annotations

__docformat__ = "restructuredtext en"

from functools import reduce
from typing import TYPE_CHECKING

from barcode.base import Barcode
from barcode.charsets import upc as _upc
from barcode.errors import IllegalCharacterError
from barcode.errors import NumberOfDigitsError

if TYPE_CHECKING:
    from PIL.Image import Image as T_Image

    from barcode.writer import BaseWriter


class UniversalProductCodeA(Barcode):
    """Universal Product Code (UPC) barcode.

    UPC-A consists of 12 numeric digits.
    """

    name = "UPC-A"

    digits = 11

    def __init__(
        self,
        upc: str,
        writer: BaseWriter | None = None,
        make_ean: bool = False,
        guardbar: bool = False,
    ) -> None:
        """Initializes new UPC-A barcode.

        :param str upc: The upc number as string.
        :param writer: barcode.writer instance. The writer to render the
            barcode (default: SVGWriter).
        :param bool make_ean: Indicates if a leading zero should be added to
            the barcode. This converts the UPC into a valid European Article
            Number (EAN).
        :param bool guardbar: Extend the guard bars and group the printed digits.
        """
        self.ean = make_ean
        self.guardbar = guardbar
        upc = upc[: self.digits]
        if not upc.isdigit():
            raise IllegalCharacterError("UPC code can only contain numbers.")
        if len(upc) != self.digits:
            raise NumberOfDigitsError(
                f"UPC must have {self.digits} digits, not {len(upc)}."
            )
        self.upc = upc
        self.upc = f"{upc}{self.calculate_checksum()}"
        self.writer = writer or self.default_writer()

    def __str__(self) -> str:
        if self.ean:
            return "0" + self.upc

        return self.upc

    def get_fullcode(self) -> str:
        if self.guardbar:
            if self.ean:
                return f"0 {self.upc[:6]} {self.upc[6:]} >"
            return f"{self.upc[0]} {self.upc[1:6]} {self.upc[6:-1]} {self.upc[-1]}"
        if self.ean:
            return "0" + self.upc
        return self.upc

    def calculate_checksum(self) -> int:
        """Calculates the checksum for UPCA/UPC codes

        :return: The checksum for 'self.upc'
        :rtype: int
        """

        def sum_(x: str, y: str) -> int:
            return int(x) + int(y)

        upc = self.upc[0 : self.digits]
        oddsum = reduce(sum_, upc[::2])
        evensum = reduce(sum_, upc[1::2])
        check = (evensum + oddsum * 3) % 10
        if check == 0:
            return 0

        return 10 - check

    def build(self) -> list[str]:
        """Builds the barcode pattern from 'self.upc'

        :return: The pattern as string
        :rtype: List containing the string as a single element
        """
        left = [_upc.CODES["L"][int(digit)] for digit in self.upc[:6]]
        right = [_upc.CODES["R"][int(digit)] for digit in self.upc[6:]]
        edge, middle = _upc.EDGE, _upc.MIDDLE
        if self.guardbar:
            edge = edge.replace("1", "G")
            middle = middle.replace("1", "G")
            if not self.ean:
                # UPC-A also extends the bars encoding the two outside digits.
                left[0] = left[0].replace("1", "G")
                right[-1] = right[-1].replace("1", "G")
        return ["".join([edge, *left, middle, *right, edge])]

    def to_ascii(self) -> str:
        """Returns an ascii representation of the barcode.

        :rtype: str
        """

        code_list = self.build()
        if len(code_list) != 1:
            raise RuntimeError("Code list must contain a single element.")
        code = code_list[0]
        return code.replace("G", "|").replace("1", "|").replace("0", "_")

    def render(
        self,
        writer_options: dict | None = None,
        text: str | None = None,
    ) -> bytes | T_Image:
        options = {"module_width": 0.33}
        options.update(writer_options or {})
        return super().render(options, text)


UPCA = UniversalProductCodeA
