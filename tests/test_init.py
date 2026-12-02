from __future__ import annotations

import os
from io import BytesIO

import pytest

import barcode
from barcode.writer import SVGWriter

PATH = os.path.dirname(os.path.abspath(__file__))
TESTPATH = os.path.join(PATH, "test_outputs")


def test_generate_without_output() -> None:
    with pytest.raises(TypeError, match="'output' cannot be None"):
        barcode.generate("ean13", "123455559121112")


def test_generate_with_file() -> None:
    with open(os.path.join(TESTPATH, "generate_with_file.jpeg"), "wb") as f:
        barcode.generate("ean13", "123455559121112", output=f)


def test_generate_with_filepath() -> None:
    # FIXME: extension is added to the filepath even if you include it.
    rv = barcode.generate(
        "ean13",
        "123455559121112",
        output=os.path.join(TESTPATH, "generate_with_filepath"),
    )
    assert rv == os.path.abspath(os.path.join(TESTPATH, "generate_with_filepath.svg"))


def test_generate_with_file_and_writer() -> None:
    with open(os.path.join(TESTPATH, "generate_with_file_and_writer.jpeg"), "wb") as f:
        barcode.generate("ean13", "123455559121112", output=f, writer=SVGWriter())


def test_generate_with_bytesio() -> None:
    bio = BytesIO()
    barcode.generate("ean13", "123455559121112", output=bio)
    # XXX: File is not 100% deterministic; needs to be addressed at some point.
    # assert len(bio.getvalue()) == 6127  # noqa: ERA001


# Non-ASCII Unicode characters for which ``str.isdigit()`` is True but which are
# not ASCII 0-9: superscript two and the Arabic-Indic digit three.
NON_ASCII_DIGITS = ["\N{SUPERSCRIPT TWO}", "\N{ARABIC-INDIC DIGIT THREE}"]


@pytest.mark.parametrize(
    ("code_type", "length"),
    [("ean13", 12), ("ean8", 7), ("ean14", 13), ("upca", 11), ("itf", 6), ("pzn", 6)],
)
@pytest.mark.parametrize("char", NON_ASCII_DIGITS)
def test_non_ascii_digits_rejected(code_type: str, length: int, char: str) -> None:
    # ``str.isdigit()`` accepts non-ASCII Unicode digits, so these used to either
    # crash with a raw ValueError or silently produce a corrupt barcode instead
    # of raising the documented IllegalCharacterError.
    with pytest.raises(barcode.errors.IllegalCharacterError):
        barcode.get_barcode(code_type, char * length)
