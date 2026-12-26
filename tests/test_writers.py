from __future__ import annotations

import os
from io import BytesIO
from xml.etree import ElementTree as ET

import pytest

from barcode import EAN8
from barcode import EAN13
from barcode.writer import ImageWriter
from barcode.writer import SVGWriter

PATH = os.path.dirname(os.path.abspath(__file__))
TESTPATH = os.path.join(PATH, "test_outputs")

if ImageWriter is not None:

    def test_saving_image_to_byteio() -> None:
        assert ImageWriter is not None  # workaround for mypy

        rv = BytesIO()
        EAN13(str(100000902922), writer=ImageWriter()).write(rv)

        with open(f"{TESTPATH}/somefile.jpeg", "wb") as f:
            EAN13("100000011111", writer=ImageWriter()).write(f)

    def test_saving_rgba_image() -> None:
        assert ImageWriter is not None  # workaround for mypy

        rv = BytesIO()
        EAN13(str(100000902922), writer=ImageWriter()).write(rv)

        with open(f"{TESTPATH}/ean13-with-transparent-bg.png", "wb") as f:
            writer = ImageWriter(mode="RGBA")

            EAN13("100000011111", writer=writer).write(
                f, options={"background": "rgba(255,0,0,0)"}
            )


def test_saving_svg_to_byteio() -> None:
    rv = BytesIO()
    EAN13(str(100000902922), writer=SVGWriter()).write(rv)

    with open(f"{TESTPATH}/somefile.svg", "wb") as f:
        EAN13("100000011111", writer=SVGWriter()).write(f)


def test_saving_svg_to_byteio_with_guardbar() -> None:
    rv = BytesIO()
    EAN13(str(100000902922), writer=SVGWriter(), guardbar=True).write(rv)

    with open(f"{TESTPATH}/somefile_guardbar.svg", "wb") as f:
        EAN13("100000011111", writer=SVGWriter(), guardbar=True).write(f)


@pytest.mark.parametrize(
    "ean", [EAN8("4026770", guardbar=True), EAN13("100000011111", guardbar=True)]
)
def test_guardbar_captions(ean: EAN13) -> None:
    def labels(**kwargs) -> list[str | None]:
        svg = ean.render(**kwargs)
        assert isinstance(svg, bytes)
        return [node.text for node in ET.fromstring(svg).findall(".//{*}text")]

    assert labels(text="Shelf A") == ["Shelf A"]
    assert labels(text="A B C D E") == ["A B C D E"]
    assert labels() == ean.get_fullcode().split(" ")
    assert labels(writer_options={"human": "SKU 20"}) == ["SKU 20"]
