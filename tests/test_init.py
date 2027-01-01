from __future__ import annotations

import gzip
import os
import xml.etree.ElementTree as ET
from io import BytesIO
from pathlib import Path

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


@pytest.mark.parametrize("path_like", [False, True], ids=["stream", "path"])
def test_generate_compressed_svg(tmp_path: Path, path_like: bool) -> None:
    output = tmp_path / "path.svgz" if path_like else BytesIO()
    barcode.generate(
        "ean13", "5901234123457", output=output, writer_options={"compress": True}
    )
    data = output.read_bytes() if isinstance(output, Path) else output.getvalue()
    svg = ET.fromstring(gzip.decompress(data))
    assert svg.findtext(".//{http://www.w3.org/2000/svg}text") == "5901234123457"
