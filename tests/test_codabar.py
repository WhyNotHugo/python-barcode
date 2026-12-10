from __future__ import annotations

import pytest

from barcode.codabar import CODABAR
from barcode.errors import BarcodeError


@pytest.mark.parametrize("code", ["", "A", "AB"])
def test_too_short_code_raises_barcode_error(code: str) -> None:
    with pytest.raises(BarcodeError):
        CODABAR(code)
