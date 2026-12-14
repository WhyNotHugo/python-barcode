from __future__ import annotations

import pytest

from barcode import get_barcode
from barcode.codex import PZN7
from barcode.codex import PZN8
from barcode.errors import NumberOfDigitsError


def test_code39_checksum() -> None:
    code39 = get_barcode("code39", "Code39")
    assert code39.get_fullcode() == "CODE39W"


def test_pzn_checksum() -> None:
    pzn = get_barcode("pzn", "103940")
    assert pzn.get_fullcode() == "PZN-1039406"


def test_ean13_checksum() -> None:
    ean = get_barcode("ean13", "400614457735")
    assert ean.get_fullcode() == "4006144577350"


def test_ean8_checksum() -> None:
    ean = get_barcode("ean8", "6032299")
    assert ean.get_fullcode() == "60322999"


def test_jan_checksum() -> None:
    jan = get_barcode("jan", "491400614457")
    assert jan.get_fullcode() == "4914006144575"


def test_ean14_checksum() -> None:
    ean = get_barcode("ean14", "1234567891258")
    assert ean.get_fullcode() == "12345678912589"


def test_isbn10_checksum() -> None:
    isbn = get_barcode("isbn10", "376926085")
    assert isbn.isbn10 == "3769260856"  # type: ignore[attr-defined]
    # ISBN-10 renders as EAN-13; isbn_digits must not shadow EAN digits.
    assert isbn.get_fullcode() == "9783769260854"


def test_isbn13_checksum() -> None:
    isbn = get_barcode("isbn13", "978376926085")
    assert isbn.get_fullcode() == "9783769260854"


def test_gs1_128_checksum() -> None:
    gs1_128 = get_barcode("gs1_128", "00376401856400470087")
    assert gs1_128.get_fullcode() == "00376401856400470087"


def test_issn_checksum_zero() -> None:
    # When the weighted sum is divisible by 11, the checksum should be 0,
    # not 11. Regression test for issue #238.
    issn = get_barcode("issn", "6727893")
    assert issn.issn == "67278930"  # type: ignore[attr-defined]
    assert issn.get_fullcode() == "9776727893003"


def test_issn_checksum_x() -> None:
    # When (11 - weighted_sum % 11) % 11 == 10, checksum should be "X".
    issn = get_barcode("issn", "0000006")
    assert issn.issn == "0000006X"  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "name,value",
    [
        ("upca", "036000291452"),  # 12 digits: full code incl. check digit
        ("upca", "0360002914522"),  # 13 digits
        ("isbn10", "01323541879"),  # 11 digits
        ("isbn10", "013235418790"),  # 12 digits
        ("issn", "123456789"),  # 9 digits
        ("issn", "1234567890"),  # 10 digits
    ],
)
def test_overlong_input_raises(name: str, value: str) -> None:
    with pytest.raises(NumberOfDigitsError):
        get_barcode(name, value)


@pytest.mark.parametrize(
    "cls,value",
    [
        (PZN7, "1039406"),  # 7 digits: full code incl. check digit
        (PZN7, "10394067"),  # 8 digits
        (PZN8, "12345673"),  # 8 digits: full code incl. check digit
        (PZN8, "123456739"),  # 9 digits
    ],
)
def test_overlong_pzn_raises(cls: type[PZN7], value: str) -> None:
    with pytest.raises(NumberOfDigitsError):
        cls(value)


@pytest.mark.parametrize(
    "name,value",
    [
        ("isbn10", "376926085"),  # 9 digits
        ("isbn10", "3-12-517154-7"),  # 10 digits incl. check digit, hyphenated
        ("issn", "6727893"),  # 7 digits
        ("issn", "1144875X"),  # 8 chars incl. X check character
    ],
)
def test_full_length_isxn_input_still_works(name: str, value: str) -> None:
    get_barcode(name, value)
