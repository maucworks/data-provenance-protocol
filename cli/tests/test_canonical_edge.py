# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonicalization edge cases that must fail deterministically."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dpp.canonical import canonicalize


def test_non_finite_float_rejected():
    with pytest.raises(ValueError):
        canonicalize(float("nan"))
    with pytest.raises(ValueError):
        canonicalize(float("inf"))
    with pytest.raises(ValueError):
        canonicalize(float("-inf"))


def test_unsupported_type_rejected():
    with pytest.raises(TypeError):
        canonicalize(object())


def test_float_serialization():
    # JSON numbers must stay deterministic for hashing.
    assert canonicalize(1.5) == "1.5"
    assert canonicalize({"n": 0.25}) == '{"n":0.25}'

def test_rfc8785_number_forms():
    assert canonicalize(1e21) == "1e+21"
    assert canonicalize(1e-7) == "1e-7"
    assert canonicalize(0.000001) == "0.000001"
    assert canonicalize(333333333.33333329) == "333333333.3333333"
    assert canonicalize(1e20) == "100000000000000000000"


def test_negative_zero_is_zero():
    assert canonicalize(-0.0) == "0"


def test_integer_outside_safe_range_rejected():
    assert canonicalize(2**53 - 1) == "9007199254740991"
    with pytest.raises(ValueError):
        canonicalize(2**53)
    with pytest.raises(ValueError):
        canonicalize(-(2**53))


def test_lone_surrogate_rejected():
    with pytest.raises(ValueError):
        canonicalize("\ud800")


def test_keys_sorted_by_utf16_code_units_not_code_points():
    # U+1F600 (surrogates D83D DE00) sorts before U+FB33 in UTF-16,
    # but after it by code point.
    assert canonicalize({"\ufb33": 1, "\U0001f600": 2}) == (
        '{"\U0001f600":2,"\ufb33":1}'
    )
