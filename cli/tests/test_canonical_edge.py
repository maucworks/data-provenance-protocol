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