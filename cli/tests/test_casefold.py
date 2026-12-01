# SPDX-License-Identifier: GPL-3.0-or-later
"""Artifact path folding: the vectors, the table, and collision detection."""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path
from typing import Any

import pytest

from dpp import cli
from dpp.casefold import fold

SPEC = Path(__file__).resolve().parents[2] / "spec" / "testvectors"
TABLE_NAME = "casefold-15.0.0.json"
VECTORS: dict[str, Any] = json.loads(
    (SPEC / "casefold-v1.json").read_text(encoding="utf-8")
)
TABLE: dict[str, Any] = json.loads((SPEC / TABLE_NAME).read_text(encoding="utf-8"))


def _hex_to_str(codes: list[str]) -> str:
    return "".join(chr(int(code, 16)) for code in codes)


def _artifacts(*paths: str) -> dict[str, Any]:
    return {
        "artifacts": [{"path": path, "hash": "sha256:" + "0" * 64} for path in paths]
    }


@pytest.mark.parametrize("case", VECTORS["keys"], ids=lambda c: repr(c["path"]))
def test_fold_matches_vector(case: dict[str, Any]) -> None:
    assert fold(case["path"]) == _hex_to_str(case["key"])


@pytest.mark.parametrize(
    "pair", VECTORS["pairs"], ids=lambda p: f"{p['a']!r}~{p['b']!r}"
)
def test_pair_collision_follows_key(pair: dict[str, Any]) -> None:
    assert (fold(pair["a"]) == fold(pair["b"])) is pair["collide"]


@pytest.mark.parametrize(
    "pair",
    [p for p in VECTORS["pairs"] if p["collide"]],
    ids=lambda p: f"{p['a']!r}~{p['b']!r}",
)
def test_manifest_check_flags_colliding_pair(
    pair: dict[str, Any], tmp_path: Path
) -> None:
    results = cli._check_artifacts(_artifacts(pair["a"], pair["b"]), tmp_path)
    details = {r["check"]: r for r in results}
    for path in (pair["a"], pair["b"]):
        result = details[f"artifact {path}"]
        assert result["ok"] is False
        assert "collides with another path" in result["detail"]


@pytest.mark.parametrize(
    "pair",
    [p for p in VECTORS["pairs"] if not p["collide"]],
    ids=lambda p: f"{p['a']!r}~{p['b']!r}",
)
def test_manifest_check_does_not_flag_distinct_pair(
    pair: dict[str, Any], tmp_path: Path
) -> None:
    for result in cli._check_artifacts(_artifacts(pair["a"], pair["b"]), tmp_path):
        assert "collides" not in result.get("detail", "")


def test_fold_matches_every_table_entry() -> None:
    # The key folds the NFC form, so the table is applied after NFC. For 13
    # code points with a singleton canonical decomposition (for example
    # U+1FBB, NFC U+0386) this differs from the raw table value.
    mismatches = []
    for cp, target in TABLE["full"].items():
        char = chr(int(cp, 16))
        expected = unicodedata.normalize(
            "NFC",
            "".join(
                _hex_to_str(TABLE["full"][f"{ord(c):04X}"])
                if f"{ord(c):04X}" in TABLE["full"]
                else c
                for c in unicodedata.normalize("NFC", char)
            ),
        )
        if fold(char) != expected:
            mismatches.append(cp)
    assert not mismatches, mismatches
    assert fold(chr(0x1FBB)) == fold("\u0386") == "\u03ac"
    assert fold(chr(0x1FBB)) != _hex_to_str(TABLE["full"]["1FBB"])


def test_table_has_expected_source() -> None:
    assert TABLE["version"] == "15.0.0"
    assert (
        TABLE["source_sha256"]
        == "cdd49e55eae3bbf1f0a3f6580c974a0263cb86a6a08daa10fbf705b4808a56f7"
    )
    assert len(TABLE["full"]) == 1530


def test_bundled_table_matches_spec() -> None:
    bundled = Path(cli.__file__).resolve().parent / "data" / TABLE_NAME
    assert bundled.read_bytes() == (SPEC / TABLE_NAME).read_bytes(), (
        f"{TABLE_NAME} drifted from spec/; copy spec/testvectors/{TABLE_NAME} to cli/src/dpp/data/"
    )
