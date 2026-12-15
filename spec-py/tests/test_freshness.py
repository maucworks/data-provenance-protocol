# SPDX-License-Identifier: MIT
"""Bundled CC0 data must equal the canonical files in spec/.

Same discipline as the CLI's test_packaging.py: edit spec/ and copy
again. Skipped outside the monorepo (installed wheels carry the
pinned copies).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from dpp_spec import manifest as mf

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "spec"

pytestmark = pytest.mark.skipif(
    not SPEC.is_dir(), reason="monorepo spec/ not present"
)

NAMES = ("manifest-schema.json", "collection-manifest-schema.json")


@pytest.mark.parametrize("name", NAMES)
def test_bundled_schema_matches_spec(name: str) -> None:
    bundled = mf._schema_path(name).read_bytes()
    assert bundled == (SPEC / name).read_bytes(), (
        f"{name} drifted from spec/; copy spec/{name} to spec-py/src/dpp_spec/schemas/"
    )


def test_bundled_casefold_matches_vectors() -> None:
    from importlib.resources import files

    bundled = (
        files("dpp_spec").joinpath("data/casefold-15.0.0.json").read_bytes()
    )
    canonical = (SPEC / "testvectors" / "casefold-15.0.0.json").read_bytes()
    assert bundled == canonical, (
        "casefold table drifted; copy spec/testvectors/casefold-15.0.0.json "
        "to spec-py/src/dpp_spec/data/"
    )
