# SPDX-License-Identifier: GPL-3.0-or-later
"""The schemas shipped in the package must equal the canonical ones in spec/."""

from __future__ import annotations

from pathlib import Path

import pytest

from dpp import manifest as mf

SPEC = Path(__file__).resolve().parents[2] / "spec"
NAMES = ("manifest-schema.json", "collection-manifest-schema.json")


@pytest.mark.parametrize("name", NAMES)
def test_bundled_schema_matches_spec(name: str):
    bundled = mf._schema_path(name).read_bytes()
    assert bundled == (SPEC / name).read_bytes(), (
        f"{name} drifted from spec/; copy spec/{name} to cli/src/dpp/schemas/"
    )


@pytest.mark.parametrize("name", NAMES)
def test_schema_loads_through_the_package(name: str):
    schema = mf.load_schema(name)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_missing_schema_is_a_clear_error():
    with pytest.raises(FileNotFoundError, match="not bundled"):
        mf._schema_path("nope.json")
