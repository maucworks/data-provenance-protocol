# SPDX-License-Identifier: GPL-3.0-or-later
"""Every spec example is checked against its schema: valid examples must
validate and be self-consistent; ``invalid-*`` examples must be rejected.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from dpp.manifest import manifest_id, schema_for

SPEC = Path(__file__).resolve().parents[2] / "spec"
# The top level holds the schema examples. The Sigstore example sits in its
# own directory because its body and manifest travel together; include it
# explicitly so spec changes cannot silently invalidate a real delivery.
EXAMPLES = sorted((SPEC / "examples").glob("*.json")) + [
    SPEC / "examples" / "sigstore" / "manifest.json"
]
VALID = [p for p in EXAMPLES if not p.name.startswith("invalid-")]
INVALID = [p for p in EXAMPLES if p.name.startswith("invalid-")]


def _validate(doc: dict) -> None:
    schema = json.loads((SPEC / schema_for(doc)).read_text(encoding="utf-8"))
    jsonschema.validate(doc, schema)


def test_example_counts():
    assert len(VALID) >= 3
    assert len(INVALID) >= 5


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.name)
def test_valid_example(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    _validate(doc)
    assert manifest_id(doc) == doc["manifest_id"]


@pytest.mark.parametrize("path", INVALID, ids=lambda p: p.name)
def test_invalid_example_rejected(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    with pytest.raises(jsonschema.ValidationError):
        _validate(doc)


def test_chain_example_points_at_predecessor():
    rev3 = json.loads((SPEC / "examples" / "server-side-manifest.json").read_text())
    rev4 = json.loads(
        (SPEC / "examples" / "server-side-manifest-rev4.json").read_text()
    )
    assert rev4["supersedes"] == rev3["manifest_id"]
