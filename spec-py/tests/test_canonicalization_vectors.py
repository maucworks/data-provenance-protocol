# SPDX-License-Identifier: MIT
"""Shared canonicalization vectors against ``dpp_spec`` (S-1 proof).

Mirrors the CLI's test_canonicalization_vectors.py over the same
``spec/testvectors/canonicalization-v1.json``. Signature and trust
vectors are out of scope for this package (see
plans/PLAN-DPP-spec-split.md section 7 review); only builder
invariants run here. Skipped outside the monorepo.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dpp_spec.canonical import canonicalize, manifest_id

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "spec" / "testvectors" / "canonicalization-v1.json"
EXAMPLE = ROOT / "spec" / "examples" / "server-side-manifest.json"

pytestmark = pytest.mark.skipif(
    not VECTORS.is_file(), reason="monorepo spec/testvectors not present"
)


def _load(key: str):  # type: ignore[no-untyped-def]
    with VECTORS.open(encoding="utf-8") as f:
        return json.load(f)[key]


def test_canonicalization_vectors() -> None:
    for vec in _load("vectors"):
        assert canonicalize(vec["doc"]) == vec["canonical"], vec["id"]


def test_manifest_id_vectors() -> None:
    for vec in _load("vectors"):
        assert manifest_id(vec["doc"]) == vec["manifest_id"], vec["id"]


def test_manifest_vectors_exclude_signature_and_manifest_id() -> None:
    for vec in _load("manifest_vectors"):
        body = {
            k: v
            for k, v in vec["manifest"].items()
            if k not in ("signature", "manifest_id")
        }
        assert canonicalize(body) == vec["canonical"], vec["id"]
        assert manifest_id(vec["manifest"]) == vec["manifest_id"], vec["id"]


def test_worked_example_is_self_consistent() -> None:
    with EXAMPLE.open(encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["schema"] == "dpp/1.0"
    assert manifest_id(manifest) == manifest["manifest_id"]
