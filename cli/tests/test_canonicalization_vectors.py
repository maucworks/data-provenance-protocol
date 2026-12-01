# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the shared canonicalization test vectors against the
reference ``dpp.canonical`` implementation, and check that the worked
example manifest in the spec is self-consistent.
"""

import json
from pathlib import Path

from dpp.canonical import canonicalize, manifest_id

ROOT = Path(__file__).parent.parent
VECTORS = ROOT.parent / "spec" / "testvectors" / "canonicalization-v1.json"
EXAMPLE = (
    ROOT / ".." / "spec" / "examples" / "server-side-manifest.json"
).resolve()


def _load(key):
    with VECTORS.open(encoding="utf-8") as f:
        return json.load(f)[key]


def _load_vectors():
    return _load("vectors")


def test_canonicalization_vectors():
    for vec in _load_vectors():
        assert canonicalize(vec["doc"]) == vec["canonical"], vec["id"]


def test_manifest_id_vectors():
    for vec in _load_vectors():
        # Vector docs carry no signature/manifest_id, so stripping is a no-op;
        # manifest_id() must still reproduce the stated hash.
        assert manifest_id(vec["doc"]) == vec["manifest_id"], vec["id"]


def test_manifest_vectors_exclude_signature_and_manifest_id():
    for vec in _load("manifest_vectors"):
        body = {
            k: v
            for k, v in vec["manifest"].items()
            if k not in ("signature", "manifest_id")
        }
        assert canonicalize(body) == vec["canonical"], vec["id"]
        assert manifest_id(vec["manifest"]) == vec["manifest_id"], vec["id"]


def test_worked_example_is_self_consistent():
    with EXAMPLE.open(encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["schema"] == "dpp/1.0"
    assert manifest_id(manifest) == manifest["manifest_id"]


def test_signature_change_keeps_manifest_id():
    with EXAMPLE.open(encoding="utf-8") as f:
        manifest = json.load(f)
    original = manifest["manifest_id"]
    manifest["signature"]["value"] = "AAAA"  # re-signed manifest
    assert manifest_id(manifest) == original


def test_content_change_breaks_manifest_id():
    with EXAMPLE.open(encoding="utf-8") as f:
        manifest = json.load(f)
    manifest["metadata"]["revision"] = 4
    assert manifest_id(manifest) != manifest["manifest_id"]
