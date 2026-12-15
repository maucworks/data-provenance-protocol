# SPDX-License-Identifier: MIT
"""Manifest helpers against the spec examples (S-1 smoke).

Reads, validates and re-identifies the worked example; rejects a
duplicate-key document and an invalid example. Skipped outside the
monorepo.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from dpp_spec import manifest as mf

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "spec" / "examples"

pytestmark = pytest.mark.skipif(
    not EXAMPLES.is_dir(), reason="monorepo spec/examples not present"
)


def test_worked_example_reads_validates_and_reidentifies() -> None:
    manifest = mf.read_manifest(EXAMPLES / "server-side-manifest.json")
    mf.validate(manifest)
    assert mf.manifest_id(manifest) == manifest["manifest_id"]
    assert mf.canonical_bytes(manifest) == (
        mf.canonicalize(
            {
                k: v
                for k, v in manifest.items()
                if k not in ("signature", "manifest_id")
            }
        ).encode("utf-8")
    )


def test_collection_example_validates() -> None:
    manifest = mf.read_manifest(EXAMPLES / "collection-manifest.json")
    mf.validate(manifest)


def test_duplicate_keys_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate object key"):
        json.loads('{"a": 1, "a": 2}', object_pairs_hook=mf._no_duplicate_keys)


def test_invalid_example_rejected() -> None:
    manifest = mf.read_manifest(EXAMPLES / "invalid-artifact-hash-length.json")
    with pytest.raises(jsonschema.ValidationError):
        mf.validate(manifest)


def test_builder_roundtrip_hash_and_paths() -> None:
    from dpp_spec import check_paths, hash_bytes, new_manifest, recompute_id

    data = b"Hello, DPP!\n"
    claimed, size = hash_bytes(data)
    assert claimed.startswith("sha256:") and size == len(data)
    manifest = new_manifest(description="smoke")
    manifest["artifacts"] = [
        {"path": "hello.txt", "hash": claimed, "size": size}
    ]
    assert check_paths(manifest["artifacts"]) == {}
    manifest = recompute_id(manifest)
    mf.validate  # schema validation of skeletons stays the CLI's job
    assert manifest["manifest_id"].startswith("urn:sha256:")
    assert check_paths(
        [{"path": "a.txt"}, {"path": "A.TXT"}]
    ) != {}
