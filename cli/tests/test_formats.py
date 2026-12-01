# SPDX-License-Identifier: GPL-3.0-or-later
"""Field format vectors, and portability of the schema patterns.

JSON Schema patterns are ECMAScript regular expressions, but they are
evaluated by Python's ``re`` here. The two engines disagree on ``$``
(Python also matches before a final newline) and ``.`` (line
terminators). These tests run every pattern in both engines, so a
pattern that behaves differently is caught before an attacker finds it.
Without ``node`` the portability test is skipped, unless ``DPP_REQUIRE_NODE``
is set, in which case it fails (use that in CI).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import jsonschema
import pytest

SPEC = Path(__file__).resolve().parents[2] / "spec"
VECTORS = SPEC / "testvectors" / "formats-v1.json"

MANIFEST = json.loads((SPEC / "manifest-schema.json").read_text(encoding="utf-8"))
COLLECTION = json.loads(
    (SPEC / "collection-manifest-schema.json").read_text(encoding="utf-8")
)
SIGNATURE = MANIFEST["$defs"]["signature"]["allOf"]
ARTIFACT = MANIFEST["$defs"]["artifact"]["properties"]
SOURCE = COLLECTION["$defs"]["collection_source"]["properties"]

FIELDS = {
    "path": ARTIFACT["path"],
    "created": MANIFEST["properties"]["created"],
    "hash": ARTIFACT["hash"],
    "key_id_gpg": SIGNATURE[0]["then"]["properties"]["key_id"],
    "key_id_pkcs7": SIGNATURE[1]["then"]["properties"]["key_id"],
    "size": ARTIFACT["size"],
    "manifest_id": MANIFEST["properties"]["manifest_id"],
}
# These fields are schema-typed strings: add the type the vectors assume.
for name in ("path", "created", "hash", "key_id_gpg", "key_id_pkcs7", "manifest_id"):
    FIELDS[name] = {"type": "string", **FIELDS[name]}

VECTOR_LIST = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]


def _id(vec: dict) -> str:
    return f"{vec['field']}-{'ok' if vec['valid'] else 'bad'}-{vec['value']!r}"[:80]


@pytest.mark.parametrize("vec", VECTOR_LIST, ids=_id)
def test_format_vector(vec):
    validator = jsonschema.Draft202012Validator(FIELDS[vec["field"]])
    assert validator.is_valid(vec["value"]) is vec["valid"]


def _all_patterns() -> list[str]:
    found: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            if "pattern" in node:
                found.add(node["pattern"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(MANIFEST)
    walk(COLLECTION)
    return sorted(found)


def _corpus() -> list[str]:
    seeds = [v["value"] for v in VECTOR_LIST if isinstance(v["value"], str)]
    seeds += ["model.ifc", "2026-09-01T10:00:00Z", "sha256:" + "a" * 64, "a" * 40]
    mutations = [
        "", "\n", "\r", "\u2028", "\u2029", "\x85", "\u00a0", "\ufeff", "\u0660",
        "\uff10", "\ud800", "\x00", "\x7f", "/", "\\", ".", " ", ":",
    ]
    corpus = set(seeds)
    for seed in seeds:
        for m in mutations:
            corpus.update([seed + m, m + seed, seed[:2] + m + seed[2:]])
    return sorted(corpus)


def test_patterns_agree_between_python_and_ecmascript():
    import re

    if shutil.which("node") is None:
        if os.environ.get("DPP_REQUIRE_NODE"):
            pytest.fail("node is required (DPP_REQUIRE_NODE is set) but not installed")
        pytest.skip("node not installed; set DPP_REQUIRE_NODE=1 to make this a failure")

    patterns, corpus = _all_patterns(), _corpus()
    script = (
        "const [p,c]=JSON.parse(require('fs').readFileSync(0,'utf8'));"
        "console.log(JSON.stringify(p.map(x=>{const r=new RegExp(x,'u');"
        "return c.map(s=>r.test(s))})))"
    )
    out = subprocess.run(
        ["node", "-e", script],
        input=json.dumps([patterns, corpus]),
        capture_output=True, text=True, check=True,
    ).stdout
    js = json.loads(out)
    diffs = [
        (pattern[:40], value)
        for i, pattern in enumerate(patterns)
        for j, value in enumerate(corpus)
        if bool(re.search(pattern, value)) != js[i][j]
    ]
    assert not diffs, diffs[:5]
