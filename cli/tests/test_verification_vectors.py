# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end verification vectors (spec/testvectors/verification-v1.json).

Every vector states the expected (check, outcome) pairs for the CLI and
for the web demo. This runner executes the CLI side: it writes the
files, imports the vector GPG key into a throwaway keyring, runs
``dpp report`` and compares outcome plus checks in order. Detail
strings are deliberately not compared.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dpp import cli

VECTORS = Path(__file__).resolve().parents[2] / "spec" / "testvectors"
VECTORS_DOC = json.loads((VECTORS / "verification-v1.json").read_text(encoding="utf-8"))


def _canonical(check: dict) -> tuple[str, str]:
    """Map a report check to (canonical id, outcome)."""
    name = str(check["check"])
    if check.get("unverifiable"):
        outcome = "unverifiable"
    elif check["ok"] is True:
        outcome = "pass"
    else:
        outcome = "fail"
    if name.startswith("signature ("):
        name = "signature"
    elif name.startswith("artifact "):
        name = "artifact:" + name[len("artifact "):]
    elif name.startswith("source "):
        name = "source:" + name[len("source "):]
    return name, outcome


def _run_vector(vector: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = tmp_path / vector["id"]
    root.mkdir()
    for name in vector["supply"]:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(vector["files"][name], encoding="utf-8")
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(vector["manifest"], indent=2), encoding="utf-8")

    home = tmp_path / "keyring"
    home.mkdir(mode=0o700)
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--import",
         str(VECTORS / VECTORS_DOC["keys"]["gpg"]["pubkey"])],
        check=True, capture_output=True,
    )
    monkeypatch.setenv("DPP_GNUPGHOME", str(home))

    inputs = vector.get("inputs", {})
    argv = ["report", str(manifest_path), "--root", str(root)]
    for key in inputs.get("trust_keys", []):
        argv += ["--trust-key", key]
    for identity in inputs.get("trust_identities", []):
        argv += ["--trust-identity", identity]
    for name, rel in inputs.get("responses", {}).items():
        argv += ["--response", f"{name}={root / rel}"]
    for name, rel in inputs.get("server_manifests", {}).items():
        argv += ["--server-manifest", f"{name}={root / rel}"]

    out = io.StringIO()
    with redirect_stdout(out):
        cli.main(argv)
    return json.loads(out.getvalue())


def _id(vector: dict) -> str:
    return vector["id"]


@pytest.mark.parametrize("vector", VECTORS_DOC["vectors"], ids=_id)
def test_vector_cli(vector: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    report = _run_vector(vector, tmp_path, monkeypatch)
    expected = vector["expect_cli"]
    assert report["outcome"] == expected["outcome"], vector["id"]
    actual = [_canonical(c) for c in report["checks"]]
    assert actual == [tuple(c) for c in expected["checks"]], vector["id"]


def test_vector_count():
    assert len(VECTORS_DOC["vectors"]) >= 15
