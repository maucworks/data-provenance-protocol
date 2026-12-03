# SPDX-License-Identifier: GPL-3.0-or-later
"""Chain, collection, trust policy, safe opening and the signed examples.

The valid examples in ``spec/examples/`` are signed with throwaway keys whose
public halves are published next to them; the private keys do not exist.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from dpp import cli
from dpp.manifest import ArtifactOpenError, open_regular_file
from dpp.signing import get_backend
from dpp.signing.base import SigningError, Unverifiable

EXAMPLES = Path(__file__).resolve().parents[2] / "spec" / "examples"
EXAMPLE_FPR = "f47bdd093205d3250f2786a25a9770df9d617667"


@pytest.fixture
def example_keyring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "keyring"
    home.mkdir(mode=0o700)
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--import", str(EXAMPLES / "example-key.pub.asc")],
        check=True, capture_output=True,
    )
    monkeypatch.setenv("DPP_GNUPGHOME", str(home))
    return home


@pytest.fixture
def work(tmp_path: Path) -> Path:
    """A writable copy of the examples."""
    dest = tmp_path / "examples"
    shutil.copytree(EXAMPLES, dest)
    return dest


def run(*argv: str) -> int:
    return cli.main(list(argv))


# --- the published examples verify (acceptance criterion) -------------------

def test_signed_examples_verify(example_keyring: Path, work: Path):
    assert run("verify", str(work / "server-side-manifest.json")) == 0
    assert run(
        "verify", str(work / "server-side-manifest-rev4.json"),
        "--recursive", "--predecessor", str(work / "server-side-manifest.json"),
    ) == 0
    assert run(
        "verify", str(work / "collection-manifest.json"),
        "--response", f"Kadaster={work / 'responses' / 'parcel.json'}",
        "--server-manifest", f"Kadaster={work / 'server-side-manifest.json'}",
    ) == 0


def test_signer_is_reported(example_keyring: Path, work: Path, capsys):
    assert run("report", str(work / "server-side-manifest.json")) == 0
    report = json.loads(capsys.readouterr().out)
    signer = next(c["signer"] for c in report["checks"] if "signer" in c)
    assert signer["key_id"] == EXAMPLE_FPR and signer["backend"] == "gpg"
    assert signer["signed_by"].startswith("Sander Boer")


def test_without_the_public_key_the_signature_is_unverifiable(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    empty = tmp_path / "empty"
    empty.mkdir(mode=0o700)
    monkeypatch.setenv("DPP_GNUPGHOME", str(empty))
    assert run("verify", str(work / "server-side-manifest.json")) == 3


# --- chain -------------------------------------------------------------------

def test_chain_needs_the_predecessor(example_keyring: Path, work: Path):
    rev4 = str(work / "server-side-manifest-rev4.json")
    assert run("verify", rev4, "--recursive") == 3  # predecessor not supplied
    assert run("verify", rev4) == 0  # chain not requested: not performed


def test_tampered_predecessor_fails(example_keyring: Path, work: Path):
    rev3 = work / "server-side-manifest.json"
    data = json.loads(rev3.read_text(encoding="utf-8"))
    data["description"] = "changed after signing"
    tampered = work / "tampered.json"
    tampered.write_text(json.dumps(data), encoding="utf-8")
    assert run(
        "verify", str(work / "server-side-manifest-rev4.json"),
        "--recursive", "--predecessor", str(tampered),
    ) == 1


def test_a_collection_manifest_cannot_be_a_predecessor(example_keyring: Path, work: Path):
    rev4 = work / "server-side-manifest-rev4.json"
    data = json.loads(rev4.read_text(encoding="utf-8"))
    collection = json.loads((work / "collection-manifest.json").read_text(encoding="utf-8"))
    data["supersedes"] = collection["manifest_id"]
    broken = work / "broken.json"
    broken.write_text(json.dumps(data), encoding="utf-8")
    assert run(
        "verify", str(broken), "--recursive",
        "--predecessor", str(work / "collection-manifest.json"),
    ) == 1


# --- collection --------------------------------------------------------------

def test_collection_without_bodies_is_incomplete(example_keyring: Path, work: Path):
    assert run("verify", str(work / "collection-manifest.json")) == 3


def test_collection_with_modified_body_fails(example_keyring: Path, work: Path):
    body = work / "responses" / "parcel.json"
    body.write_bytes(body.read_bytes() + b"x")
    assert run(
        "verify", str(work / "collection-manifest.json"), "--response", f"Kadaster={body}"
    ) == 1


def test_collection_with_wrong_server_manifest_fails(example_keyring: Path, work: Path):
    assert run(
        "verify", str(work / "collection-manifest.json"),
        "--server-manifest", f"Kadaster={work / 'server-side-manifest-rev4.json'}",
    ) == 1


def test_unknown_source_name_fails(example_keyring: Path, work: Path):
    assert run(
        "verify", str(work / "collection-manifest.json"),
        "--response", f"Nobody={work / 'responses' / 'parcel.json'}",
    ) == 1


def test_duplicate_source_names_fail_under_case_folding():
    manifest = {
        "sources": [
            {
                "name": "Data",
                "url": "https://example.org/a",
                "fetch_time": "2026-06-23T10:00:00Z",
                "response_hash": "sha256:" + "0" * 64,
            },
            {
                "name": "data",
                "url": "https://example.org/b",
                "fetch_time": "2026-06-23T10:00:01Z",
                "response_hash": "sha256:" + "0" * 64,
            },
        ]
    }
    results = cli._check_sources(manifest, cli.Options(root=Path("/")))
    assert any(
        result["check"] == "sources: unique names" and result["ok"] is False
        for result in results
    )


def test_name_path_argument_needs_both_parts():
    with pytest.raises(SystemExit):
        run("verify", "x.json", "--response", "no-equals-sign")


# --- trust policy ------------------------------------------------------------

def test_trust_policy(example_keyring: Path, work: Path):
    manifest = str(work / "server-side-manifest.json")
    assert run("verify", manifest, "--trust-key", EXAMPLE_FPR.upper()) == 0
    assert run("verify", manifest, "--trust-key", "0" * 40) == 1
    assert run("verify", manifest, "--trust-identity", "someone@example.org") == 1


def test_trust_policy_does_not_apply_to_other_signers_in_the_chain(
    example_keyring: Path, work: Path
):
    # rev4 is signed by a different (pkcs7) signer than its predecessor.
    rev4 = json.loads((work / "server-side-manifest-rev4.json").read_text(encoding="utf-8"))
    key_id = rev4["signature"]["key_id"]
    assert run(
        "verify", str(work / "server-side-manifest-rev4.json"),
        "--recursive", "--predecessor", str(work / "server-side-manifest.json"),
        "--trust-key", key_id,
    ) == 0


# --- sign --------------------------------------------------------------------

def test_sign_requires_signed_by(tmp_path: Path, capsys):
    out = tmp_path / "manifest.json"
    assert run("init", "-o", str(out)) == 0
    assert run("sign", "-o", str(out), "--backend", "gpg") == 1
    assert "signed_by is required" in capsys.readouterr().err


def test_sign_never_writes_an_invalid_manifest(
    example_keyring: Path, tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch
):
    home = tmp_path / "signing-home"
    home.mkdir(mode=0o700)
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback",
         "--passphrase", "", "--quick-generate-key", "T <t@example.org>", "ed25519", "sign", "1y"],
        check=True, capture_output=True,
    )
    monkeypatch.setenv("DPP_GNUPGHOME", str(home))
    out = tmp_path / "manifest.json"
    assert run("init", "-o", str(out)) == 0  # no artifacts: not schema-valid once signed
    before = out.read_text(encoding="utf-8")
    assert run("sign", "-o", str(out), "--backend", "gpg", "--signed-by", "T") == 1
    assert "not schema-valid" in capsys.readouterr().err
    assert out.read_text(encoding="utf-8") == before


# --- Sigstore stays experimental ----------------------------------------------

def test_sigstore_is_disabled_unless_switched_on(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("DPP_EXPERIMENTAL_SIGSTORE", raising=False)
    with pytest.raises(Unverifiable, match="experimental"):
        get_backend("sigstore")
    monkeypatch.setenv("DPP_EXPERIMENTAL_SIGSTORE", "0")
    with pytest.raises(Unverifiable):
        get_backend("sigstore")
    monkeypatch.setenv("DPP_EXPERIMENTAL_SIGSTORE", "1")
    assert get_backend("sigstore").name == "sigstore"


def test_a_sigstore_signed_manifest_is_unverifiable_by_default(
    work: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.delenv("DPP_EXPERIMENTAL_SIGSTORE", raising=False)
    path = work / "server-side-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["signature"] = {"backend": "sigstore", "key_id": "a@example.org|https://issuer.example", "value": "{}"}
    path.write_text(json.dumps(data), encoding="utf-8")
    assert run("verify", str(path)) == 3


# --- digest policy -----------------------------------------------------------

def test_sha1_gpg_signature_fails_with_the_reason(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    import base64

    from dpp import manifest as mf
    from dpp.manifest import recompute_id

    home = tmp_path / "signing-home"
    home.mkdir(mode=0o700)
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback",
         "--passphrase", "", "--quick-generate-key", "T <t@example.org>", "ed25519", "sign", "1y"],
        check=True, capture_output=True,
    )
    monkeypatch.setenv("DPP_GNUPGHOME", str(home))
    root = tmp_path / "delivery"
    root.mkdir()
    (root / "data.txt").write_text("hello", encoding="utf-8")
    out = root / "manifest.json"
    assert run("init", "-o", str(out)) == 0
    monkeypatch.chdir(root)
    assert run("add", "data.txt", "-o", str(out)) == 0
    manifest = json.loads(out.read_text(encoding="utf-8"))
    manifest["signed_by"] = "T"
    raw = subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback",
         "--passphrase", "", "--local-user", "T", "--digest-algo", "SHA1",
         "--detach-sign", "--armor"],
        input=mf.canonical_bytes(manifest), check=True, capture_output=True,
    ).stdout
    out_fp = subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--list-keys", "--with-colons"],
        check=True, capture_output=True, text=True,
    ).stdout
    fingerprint = next(
        line.split(":")[9] for line in out_fp.splitlines() if line.startswith("fpr")
    ).lower()
    manifest["signature"] = {
        "backend": "gpg",
        "key_id": fingerprint,
        "value": base64.b64encode(raw).decode("ascii"),
    }
    out.write_text(json.dumps(recompute_id(manifest), indent=2), encoding="utf-8")
    assert run("verify", str(out)) == 1
    assert "weaker than SHA-256" in capsys.readouterr().out


# --- chaining ------------------------------------------------------------------

def _signed_delivery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Manifest with a valid gpg signature; returns (root, manifest path)."""
    from dpp import manifest as mf
    from dpp.manifest import recompute_id

    home = tmp_path / "signing-home"
    home.mkdir(mode=0o700)
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback",
         "--passphrase", "", "--quick-generate-key", "T <t@example.org>", "ed25519", "sign", "1y"],
        check=True, capture_output=True,
    )
    monkeypatch.setenv("DPP_GNUPGHOME", str(home))
    root = tmp_path / "delivery"
    root.mkdir()
    (root / "data.txt").write_text("hello", encoding="utf-8")
    out = root / "manifest.json"
    assert run("init", "-o", str(out)) == 0
    monkeypatch.chdir(root)
    assert run("add", "data.txt", "-o", str(out)) == 0
    manifest = json.loads(out.read_text(encoding="utf-8"))
    manifest["signed_by"] = "T"
    manifest = recompute_id(manifest)
    signed = get_backend("gpg").sign(mf.canonical_bytes(manifest))
    manifest["signature"] = {
        "backend": "gpg",
        "key_id": signed.key_id,
        "value": signed.value,
    }
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return root, out


def test_cyclic_chain_fails_with_the_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # A self-loop on the stated id. Recomputing the id or re-signing
    # would dissolve the loop (both cover supersedes), so the manifest
    # keeps its id and signature: the manifest_id and signature checks
    # fail too, and the chain check names the cycle. That is the point:
    # a hash cycle can never be valid, so the detector only ever sees
    # stated-id loops like this one.
    _, out = _signed_delivery(tmp_path, monkeypatch)
    manifest = json.loads(out.read_text(encoding="utf-8"))
    manifest["supersedes"] = manifest["manifest_id"]
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    assert run("verify", str(out), "--recursive") == 1


def test_cyclic_chain_reports_the_cycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from dpp import cli as cli_module

    _, out = _signed_delivery(tmp_path, monkeypatch)
    manifest = json.loads(out.read_text(encoding="utf-8"))
    manifest["supersedes"] = manifest["manifest_id"]
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    import io
    from contextlib import redirect_stdout

    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli_module.main(["report", str(out), "--recursive"])
    report = json.loads(buf.getvalue())
    assert code == 1
    cycles = [c for c in report["checks"] if c.get("detail") == "cycle in supersedes chain"]
    assert len(cycles) == 1 and cycles[0]["ok"] is False


# --- expired keys ------------------------------------------------------------

def test_expired_gpg_key_fails_with_the_reason(tmp_path: Path):
    home = tmp_path / "short-lived"
    home.mkdir(mode=0o700)
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback",
         "--passphrase", "", "--quick-generate-key", "Short <s@example.org>",
         "ed25519", "sign", "seconds=2"],
        check=True, capture_output=True,
    )
    backend = get_backend("gpg", gnupg_home=str(home))
    signature = backend.sign(b"payload")
    assert backend.verify(b"payload", signature) is True
    time.sleep(3)
    with pytest.raises(SigningError, match="expired"):
        backend.verify(b"payload", signature)


# --- safe opening --------------------------------------------------------------

def test_open_regular_file_refuses_symlinks_everywhere(tmp_path: Path):
    root = tmp_path / "root"
    (root / "dir").mkdir(parents=True)
    (root / "dir" / "file.txt").write_text("x", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    (root / "link-file").symlink_to(root / "dir" / "file.txt")  # inside the root
    (root / "link-dir").symlink_to(outside, target_is_directory=True)
    (root / "dir" / "up").symlink_to(outside / "secret.txt")

    with open_regular_file(root, "dir/file.txt") as handle:
        assert handle.read() == b"x"
    for rel, reason in [
        ("link-file", "symbolic link"),
        ("link-dir/secret.txt", "symbolic link"),
        ("dir/up", "symbolic link"),
        ("dir/missing", "missing"),
        ("dir/file.txt/below", "not a directory"),
        ("../outside/secret.txt", "invalid path"),
        ("/etc/passwd", "invalid path"),
        ("dir//file.txt", "invalid path"),
        ("dir/./file.txt", "invalid path"),
    ]:
        with pytest.raises(ArtifactOpenError, match=reason):
            open_regular_file(root, rel)


def test_open_regular_file_refuses_fifos_without_blocking(tmp_path: Path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ArtifactOpenError, match="not a regular file"):
        open_regular_file(tmp_path, "pipe")
