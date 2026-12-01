# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI end-to-end tests: init -> add -> sign -> verify roundtrip."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dpp import cli
from dpp.manifest import hash_file, recompute_id


@pytest.fixture
def delivery(tmp_path: Path):
    files = {
        "model.ifc": "ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nEND-ISO-10303-21;\n",
        "meta/project.json": '{"project": "KANTOOR-2026-01", "revision": 3}\n',
    }
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return tmp_path


def run(args):
    return cli.main(args)


def test_init_creates_skeleton(tmp_path: Path):
    out = tmp_path / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    manifest = json.loads(out.read_text(encoding="utf-8"))
    assert manifest["schema"] == "dpp/1.0"
    assert manifest["artifacts"] == []
    assert manifest["manifest_id"].startswith("urn:sha256:")


def test_init_refuses_overwrite(tmp_path: Path):
    out = tmp_path / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["init", "-o", str(out)]) == 1


def test_add_hashes_files(delivery: Path):
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "meta/project.json", "-o", str(out)]) == 0

    manifest = json.loads(out.read_text(encoding="utf-8"))
    paths = {a["path"] for a in manifest["artifacts"]}
    assert paths == {"model.ifc", "meta/project.json"}
    for artifact in manifest["artifacts"]:
        assert artifact["hash"].startswith("sha256:")
        assert artifact["size"] > 0


def test_add_artifact_hash_matches_file(delivery: Path):
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "-o", str(out)]) == 0
    manifest = json.loads(out.read_text(encoding="utf-8"))
    artifact = manifest["artifacts"][0]
    assert artifact["hash"] == hash_file(delivery / "model.ifc")


def test_verify_roundtrip_ok(delivery: Path):
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "meta/project.json", "-o", str(out)]) == 0

    # unsigned manifest: schema validation must fail (no signature/signed_by)
    code = run(["verify", str(out), "--root", str(delivery)])
    assert code == 1


def test_verify_rejects_forged_signature(delivery: Path, gpg_home: str, monkeypatch):
    """A structurally valid manifest with a bogus signature must fail."""
    out = delivery / "manifest.json"
    monkeypatch.setenv("DPP_GNUPGHOME", gpg_home)
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "-o", str(out)]) == 0
    manifest = json.loads(out.read_text(encoding="utf-8"))
    manifest["signed_by"] = "S"
    manifest["signature"] = {"backend": "gpg", "key_id": "K", "value": "V"}
    manifest = recompute_id(manifest)
    out.write_text(json.dumps(manifest), encoding="utf-8")
    assert run(["verify", str(out), "--root", str(delivery)]) == 1


def test_report_is_json(delivery: Path, capsys):
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "-o", str(out)]) == 0
    capsys.readouterr()  # discard init/add stdout
    assert run(["report", str(out), "--root", str(delivery)]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False  # unsigned manifest fails schema


@pytest.fixture
def gpg_home(tmp_path: Path) -> str:
    """Passphrase-less GPG keyring for CLI signing tests."""
    home = tmp_path / "gnupghome"
    home.mkdir(mode=0o700)
    subprocess.run(
        [
            "gpg", "--batch", "--homedir", str(home),
            "--pinentry-mode", "loopback", "--passphrase", "",
            "--quick-generate-key", "CLI Test <cli@mauc.nl>", "rsa2048", "sign", "1y",
        ],
        check=True,
        capture_output=True,
    )
    return str(home)


@pytest.fixture
def pkcs7_cert(tmp_path: Path) -> tuple[str, str]:
    """Self-signed cert + key PEM for CLI signing tests."""
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "365", "-nodes", "-subj", "/CN=DPP CLI Test",
        ],
        check=True, capture_output=True,
    )
    return str(cert), str(key)


def test_sign_verify_roundtrip(delivery: Path, gpg_home: str, monkeypatch):
    out = delivery / "manifest.json"
    monkeypatch.setenv("DPP_GNUPGHOME", gpg_home)
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "meta/project.json", "-o", str(out)]) == 0
    assert run(
        ["sign", "-o", str(out), "--backend", "gpg", "--signed-by", "Sander Boer <sanderboer@mauc.nl>"]
    ) == 0
    assert run(["verify", str(out), "--root", str(delivery)]) == 0

    manifest = json.loads(out.read_text(encoding="utf-8"))
    assert manifest["signed_by"] == "Sander Boer <sanderboer@mauc.nl>"
    assert manifest["signature"]["backend"] == "gpg"
    assert manifest["signature"]["key_id"]
    assert manifest["signature"]["value"]


def test_sign_then_tamper_fails(delivery: Path, gpg_home: str, monkeypatch):
    out = delivery / "manifest.json"
    monkeypatch.setenv("DPP_GNUPGHOME", gpg_home)
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "-o", str(out)]) == 0
    assert run(["sign", "-o", str(out), "--backend", "gpg", "--signed-by", "T <t@example.org>"]) == 0

    (delivery / "model.ifc").write_text("tampered!", encoding="utf-8")
    assert run(["verify", str(out), "--root", str(delivery)]) == 1


def test_pkcs7_sign_verify_roundtrip(delivery: Path, pkcs7_cert: tuple[str, str]):
    cert, key = pkcs7_cert
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "meta/project.json", "-o", str(out)]) == 0
    assert run([
        "sign", "-o", str(out), "--backend", "pkcs7",
        "--cert", cert, "--privkey", key,
        "--signed-by", "Sander Boer <sanderboer@mauc.nl>",
    ]) == 0
    assert run(["verify", str(out), "--root", str(delivery)]) == 0

    manifest = json.loads(out.read_text(encoding="utf-8"))
    assert manifest["signed_by"] == "Sander Boer <sanderboer@mauc.nl>"
    assert manifest["signature"]["backend"] == "pkcs7"
    assert manifest["signature"]["key_id"]
    assert manifest["signature"]["value"]


def test_pkcs7_sign_then_tamper_fails(delivery: Path, pkcs7_cert: tuple[str, str]):
    cert, key = pkcs7_cert
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "-o", str(out)]) == 0
    assert run([
        "sign", "-o", str(out), "--backend", "pkcs7",
        "--cert", cert, "--privkey", key, "--signed-by", "T <t@example.org>",
    ]) == 0

    (delivery / "model.ifc").write_text("tampered!", encoding="utf-8")
    assert run(["verify", str(out), "--root", str(delivery)]) == 1

def test_verify_rejects_duplicate_keys(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text('{"schema": "dpp/1.0", "schema": "dpp/1.0"}', encoding="utf-8")
    assert cli.main(["verify", str(path)]) == 1


def test_verify_rejects_path_escape_and_size_mismatch(tmp_path):
    root = tmp_path / "delivery"
    root.mkdir()
    (root / "a.txt").write_text("abc", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("secret", encoding="utf-8")
    manifest = {
        "schema": "dpp/1.0",
        "created": "2026-09-01T10:00:00Z",
        "artifacts": [{"path": "a.txt", "hash": hash_file(root / "a.txt"), "size": 99}],
        "supersedes": None,
        "signed_by": "t",
    }
    results = cli._check_artifacts(manifest, root)
    assert results[0]["ok"] is False and "size" in results[0]["detail"]

    (root / "link.txt").symlink_to(tmp_path / "outside.txt")
    manifest["artifacts"] = [
        {"path": "link.txt", "hash": hash_file(tmp_path / "outside.txt")}
    ]
    results = cli._check_artifacts(manifest, root)
    assert results[0]["ok"] is False and "symbolic link" in results[0]["detail"]


def test_validate_rejects_impossible_timestamp():
    import jsonschema

    from dpp.manifest import read_manifest, validate

    spec = Path(__file__).resolve().parents[2] / "spec" / "examples"
    manifest = read_manifest(spec / "server-side-manifest.json")
    validate(manifest)
    manifest["created"] = "2026-13-45T10:00:00Z"
    with pytest.raises(jsonschema.ValidationError):
        validate(manifest)


def _write(tmp_path, doc):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _base_manifest():
    from dpp.manifest import read_manifest

    spec = Path(__file__).resolve().parents[2] / "spec" / "examples"
    return read_manifest(spec / "server-side-manifest.json")


def test_verify_unsafe_integer_fails_without_crash(tmp_path):
    doc = _base_manifest()
    doc["metadata"]["huge"] = 2**60
    assert cli.main(["verify", str(_write(tmp_path, doc))]) == 1


def test_verify_lone_surrogate_fails_without_crash(tmp_path):
    doc = _base_manifest()
    doc["description"] = "bad \ud800 text"
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(doc, ensure_ascii=True), encoding="utf-8")
    assert cli.main(["verify", str(path)]) == 1


def test_verify_unknown_schema_fails_without_crash(tmp_path):
    doc = _base_manifest()
    doc["schema"] = "dpp/9.9"
    assert cli.main(["verify", str(_write(tmp_path, doc))]) == 1


def test_collection_manifest_is_incomplete_not_a_crash(tmp_path, capsys):
    from dpp.manifest import read_manifest

    spec = Path(__file__).resolve().parents[2] / "spec" / "examples"
    doc = read_manifest(spec / "collection-manifest.json")
    path = _write(tmp_path, doc)
    cli.main(["report", str(path)])
    report = json.loads(capsys.readouterr().out)
    sources = [c for c in report["checks"] if c["check"].startswith(("source ", "server manifest"))]
    assert sources and all(c.get("unverifiable") for c in sources)
    assert not any(c["check"].startswith("artifact") for c in report["checks"])


def test_outcome_rules():
    ok = {"check": "a", "ok": True}
    bad = {"check": "b", "ok": False}
    na = {"check": "c", "ok": False, "unverifiable": True}
    assert cli._outcome([ok]) == "verified"
    assert cli._outcome([ok, na]) == "incomplete"
    assert cli._outcome([ok, na, bad]) == "failed"
    assert cli.EXIT_CODES == {"verified": 0, "failed": 1, "incomplete": 3}


def _manifest_for(paths_and_hashes):
    return {
        "schema": "dpp/1.0",
        "created": "2026-09-01T10:00:00Z",
        "artifacts": [{"path": p, "hash": h} for p, h in paths_and_hashes],
        "supersedes": None,
        "signed_by": "t",
    }


def test_artifact_path_rules_beyond_the_schema(tmp_path):
    import unicodedata

    h = "sha256:" + "0" * 64
    nfd = unicodedata.normalize("NFD", "é.txt")
    cases = {
        "not NFC": [nfd],
        "collides": ["a.txt", "A.TXT"],
        "duplicate": ["a.txt", "a.txt"],
        "path longer": ["x" * 1025],
        "segment longer": ["d/" + "x" * 256],
    }
    for label, paths in cases.items():
        results = cli._check_artifacts(_manifest_for([(p, h) for p in paths]), tmp_path)
        assert any(r["ok"] is False for r in results), label
    results = cli._check_artifacts(_manifest_for([("a.txt", h), ("A.TXT", h)]), tmp_path)
    assert all("collides" in r["detail"] or "duplicate" in r["detail"] for r in results)


def test_paths_are_vetted_before_any_file_is_read(tmp_path):
    (tmp_path / "good.txt").write_text("x", encoding="utf-8")
    h = hash_file(tmp_path / "good.txt")
    results = cli._check_artifacts(
        _manifest_for([("good.txt", h), ("a.txt", h), ("A.txt", h)]), tmp_path
    )
    by_name = {r["check"]: r for r in results}
    assert by_name["artifact A.txt"]["ok"] is False
    assert "collides" in by_name["artifact A.txt"]["detail"]


def test_size_is_counted_from_bytes_read_and_bounded(tmp_path):
    from dpp.manifest import hash_counted

    big = tmp_path / "big.bin"
    big.write_bytes(b"a" * 100_000)
    _, count, truncated = hash_counted(big, "sha256", limit=10)
    assert truncated is True and count == 11  # stops one byte past the declared size
    _, count, truncated = hash_counted(big, "sha256", limit=100_000)
    assert truncated is False and count == 100_000
    manifest = _manifest_for([("big.bin", hash_file(big))])
    manifest["artifacts"][0]["size"] = 10
    results = cli._check_artifacts(manifest, tmp_path)
    assert "more than 10" in results[0]["detail"]


def test_devices_are_not_read(tmp_path):
    link = tmp_path / "zero"
    link.symlink_to("/dev/zero")
    results = cli._check_artifacts(_manifest_for([("zero", "sha256:" + "0" * 64)]), tmp_path)
    assert results[0]["ok"] is False


def test_default_timestamp_has_no_fraction():
    import re

    from dpp.manifest import new_manifest

    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", new_manifest()["created"])
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", cli._now())
