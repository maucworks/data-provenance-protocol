"""CLI end-to-end tests: init -> add -> verify roundtrip on real files."""

import json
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

    # add required signing fields (as `dpp sign` will) and recompute the
    # derived manifest_id; now it must verify
    manifest = json.loads(out.read_text(encoding="utf-8"))
    manifest["signed_by"] = "Sander Boer <sanderboer@mauc.nl>"
    manifest["signature"] = {
        "backend": "gpg",
        "key_id": "F" * 40,
        "value": "LS0tLS1CRUdJTiBQR1AgU0lHTkFUVVJFLS0tLS0K",
    }
    manifest = recompute_id(manifest)
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    assert run(["verify", str(out), "--root", str(delivery)]) == 0


def test_verify_detects_tampered_file(delivery: Path):
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "-o", str(out)]) == 0
    manifest = json.loads(out.read_text(encoding="utf-8"))
    manifest["signed_by"] = "S"
    manifest["signature"] = {"backend": "gpg", "key_id": "K", "value": "V"}
    manifest = recompute_id(manifest)
    out.write_text(json.dumps(manifest), encoding="utf-8")

    (delivery / "model.ifc").write_text("tampered!", encoding="utf-8")
    assert run(["verify", str(out), "--root", str(delivery)]) == 1


def test_report_is_json(delivery: Path, capsys):
    out = delivery / "manifest.json"
    assert run(["init", "-o", str(out)]) == 0
    assert run(["add", "model.ifc", "-o", str(out)]) == 0
    capsys.readouterr()  # discard init/add stdout
    assert run(["report", str(out), "--root", str(delivery)]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False  # unsigned manifest fails schema