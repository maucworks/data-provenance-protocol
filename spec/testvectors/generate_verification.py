#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Build spec/testvectors/verification-v1.json.

End-to-end verification vectors: a manifest, the file set that goes
with it, the caller inputs (trust, collection responses) and the
expected checks for the CLI and the web demo, per implementation
(WP-02). Runners compare (check id, outcome) pairs in order; detail
strings are deliberately not compared.

Determinism: hashes (hashlib) and manifest ids (minimal JCS below,
stdlib only, ASCII manifests) are computed, never copied. The minimal
JCS handles exactly what these manifests contain (objects, arrays,
strings, integers, booleans, null); floats never appear. The runners
cross-check it: if it disagreed with an implementation, every
manifest_id check would fail.

Signatures: filled by --gpg-home/--gpg-key and --pkcs7-cert/--pkcs7-key
(raw gpg/openssl over the canonical bytes, not the dpp backend, so the
vectors do not depend on the code they test). The static vector keys'
public halves live in spec/testvectors/keys/; their secrets are
throwaway and destroyed after the one-off signing. Regenerating with
fresh throwaway keys gives different signatures but identical
expectations (expectations never contain key material).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = HERE.parent

CREATED = "2026-01-15T10:00:00Z"
FETCHED = "2026-01-15T09:00:00Z"
SIGNED_BY = "DPP Vectors"
TOOL = "dpp-vectors"
SESSION = "vec-001"


def jcs(value: object) -> str:
    """Minimal JCS for ASCII-only documents (see module docstring)."""
    if isinstance(value, dict):
        items = ",".join(
            f"{jcs(str(k))}:{jcs(value[k])}" for k in sorted(value.keys())
        )
        return "{" + items + "}"
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, str):
        try:
            value.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("verification vectors must be ASCII-only")
        return json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if value is None:
        return "null"
    raise ValueError(f"unsupported value in vector manifest: {value!r}")


def manifest_id(manifest: dict) -> str:
    doc = {k: v for k, v in manifest.items() if k not in ("signature", "manifest_id")}
    return "urn:sha256:" + hashlib.sha256(jcs(doc).encode("ascii")).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


FILES: dict[str, bytes] = {
    "hello.txt": b"Hello, DPP!\n",
    "data/records.csv": b"id,value\n1,alpha\n2,beta\n",
    "notes.txt": b"Not referenced by any manifest.\n",
    "Readme.txt": b"first spelling\n",
    "readme.txt": b"second spelling\n",
    "kadaster.json": b'{"parcels": ["AMS01-A-1234"]}\n',
    "pdok.json": b'{"tiles": ["25gn1"]}\n',
    "tampered.json": b'{"parcels": ["TAMPERED"]}\n',
}


def server_manifest(artifacts: list[dict]) -> dict:
    return {
        "schema": "dpp/1.0",
        "created": CREATED,
        "artifacts": artifacts,
        "signed_by": SIGNED_BY,
    }


def collection_manifest(sources: list[dict]) -> dict:
    return {
        "schema": "dpp-collection/1.0",
        "created": CREATED,
        "tool": TOOL,
        "session_id": SESSION,
        "sources": sources,
        "signed_by": SIGNED_BY,
    }


def artifact(path: str, algo: str = "sha256", size_wrong: bool = False) -> dict:
    data = FILES[path]
    digest = sha256_hex(data) if algo == "sha256" else sha512_hex(data)
    size = len(data) + (1 if size_wrong else 0)
    return {"path": path, "hash": f"{algo}:{digest}", "size": size}


def source(name: str, body: str, with_size: bool = True) -> dict:
    data = FILES[body]
    entry: dict = {
        "name": name,
        "url": f"https://api.kadaster.nl/v1/percelen/{name}",
        "fetch_time": FETCHED,
        "response_hash": f"sha256:{sha256_hex(data)}",
    }
    if with_size:
        entry["response_size"] = len(data)
    return entry


def sign_gpg(gpg_home: str, keyid: str, canonical: bytes) -> dict:
    out = subprocess.run(
        ["gpg", "--batch", "--homedir", gpg_home, "--pinentry-mode", "loopback",
         "--passphrase", "", "--local-user", keyid,
         "--detach-sign", "--armor"],
        input=canonical, check=True, capture_output=True,
    ).stdout
    fp = subprocess.run(
        ["gpg", "--batch", "--homedir", gpg_home, "--list-keys", "--with-colons"],
        check=True, capture_output=True, text=True,
    ).stdout
    fingerprint = next(
        line.split(":")[9] for line in fp.splitlines() if line.startswith("fpr")
    ).lower()
    return {
        "backend": "gpg",
        "key_id": fingerprint,
        "value": base64.b64encode(out).decode("ascii"),
    }


def sign_pkcs7(cert: str, key: str, canonical: bytes, tmp: Path) -> dict:
    data_file = tmp / "canonical.bin"
    sig_file = tmp / "sig.der"
    data_file.write_bytes(canonical)
    subprocess.run(
        ["openssl", "cms", "-sign", "-binary", "-in", str(data_file),
         "-signer", cert, "-inkey", key,
         "-outform", "DER", "-out", str(sig_file)],
        check=True, capture_output=True,
    )
    raw = sig_file.read_bytes()
    der = subprocess.run(
        ["openssl", "x509", "-in", cert, "-outform", "DER"],
        check=True, capture_output=True,
    ).stdout
    return {
        "backend": "pkcs7",
        "key_id": hashlib.sha256(der).hexdigest(),
        "value": base64.b64encode(raw).decode("ascii"),
    }


def finalize(manifest: dict, signer: dict | None) -> dict:
    manifest["manifest_id"] = manifest_id(manifest)
    if signer is not None:
        manifest["signature"] = signer
    return manifest


def cli_checks(names: list[str]) -> list[list[str]]:
    return [[name, "pass"] for name in names]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gpg-home", default="")
    parser.add_argument("--gpg-key", default="")
    parser.add_argument("--pkcs7-cert", default="")
    parser.add_argument("--pkcs7-key", default="")
    args = parser.parse_args()
    if not (args.gpg_home and args.gpg_key and args.pkcs7_cert and args.pkcs7_key):
        sys.exit("signing key material required: --gpg-home/--gpg-key and --pkcs7-cert/--pkcs7-key")

    tmp = Path("/tmp/opencode/vecsign")
    tmp.mkdir(parents=True, exist_ok=True)

    def gpg(manifest: dict) -> dict:
        canonical = jcs(
            {k: v for k, v in manifest.items() if k not in ("signature", "manifest_id")}
        ).encode("ascii")
        manifest["signature"] = sign_gpg(args.gpg_home, args.gpg_key, canonical)
        return manifest

    def pkcs7(manifest: dict) -> dict:
        canonical = jcs(
            {k: v for k, v in manifest.items() if k not in ("signature", "manifest_id")}
        ).encode("ascii")
        manifest["signature"] = sign_pkcs7(
            args.pkcs7_cert, args.pkcs7_key, canonical, tmp
        )
        return manifest

    vectors: list[dict] = []

    def add(vector: dict) -> None:
        web = vector["expect_web"]["checks"]
        has_chain = any(c[0] == "chain" for c in web)
        schema_ok = ["schema", "pass"] in web and ["manifest.parse", "pass"] in web
        is_server = vector["manifest"].get("schema") == "dpp/1.0"
        assert has_chain == (schema_ok and is_server), vector["id"]
        vectors.append(vector)

    # --- V1: one signed server manifest, four file sets ---------------------
    v1 = server_manifest([artifact("hello.txt"), artifact("data/records.csv")])
    v1 = finalize(v1, None)
    v1sig = gpg(dict(v1))
    v1checks_cli = ["schema", "manifest_id", "signature", "trusted signer",
                    "artifact:hello.txt", "artifact:data/records.csv"]
    v1checks_web = ["manifest.parse", "schema", "manifest_id", "signature",
                    "artifact:hello.txt", "artifact:data/records.csv", "chain"]
    trust = {"trust_keys": [v1sig["signature"]["key_id"]]}
    add({
        "id": "v1-valid",
        "description": "Signed server delivery; everything matches.",
        "manifest": v1sig,
        "files": {k: FILES[k].decode("ascii") for k in ("hello.txt", "data/records.csv")},
        "supply": ["hello.txt", "data/records.csv"],
        "inputs": trust,
        "expect_cli": {"outcome": "verified",
                       "checks": [[c, "pass"] for c in v1checks_cli]},
        "expect_web": {"outcome": "incomplete",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "pass"],
                                  ["artifact:data/records.csv", "pass"],
                                  ["chain", "not-requested"]]},
    })
    add({
        "id": "v1-tampered-file",
        "description": "Same manifest, one file byte changed.",
        "manifest": v1sig,
        "files": {**{k: FILES[k].decode("ascii") for k in ("hello.txt", "data/records.csv")},
                  "hello.txt": "Hello, DPP?\n"},
        "supply": ["hello.txt", "data/records.csv"],
        "inputs": trust,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["artifact:hello.txt", "fail"],
                                  ["artifact:data/records.csv", "pass"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "fail"],
                                  ["artifact:data/records.csv", "pass"],
                                  ["chain", "not-requested"]]},
    })
    add({
        "id": "v1-missing-file",
        "description": "Same manifest, one file not supplied.",
        "manifest": v1sig,
        "files": {k: FILES[k].decode("ascii") for k in ("hello.txt", "data/records.csv")},
        "supply": ["hello.txt"],
        "inputs": trust,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["artifact:hello.txt", "pass"],
                                  ["artifact:data/records.csv", "fail"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "pass"],
                                  ["artifact:data/records.csv", "fail"],
                                  ["chain", "not-requested"]]},
    })
    add({
        "id": "v1-extra-file",
        "description": "Same manifest, one extra file supplied and ignored.",
        "manifest": v1sig,
        "files": {k: FILES[k].decode("ascii") for k in ("hello.txt", "data/records.csv", "notes.txt")},
        "supply": ["hello.txt", "data/records.csv", "notes.txt"],
        "inputs": trust,
        "expect_cli": {"outcome": "verified",
                       "checks": [[c, "pass"] for c in v1checks_cli]},
        "expect_web": {"outcome": "incomplete",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "pass"],
                                  ["artifact:data/records.csv", "pass"],
                                  ["chain", "not-requested"]]},
    })

    # --- V2: declared size is wrong, hash is right --------------------------
    v2 = server_manifest([artifact("hello.txt", size_wrong=True)])
    v2 = finalize(v2, None)
    v2sig = gpg(dict(v2))
    trust2 = {"trust_keys": [v2sig["signature"]["key_id"]]}
    add({
        "id": "v2-wrong-size",
        "description": "Manifest claims one byte more than the file has; the hash matches.",
        "manifest": v2sig,
        "files": {"hello.txt": FILES["hello.txt"].decode("ascii")},
        "supply": ["hello.txt"],
        "inputs": trust2,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["artifact:hello.txt", "fail"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "fail"],
                                  ["chain", "not-requested"]]},
    })

    # --- V3: sha512 artifact ------------------------------------------------
    v3 = server_manifest([artifact("hello.txt", algo="sha512")])
    v3 = finalize(v3, None)
    v3sig = gpg(dict(v3))
    trust3 = {"trust_keys": [v3sig["signature"]["key_id"]]}
    add({
        "id": "v3-sha512",
        "description": "SHA-512 artifact hash verifies.",
        "manifest": v3sig,
        "files": {"hello.txt": FILES["hello.txt"].decode("ascii")},
        "supply": ["hello.txt"],
        "inputs": trust3,
        "expect_cli": {"outcome": "verified",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["artifact:hello.txt", "pass"]]},
        "expect_web": {"outcome": "incomplete",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "pass"],
                                  ["chain", "not-requested"]]},
    })

    # --- V4: pkcs7-signed ----------------------------------------------------
    v4 = server_manifest([artifact("hello.txt")])
    v4 = finalize(v4, None)
    v4sig = pkcs7(dict(v4))
    trust4 = {"trust_keys": [v4sig["signature"]["key_id"]]}
    add({
        "id": "v4-pkcs7-valid",
        "description": "PKCS#7-signed delivery; everything matches.",
        "manifest": v4sig,
        "files": {"hello.txt": FILES["hello.txt"].decode("ascii")},
        "supply": ["hello.txt"],
        "inputs": trust4,
        "expect_cli": {"outcome": "verified",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["artifact:hello.txt", "pass"]]},
        "expect_web": {"outcome": "incomplete",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "pass"],
                                  ["chain", "not-requested"]]},
    })

    # --- V5: manifest_id flipped, signature still valid ----------------------
    v5 = json.loads(json.dumps(v1sig))
    v5["manifest_id"] = "urn:sha256:" + (
        ("0" if v5["manifest_id"][-1] != "0" else "1") + v5["manifest_id"][len("urn:sha256:") + 1:]
    )
    add({
        "id": "v5-manifest-id-mismatch",
        "description": "manifest_id does not match the canonical bytes; the signature still verifies.",
        "manifest": v5,
        "files": {k: FILES[k].decode("ascii") for k in ("hello.txt", "data/records.csv")},
        "supply": ["hello.txt", "data/records.csv"],
        "inputs": trust,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "fail"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["artifact:hello.txt", "pass"],
                                  ["artifact:data/records.csv", "pass"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "fail"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "pass"],
                                  ["artifact:data/records.csv", "pass"],
                                  ["chain", "not-requested"]]},
    })

    # --- V6: unknown schema ---------------------------------------------------
    v6 = server_manifest([artifact("hello.txt"), artifact("data/records.csv")])
    v6["schema"] = "dpp/9.9"
    v6 = finalize(v6, None)
    v6sig = gpg(dict(v6))
    trust6 = {"trust_keys": [v6sig["signature"]["key_id"]]}
    add({
        "id": "v6-unknown-schema",
        "description": "Unknown schema value; manifest_id recomputed over the unknown document.",
        "manifest": v6sig,
        "files": {k: FILES[k].decode("ascii") for k in ("hello.txt", "data/records.csv")},
        "supply": ["hello.txt", "data/records.csv"],
        "inputs": trust6,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "fail"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "fail"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"]]},
    })

    # --- V7: unsafe integer size ----------------------------------------------
    # The unsafe integer breaks manifest_id computation itself (fail
    # closed), so no signature check runs on either implementation.
    bad_artifact = artifact("hello.txt")
    bad_artifact["size"] = 2**53
    v7 = server_manifest([bad_artifact])
    v7 = finalize(v7, None)
    v7sig = gpg(dict(v7))
    trust7 = {"trust_keys": [v7sig["signature"]["key_id"]]}
    add({
        "id": "v7-unsafe-integer-size",
        "description": "Size 2^53 is outside the safe integer range.",
        "manifest": v7sig,
        "files": {"hello.txt": FILES["hello.txt"].decode("ascii")},
        "supply": ["hello.txt"],
        "inputs": trust7,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "fail"], ["manifest_id", "fail"]]},
        # The web strict parser rejects the unsafe integer before any
        # check runs; the CLI parses it and fails schema and manifest_id.
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "fail"]]},
    })

    # --- V8: path traversal ----------------------------------------------------
    trav_artifact = artifact("hello.txt")
    trav_artifact["path"] = "../escape.txt"
    trav_artifact["hash"] = f"sha256:{sha256_hex(b'x')}"
    v8 = server_manifest([trav_artifact])
    v8 = finalize(v8, None)
    v8sig = gpg(dict(v8))
    trust8 = {"trust_keys": [v8sig["signature"]["key_id"]]}
    add({
        "id": "v8-path-traversal",
        "description": "Artifact path escapes the delivery root.",
        "manifest": v8sig,
        "files": {"hello.txt": FILES["hello.txt"].decode("ascii")},
        "supply": ["hello.txt"],
        "inputs": trust8,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "fail"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "fail"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"]]},
    })

    # --- V9: colliding paths ----------------------------------------------------
    v9 = server_manifest([artifact("Readme.txt"), artifact("readme.txt")])
    v9 = finalize(v9, None)
    v9sig = gpg(dict(v9))
    trust9 = {"trust_keys": [v9sig["signature"]["key_id"]]}
    add({
        "id": "v9-path-collision",
        "description": "Two paths collide under case folding; both fail.",
        "manifest": v9sig,
        "files": {k: FILES[k].decode("ascii") for k in ("Readme.txt", "readme.txt")},
        "supply": ["Readme.txt", "readme.txt"],
        "inputs": trust9,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["artifact:Readme.txt", "fail"],
                                  ["artifact:readme.txt", "fail"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["artifact:Readme.txt", "fail"],
                                  ["artifact:readme.txt", "fail"],
                                  ["chain", "not-requested"]]},
    })

    # --- V10: duplicate collection names -----------------------------------------
    v10 = collection_manifest([source("Kadaster", "kadaster.json"),
                               source("kadaster", "kadaster.json")])
    v10 = finalize(v10, None)
    v10sig = gpg(dict(v10))
    trust10 = {"trust_keys": [v10sig["signature"]["key_id"]]}
    add({
        "id": "v10-duplicate-source-names",
        "description": "Two source names collide under the path case-folding rule.",
        "manifest": v10sig,
        "files": {"kadaster.json": FILES["kadaster.json"].decode("ascii")},
        "supply": ["kadaster.json"],
        "inputs": {**trust10, "responses": {"Kadaster": "kadaster.json"}},
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["sources: unique names", "fail"],
                                  ["--response Kadaster", "fail"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["source:Kadaster", "fail"],
                                  ["source:kadaster", "fail"]]},
    })

    # --- V11: invalid-path source name, body supplied ------------------------------
    v11 = collection_manifest([source("Kadaster:API", "kadaster.json")])
    v11["sources"][0]["url"] = "https://api.kadaster.nl/v1/percelen/api"
    v11 = finalize(v11, None)
    v11sig = gpg(dict(v11))
    trust11 = {"trust_keys": [v11sig["signature"]["key_id"]]}
    add({
        "id": "v11-invalid-path-source-name",
        "description": "The source name is not a valid relative path. The CLI caller identifies the body explicitly and checks it; the web demo cannot match it by name.",
        "manifest": v11sig,
        "files": {"Kadaster:API": FILES["kadaster.json"].decode("ascii")},
        "supply": ["Kadaster:API"],
        "inputs": {**trust11, "responses": {"Kadaster:API": "Kadaster:API"}},
        "expect_cli": {"outcome": "verified",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["source:Kadaster:API", "pass"]]},
        "expect_web": {"outcome": "incomplete",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["source:Kadaster:API", "unverifiable"]]},
    })

    # --- V12: valid collection ------------------------------------------------------
    v12 = collection_manifest([source("Kadaster", "kadaster.json"),
                               source("PDOK", "pdok.json")])
    v12 = finalize(v12, None)
    v12sig = gpg(dict(v12))
    trust12 = {"trust_keys": [v12sig["signature"]["key_id"]]}
    v12files = {"Kadaster": FILES["kadaster.json"].decode("ascii"),
                "PDOK": FILES["pdok.json"].decode("ascii")}
    add({
        "id": "v12-collection-valid",
        "description": "Signed collection; every supplied body matches.",
        "manifest": v12sig,
        "files": v12files,
        "supply": ["Kadaster", "PDOK"],
        "inputs": {**trust12, "responses": {"Kadaster": "Kadaster", "PDOK": "PDOK"}},
        "expect_cli": {"outcome": "verified",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["source:Kadaster", "pass"],
                                  ["source:PDOK", "pass"]]},
        "expect_web": {"outcome": "incomplete",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["source:Kadaster", "pass"],
                                  ["source:PDOK", "pass"]]},
    })

    # --- V13: tampered collection body --------------------------------------------------
    v13 = json.loads(json.dumps(v12sig))
    add({
        "id": "v13-collection-tampered-body",
        "description": "Same collection manifest, one response body changed.",
        "manifest": v13,
        "files": {**v12files, "Kadaster": FILES["tampered.json"].decode("ascii")},
        "supply": ["Kadaster", "PDOK"],
        "inputs": {**trust12, "responses": {"Kadaster": "Kadaster", "PDOK": "PDOK"}},
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["source:Kadaster", "fail"],
                                  ["source:PDOK", "pass"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["source:Kadaster", "fail"],
                                  ["source:PDOK", "pass"]]},
    })

    # --- V14: collection body not supplied ------------------------------------------------
    v14 = json.loads(json.dumps(v12sig))
    add({
        "id": "v14-collection-missing-body",
        "description": "Same collection manifest, one response body not supplied.",
        "manifest": v14,
        "files": v12files,
        "supply": ["Kadaster"],
        "inputs": {**trust12, "responses": {"Kadaster": "Kadaster"}},
        "expect_cli": {"outcome": "incomplete",
                       "checks": [["schema", "pass"], ["manifest_id", "pass"],
                                  ["signature", "pass"], ["trusted signer", "pass"],
                                  ["source:Kadaster", "pass"],
                                  ["source:PDOK", "unverifiable"]]},
        "expect_web": {"outcome": "incomplete",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "pass"], ["signature", "unverifiable"],
                                  ["source:Kadaster", "pass"],
                                  ["source:PDOK", "unverifiable"]]},
    })

    # --- V15: manifest altered after signing ------------------------------------------------
    v15 = json.loads(json.dumps(v1sig))
    v15["artifacts"][0]["hash"] = "sha256:" + "0" * 64
    add({
        "id": "v15-manifest-tampered",
        "description": "An artifact hash was changed after signing; manifest_id and signature both fail.",
        "manifest": v15,
        "files": {k: FILES[k].decode("ascii") for k in ("hello.txt", "data/records.csv")},
        "supply": ["hello.txt", "data/records.csv"],
        "inputs": trust,
        "expect_cli": {"outcome": "failed",
                       "checks": [["schema", "pass"], ["manifest_id", "fail"],
                                  ["signature", "fail"],
                                  ["artifact:hello.txt", "fail"],
                                  ["artifact:data/records.csv", "pass"]]},
        "expect_web": {"outcome": "failed",
                       "checks": [["manifest.parse", "pass"], ["schema", "pass"],
                                  ["manifest_id", "fail"], ["signature", "unverifiable"],
                                  ["artifact:hello.txt", "fail"],
                                  ["artifact:data/records.csv", "pass"],
                                  ["chain", "not-requested"]]},
    })

    keys = {
        "gpg": {"pubkey": "keys/vectors-gpg.pub.asc"},
        "pkcs7": {"cert": "keys/vectors-pkcs7.crt"},
    }
    (HERE / "keys").mkdir(parents=True, exist_ok=True)
    (HERE / "keys" / "vectors-gpg.pub.asc").write_bytes(
        subprocess.run(
            ["gpg", "--batch", "--homedir", args.gpg_home, "--armor",
             "--export", args.gpg_key],
            check=True, capture_output=True,
        ).stdout
    )
    (HERE / "keys" / "vectors-pkcs7.crt").write_bytes(
        Path(args.pkcs7_cert).read_bytes()
    )

    doc = {
        "$id": "https://maucworks.github.io/data-provenance-protocol/spec/testvectors/verification-v1.json",
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "DPP end-to-end verification vectors",
        "description": (
            "Each vector carries a manifest, the file set that goes with it, "
            "the caller inputs (trust, collection responses) and the expected "
            "checks per implementation. Runners compare (check id, outcome) "
            "pairs in order; detail strings are not compared. Generated by "
            "generate_verification.py; signatures are real (gpg, pkcs7)."
        ),
        "keys": keys,
        "vectors": vectors,
    }
    out = SPEC / "testvectors" / "verification-v1.json"
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"{out.relative_to(SPEC.parent)} ({len(vectors)} vectors)")


if __name__ == "__main__":
    main()
