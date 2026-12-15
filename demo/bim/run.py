#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""BIM two-party chain demo (WP-11 remainder).

Party A (configurator run) signs M1 over the generated delivery files.
Party B (design reviewer) signs M2, which supersedes M1 and adds a QA
report. The recipient verifies the whole chain recursively with both
signers trusted, then sees exactly which check fails after tampering.

Two modes:

- Self-contained (default): builds M1 itself from stand-in delivery
  files (``project.ifc`` + ``config.json``) with two throwaway GPG
  keys. Fully reproducible, no services needed. The IFC bytes stand
  in for configurator output; use --export-dir for a real export.
- Real export: ``run.py --export-dir <dir> --production-trust-key <FP>``
  takes a completed configurator export (``manifest.json`` + files)
  as M1 and only performs the party-B step with a throwaway key.

All keys generated here are demo-only throwaways in an isolated
GNUPGHOME (temp dir unless --keep). Never commit secret key material.
Requires the released CLI (``pip install data-provenance-protocol``)
and the ``gpg`` binary on PATH. Only stdlib otherwise; all ``dpp``
calls use argument lists, never a shell.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PARTY_A_NAME = "configurator-demo"
PARTY_A_MAIL = "configurator-demo@example.invalid"
PARTY_B_NAME = "design-reviewer-demo"
PARTY_B_MAIL = "design-reviewer-demo@example.invalid"

IFC_STANDIN = """ISO-10303-21;
HEADER;
FILE_DESCRIPTION(('ViewDefinition [CoordinationView]'),'2;1');
FILE_NAME('demo-house.ifc','2026-12-15T12:00:00Z',('configurator-demo'),(''),'ifckit 0.2.2','ifckit 0.2.2','');
FILE_SCHEMA(('IFC4'));
ENDSEC;
DATA;
#1=IFCPROJECT('0T7o1a3vH9AeB8xF5mK2pL',#2,'Demo house',$,$,$,$,(#3),#4);
#2=IFCOWNERHISTORY(#5,#6,$,.ADDED.,0,$,$,0);
#3=IFCGEOMETRICREPRESENTATIONCONTEXT($,'Model',3,1.0E-05,#7,#8);
#4=IFCUNITASSIGNMENT((#9,#10,#11));
ENDSEC;
END-ISO-10303-21;
"""

CONFIG_STANDIN = {
    "project": "demo-house",
    "authoring_tool": "ifckit 0.2.2",
    "params": {"width_m": 6.0, "depth_m": 9.0, "storeys": 2},
}


def log(section: str) -> None:
    print(f"\n### {section}")


def sh(cmd: list[str], **kwargs) -> subprocess.CompletedProcess[str]:  # type: ignore[type-arg]
    print(f"$ {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    if result.stdout.strip():
        print(result.stdout.strip())
    return result


def must(cmd: list[str], **kwargs) -> str:  # type: ignore[type-arg]
    result = sh(cmd, **kwargs)
    if result.returncode != 0:
        sys.exit(
            f"FAILED (exit {result.returncode}): {' '.join(cmd)}\n"
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
    return result.stdout


def gen_key(home: Path, name: str, mail: str) -> str:
    """Generate a throwaway sign-only key, return its fingerprint."""
    params = (
        "%no-protection\n"
        "Key-Type: eddsa\n"
        "Key-Curve: ed25519\n"
        "Key-Usage: sign\n"
        f"Name-Real: {name}\n"
        f"Name-Email: {mail}\n"
        "Expire-Date: 0\n"
    )
    env = dict(os.environ, GNUPGHOME=str(home))
    proc = subprocess.run(
        ["gpg", "--batch", "--pinentry-mode", "loopback", "--quick-generate-key",
         f"{name} <{mail}>", "ed25519", "sign", "never"],
        input=params,
        capture_output=True,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        # Fall back to parameter-file generation on older gpg layouts.
        must(["gpg", "--batch", "--pinentry-mode", "loopback",
              "--generate-key"], input=params, env=env)
    out = must(["gpg", "--batch", "--with-colons", "--list-keys", mail], env=env)
    for line in out.splitlines():
        if line.startswith("fpr:"):
            return line.split(":")[9]
    sys.exit(f"could not read fingerprint for {mail}")


def report_checks(delivery: Path, manifest: str, env: dict[str, str],
                  extra: list[str] | None = None) -> dict:
    cmd = ["dpp", "report", "--root", ".", manifest, *(extra or [])]
    result = sh(cmd, cwd=delivery, env=env)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        sys.exit(f"report did not print JSON:\n{result.stdout}\n{result.stderr}")


def expect(condition: bool, message: str) -> None:
    print(("PASS: " if condition else "FAIL: ") + message)
    if not condition:
        sys.exit(f"expectation failed: {message}")


def build_m1(delivery: Path, env: dict[str, str], fp_a: str) -> str:
    log("M1: party A (configurator run) delivers and signs")
    (delivery / "project.ifc").write_text(IFC_STANDIN, encoding="utf-8")
    (delivery / "config.json").write_text(
        json.dumps(CONFIG_STANDIN, indent=2) + "\n", encoding="utf-8")
    must(["dpp", "init", "-o", "manifest.json",
          "--description", "BIM delivery demo (party A: configurator)"],
         cwd=delivery, env=env)
    must(["dpp", "add", "project.ifc", "config.json", "-o", "manifest.json"],
         cwd=delivery, env=env)
    must(["dpp", "sign", "-o", "manifest.json", "--backend", "gpg",
          "--key", fp_a, "--signed-by", PARTY_A_NAME],
         cwd=delivery, env=env)
    manifest = json.loads((delivery / "manifest.json").read_text(encoding="utf-8"))
    print(f"M1 manifest_id: {manifest['manifest_id']}")
    return manifest["manifest_id"]


def build_m2(delivery: Path, env: dict[str, str], fp_b: str, m1_id: str) -> None:
    log("M2: party B (design reviewer) supersedes M1 and signs")
    qa = {
        "review": "pass",
        "reviewer": PARTY_B_NAME,
        "delivery_manifest_id": m1_id,
        "checked": ["geometry", "storeys", "classification"],
        "notes": "Delivery matches the configured house type.",
    }
    (delivery / "qa-report.json").write_text(
        json.dumps(qa, indent=2) + "\n", encoding="utf-8")
    must(["dpp", "init", "-o", "manifest-qa.json",
          "--description", "QA review superseding the delivery (party B)"],
         cwd=delivery, env=env)
    must(["dpp", "add", "qa-report.json", "-o", "manifest-qa.json"],
         cwd=delivery, env=env)
    m2_path = delivery / "manifest-qa.json"
    m2 = json.loads(m2_path.read_text(encoding="utf-8"))
    m2["supersedes"] = m1_id
    m2_path.write_text(json.dumps(m2, indent=2) + "\n", encoding="utf-8")
    must(["dpp", "sign", "-o", "manifest-qa.json", "--backend", "gpg",
          "--key", fp_b, "--signed-by", PARTY_B_NAME],
         cwd=delivery, env=env)
    m2 = json.loads(m2_path.read_text(encoding="utf-8"))
    print(f"M2 manifest_id: {m2['manifest_id']} (supersedes M1)")


def verify_chain(delivery: Path, env: dict[str, str],
                 fp_a: str, fp_b: str) -> None:
    log("Recipient verifies the chain recursively, both signers trusted")
    result = sh(["dpp", "verify", "manifest-qa.json", "--root", ".",
                 "--recursive", "--predecessor", "manifest.json",
                 "--trust-key", fp_a, "--trust-key", fp_b],
                cwd=delivery, env=env)
    expect(result.returncode == 0, "recursive verify exits 0 (verified)")
    rep = report_checks(delivery, "manifest-qa.json", env,
                        ["--recursive", "--predecessor", "manifest.json",
                         "--trust-key", fp_a, "--trust-key", fp_b])
    expect(rep["outcome"] == "verified", "report outcome is verified")
    (delivery / "chain-report.json").write_text(
        json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print("chain report saved as chain-report.json")


def tamper_checks(delivery: Path, env: dict[str, str]) -> None:
    log("Tamper 1: one flipped IFC byte fails exactly the artifact check")
    bad = delivery / "tamper-ifc"
    shutil.copytree(delivery, bad,
                    ignore=shutil.ignore_patterns("tamper-*", "chain-report.json"))
    ifc = bad / "project.ifc"
    raw = ifc.read_bytes()
    ifc.write_bytes(raw[:200] + (b"X" if raw[200:201] != b"X" else b"Y") + raw[201:])
    result = sh(["dpp", "verify", "manifest.json", "--root", "."],
                cwd=bad, env=env)
    expect(result.returncode != 0, "tampered IFC does not verify")
    rep = report_checks(bad, "manifest.json", env)
    failed = sorted(c["check"] for c in rep["checks"] if not c["ok"])
    expect(rep["outcome"] == "failed", "report outcome is failed")
    expect(failed == ["artifact project.ifc"],
           f"only the IFC artifact check fails (got {failed})")
    passed = sorted(c["check"] for c in rep["checks"] if c["ok"])
    expect(any(c == "manifest_id" for c in passed), "manifest_id still passes")
    expect(any(c.startswith("signature") for c in passed), "signature still passes")

    log("Tamper 2: one flipped QA-report byte fails exactly its check")
    bad2 = delivery / "tamper-qa"
    shutil.copytree(delivery, bad2,
                    ignore=shutil.ignore_patterns("tamper-*", "chain-report.json"))
    qa = bad2 / "qa-report.json"
    raw = qa.read_bytes()
    qa.write_bytes(raw[:20] + (b"X" if raw[20:21] != b"X" else b"Y") + raw[21:])
    result = sh(["dpp", "verify", "manifest-qa.json", "--root", ".",
                 "--recursive", "--predecessor", "manifest.json"],
                cwd=bad2, env=env)
    expect(result.returncode != 0, "tampered QA report does not verify")
    rep = report_checks(bad2, "manifest-qa.json", env,
                        ["--recursive", "--predecessor", "manifest.json"])
    failed = sorted(c["check"] for c in rep["checks"] if not c["ok"])
    expect(failed == ["artifact qa-report.json"],
           f"only the QA-report artifact check fails (got {failed})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="delivery",
                        help="delivery directory (created fresh)")
    parser.add_argument("--export-dir",
                        help="real configurator export dir (manifest.json + files); "
                             "its manifest.json is used as M1")
    parser.add_argument("--production-trust-key",
                        help="fingerprint trusting the real export signer "
                             "(required with --export-dir)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary GNUPGHOME for inspection")
    args = parser.parse_args(argv)

    for bin_name in ("dpp", "gpg"):
        if shutil.which(bin_name) is None:
            sys.exit(f"{bin_name} not found on PATH")

    out = Path(args.out)
    if out.exists():
        sys.exit(f"{out} exists; remove it or pass another --out")
    out.mkdir(parents=True)

    tmp = Path(tempfile.mkdtemp(prefix="dpp-bim-demo-"))
    print(f"isolated GNUPGHOME: {tmp}")
    env = dict(os.environ, GNUPGHOME=str(tmp), DPP_GNUPGHOME=str(tmp))
    try:
        if args.export_dir:
            export = Path(args.export_dir)
            if not args.production_trust_key:
                sys.exit("--export-dir needs --production-trust-key <fingerprint>")
            for name in ("manifest.json",):
                shutil.copy(export / name, out / name)
            for artifact in ("project.ifc", "project.glb", "config.json"):
                src = export / artifact
                if src.exists():
                    shutil.copy(src, out / artifact)
            m1 = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            fp_a = args.production_trust_key
            print(f"M1 from real export: {m1['manifest_id']}")
        else:
            fp_a = gen_key(tmp, PARTY_A_NAME, PARTY_A_MAIL)
            print(f"party A key: {fp_a}")
            build_m1(out, env, fp_a)

        fp_b = gen_key(tmp, PARTY_B_NAME, PARTY_B_MAIL)
        print(f"party B key: {fp_b}")
        m1_id: str = json.loads(
            (out / "manifest.json").read_text(encoding="utf-8"))["manifest_id"]
        build_m2(out, env, fp_b, m1_id)
        verify_chain(out, env, fp_a, fp_b)
        tamper_checks(out, env)

        log("DONE: two-party chain verified, tamper checks behave")
        print(f"delivery: {out.resolve()}")
        print("drag manifest-qa.json + its files into the web demo: expect "
              "'incomplete' with all artifact checks passing (signatures are "
              "not checked in the browser).")
        return 0
    finally:
        if args.keep:
            print(f"kept GNUPGHOME: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
