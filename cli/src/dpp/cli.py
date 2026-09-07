"""DPP command-line interface.

Commands:
- ``init``   create an unsigned manifest skeleton
- ``add``    add files (path, sha256, size) to a manifest
- ``sign``   attach a signature (signing backends land in a later milestone)
- ``verify`` schema + manifest_id + artifact hashes (+ chaining)
- ``report`` machine-readable verification report

Exit codes: 0 = OK, 1 = failure (verification or operational),
2 = usage error (argparse).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import jsonschema

from . import __version__
from . import manifest as mf

DEFAULT_MANIFEST = Path("manifest.json")


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _fail(message: str, code: int = 1) -> int:
    print(f"dpp: {message}", file=sys.stderr)
    return code


def cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        return _fail(f"{out} bestaat al (--force om te overschrijven)")
    manifest = mf.new_manifest(
        created=args.created, domain=args.domain, description=args.description
    )
    mf.write_manifest(manifest, out)
    print(f"{out} ({manifest['manifest_id']})")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    manifest_path = Path(args.output)
    if not manifest_path.exists():
        return _fail(f"{manifest_path} bestaat niet; start met `dpp init`")
    manifest = mf.read_manifest(manifest_path)

    artifacts = manifest.setdefault("artifacts", [])
    by_path = {a["path"]: a for a in artifacts}
    base = manifest_path.resolve().parent

    for raw in args.files:
        file = Path(raw)
        if not file.is_absolute():
            file = (base / file).resolve()
        if not file.is_file():
            return _fail(f"bestand niet gevonden: {raw}")
        artifact = mf.artifact_for(file, algo=args.algo)
        # Store the path relative to the manifest directory (in-band delivery).
        rel = file.relative_to(base)
        artifact["path"] = rel.as_posix()
        if artifact["path"] in by_path:
            artifacts.remove(by_path[artifact["path"]])
        artifacts.append(artifact)
        print(f"+ {artifact['path']} {artifact['hash']} ({artifact['size']} B)")

    manifest = mf.recompute_id(manifest)
    mf.write_manifest(manifest, manifest_path)
    print(f"{manifest_path}: {manifest['manifest_id']}")
    return 0


def _check_results(results: list[dict[str, Any]]) -> tuple[int, list[str]]:
    failures = [r for r in results if r["ok"] is not True]
    for r in results:
        status = "ok  " if r["ok"] is True else "FAIL"
        print(f"[{status}] {r['check']}")
        if r.get("detail"):
            print(f"       {r['detail']}")
    return (0 if not failures else 1), [f["check"] for f in failures]


def _manifest_signatures(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    sig = manifest.get("signature")
    if isinstance(sig, list):
        return sig
    if isinstance(sig, dict):
        return [sig]
    return []


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    results: list[dict[str, Any]] = []

    try:
        manifest = mf.read_manifest(manifest_path)
    except (OSError, ValueError, TypeError) as exc:
        return _fail(f"kan manifest niet lezen: {exc}")

    try:
        mf.validate(manifest)
        results.append({"check": "schema", "ok": True})
    except jsonschema.ValidationError as exc:
        results.append(
            {"check": "schema", "ok": False, "detail": str(exc).splitlines()[0]}
        )

    results.append(
        {"check": "manifest_id", "ok": mf.manifest_id(manifest) == manifest["manifest_id"]}
    )

    root = Path(args.root) if args.root else manifest_path.parent
    if results[0]["ok"] is True:
        for artifact in manifest["artifacts"]:
            file = root / artifact["path"]
            check = {"check": f"artifact {artifact['path']}", "ok": True}
            if not file.is_file():
                check = {
                    "check": f"artifact {artifact['path']}",
                    "ok": False,
                    "detail": f"bestand ontbreekt: {file}",
                }
            else:
                actual = mf.hash_file(file)
                if actual != artifact["hash"]:
                    check = {
                        "check": f"artifact {artifact['path']}",
                        "ok": False,
                        "detail": f"hash mismatch: {actual} != {artifact['hash']}",
                    }
            results.append(check)

    data = mf.canonical_bytes(manifest)
    for sig in _manifest_signatures(manifest):
        results.append(_verify_signature(sig, data))

    code, failed = _check_results(results)
    if not failed:
        print(f"OK: {manifest_path} verifieert")
    return code


def cmd_report(args: argparse.Namespace) -> int:
    """Machine-readable report (JSON) of the verification checks."""
    import json

    results: list[dict[str, Any]] = []

    manifest_path = Path(args.manifest)
    try:
        manifest = mf.read_manifest(manifest_path)
    except (OSError, ValueError, TypeError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 1

    try:
        mf.validate(manifest)
        results.append({"check": "schema", "ok": True})
    except jsonschema.ValidationError as exc:
        results.append({"check": "schema", "ok": False, "detail": str(exc).splitlines()[0]})

    results.append(
        {"check": "manifest_id", "ok": mf.manifest_id(manifest) == manifest["manifest_id"]}
    )

    root = Path(args.root) if args.root else manifest_path.parent
    if results and results[0]["ok"] is True:
        for artifact in manifest["artifacts"]:
            file = root / artifact["path"]
            if not file.is_file():
                results.append(
                    {"check": f"artifact {artifact['path']}", "ok": False, "detail": "missing"}
                )
            else:
                ok = mf.hash_file(file) == artifact["hash"]
                results.append({"check": f"artifact {artifact['path']}", "ok": ok})

    data = mf.canonical_bytes(manifest)
    for sig in _manifest_signatures(manifest):
        results.append(_verify_signature(sig, data))

    failures = [r for r in results if r["ok"] is not True]
    print(json.dumps({"manifest": str(manifest_path), "checks": results, "ok": not failures}))
    return 0 if not failures else 1


def _verify_signature(sig: dict[str, Any], data: bytes) -> dict[str, Any]:
    """Verify one signature object against the canonical bytes."""
    from .signing import SignatureResult, SigningError, get_backend

    check: dict[str, Any] = {
        "check": f"signature ({sig.get('backend')}, {sig.get('key_id')})",
        "ok": False,
    }
    try:
        result = SignatureResult(
            backend=sig["backend"], key_id=sig.get("key_id", ""), value=sig["value"]
        )
        backend = get_backend(result.backend)
        valid = backend.verify(data, result)
    except (SigningError, KeyError) as exc:
        check["detail"] = str(exc)
        return check
    if valid:
        check["ok"] = True
    else:
        check["detail"] = "handtekening is ongeldig"
    return check


def cmd_sign(args: argparse.Namespace) -> int:
    from .signing import SigningError, get_backend

    manifest_path = Path(args.output)
    if not manifest_path.exists():
        return _fail(f"{manifest_path} bestaat niet; start met `dpp init`")

    try:
        manifest = mf.read_manifest(manifest_path)
    except (OSError, ValueError, TypeError) as exc:
        return _fail(f"kan manifest niet lezen: {exc}")

    # Signing happens over the canonical manifest as it will exist after
    # signing: signed_by present, signature and manifest_id absent.
    if args.signed_by is not None:
        manifest["signed_by"] = args.signed_by

    data = mf.canonical_bytes(manifest)
    try:
        backend = get_backend(
            args.backend,
            gnupg_home=None,
            cert_path=args.cert,
            key_path=args.privkey,
        )
        result = backend.sign(data, key_id=args.key)
    except SigningError as exc:
        return _fail(str(exc))

    signatures = _manifest_signatures(manifest)
    signatures.append(result.to_dict())
    manifest["signature"] = signatures if len(signatures) > 1 else signatures[0]

    manifest = mf.recompute_id(manifest)
    mf.write_manifest(manifest, manifest_path)
    print(
        f"{manifest_path}: ondertekend met {result.backend}/{result.key_id} "
        f"({manifest['manifest_id']})"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dpp",
        description="Data Provenance Protocol — reference CLI",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="maak een unsigned manifest-skelet")
    p_init.add_argument("-o", "--output", default=DEFAULT_MANIFEST)
    p_init.add_argument("--domain")
    p_init.add_argument("--description")
    p_init.add_argument("--created")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_add = sub.add_parser("add", help="voeg bestanden toe (hash + size)")
    p_add.add_argument("files", nargs="+", metavar="FILE")
    p_add.add_argument("-o", "--output", default=DEFAULT_MANIFEST)
    p_add.add_argument("--algo", default="sha256", choices=["sha256", "sha512"])
    p_add.set_defaults(func=cmd_add)

    p_sign = sub.add_parser("sign", help="onderteken een manifest")
    p_sign.add_argument("-o", "--output", default=DEFAULT_MANIFEST)
    p_sign.add_argument("--backend", required=True, choices=["gpg", "pkcs7", "sigstore"])
    p_sign.add_argument("--key", help="key_id/fingerprint van de signing key")
    p_sign.add_argument("--signed-by", help="identifier van de ondertekenaar (als dat nog niet in het manifest staat)")
    p_sign.add_argument("--cert", help="X.509 certificaat PEM pad (pkcs7 backend)")
    p_sign.add_argument("--privkey", help="private key PEM pad (pkcs7 backend)")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="verifieer een manifest")
    p_verify.add_argument("manifest", nargs="?", default=DEFAULT_MANIFEST)
    p_verify.add_argument("--root", help="directory met de artifact-bestanden")
    p_verify.set_defaults(func=cmd_verify)

    p_report = sub.add_parser("report", help="machine-readable verificatiereport")
    p_report.add_argument("manifest", nargs="?", default=DEFAULT_MANIFEST)
    p_report.add_argument("--root", help="directory met de artifact-bestanden")
    p_report.set_defaults(func=cmd_report)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return cast(int, args.func(args))


if __name__ == "__main__":
    sys.exit(main())
