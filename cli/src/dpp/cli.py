"""DPP command-line interface.

Commands:
- ``init``   create an unsigned manifest skeleton
- ``add``    add files (path, sha256, size) to a manifest
- ``sign``   attach a signature (signing backends land in a later milestone)
- ``verify`` schema + manifest_id + artifact hashes (+ chaining)
- ``report`` machine-readable verification report

Exit codes: 0 = verified, 1 = failure (verification or operational),
3 = incomplete (nothing failed, but a check was unverifiable),
2 = usage error (argparse).
"""

from __future__ import annotations

import argparse
import sys
import unicodedata
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import jsonschema

from . import __version__
from . import manifest as mf

DEFAULT_MANIFEST = Path("manifest.json")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fail(message: str, code: int = 1) -> int:
    print(f"dpp: {message}", file=sys.stderr)
    return code


def cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        return _fail(f"{out} already exists (--force to overwrite)")
    manifest = mf.new_manifest(
        created=args.created, domain=args.domain, description=args.description
    )
    mf.write_manifest(manifest, out)
    print(f"{out} ({manifest['manifest_id']})")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    manifest_path = Path(args.output)
    if not manifest_path.exists():
        return _fail(f"{manifest_path} does not exist; start with `dpp init`")
    manifest = mf.read_manifest(manifest_path)

    artifacts = manifest.setdefault("artifacts", [])
    by_path = {a["path"]: a for a in artifacts}
    base = manifest_path.resolve().parent

    for raw in args.files:
        file = Path(raw)
        if not file.is_absolute():
            file = (base / file).resolve()
        if not file.is_file():
            return _fail(f"file not found: {raw}")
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


def _manifest_signatures(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    sig = manifest.get("signature")
    return [sig] if isinstance(sig, dict) else []


MAX_PATH_BYTES = 1024
MAX_SEGMENT_BYTES = 255


def _path_problem(path: str) -> str | None:
    """Path rules that no schema pattern can express (spec, "Artifact paths")."""
    try:
        encoded = path.encode("utf-8")
    except UnicodeEncodeError:
        return "path is not valid UTF-8"
    if len(encoded) > MAX_PATH_BYTES:
        return f"path longer than {MAX_PATH_BYTES} bytes"
    if any(len(seg.encode("utf-8")) > MAX_SEGMENT_BYTES for seg in path.split("/")):
        return f"path segment longer than {MAX_SEGMENT_BYTES} bytes"
    if unicodedata.normalize("NFC", path) != path:
        return "path is not NFC-normalized"
    return None


def _check_artifacts(manifest: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    """Check every artifact; no file is touched before all paths are vetted."""
    results: list[dict[str, Any]] = []
    artifacts = manifest["artifacts"]
    problems: dict[str, str] = {}
    groups: dict[str, list[str]] = {}
    for artifact in artifacts:
        path = artifact["path"]
        if (problem := _path_problem(path)) is not None:
            problems[path] = problem
        groups.setdefault(unicodedata.normalize("NFC", path).casefold(), []).append(path)
    # A collision makes the whole manifest ambiguous on a case-insensitive
    # file system, so every member of the group fails, not only the later one.
    for members in groups.values():
        if len(members) > 1:
            for path in members:
                problems[path] = (
                    "duplicate path"
                    if len(set(members)) == 1
                    else f"path collides with another path ({', '.join(sorted(set(members)))})"
                )

    resolved_root = root.resolve()
    for artifact in artifacts:
        name = f"artifact {artifact['path']}"
        if artifact["path"] in problems:
            results.append({"check": name, "ok": False, "detail": problems[artifact["path"]]})
            continue
        file = (root / artifact["path"]).resolve()
        if not file.is_relative_to(resolved_root):
            results.append({"check": name, "ok": False, "detail": "path escapes delivery root"})
        elif not file.is_file():
            results.append({"check": name, "ok": False, "detail": f"missing file: {file}"})
        else:
            algo = artifact["hash"].split(":", 1)[0]
            declared = artifact.get("size")
            actual, count, truncated = mf.hash_counted(file, algo, declared)
            if truncated or (declared is not None and count != declared):
                got = f"more than {declared}" if truncated else str(count)
                results.append(
                    {"check": name, "ok": False, "detail": f"size mismatch: {got} != {declared}"}
                )
            elif actual != artifact["hash"]:
                results.append(
                    {
                        "check": name,
                        "ok": False,
                        "detail": f"hash mismatch: {actual} != {artifact['hash']}",
                    }
                )
            else:
                results.append({"check": name, "ok": True})
    return results


def _canonical(manifest: dict[str, Any], results: list[dict[str, Any]]) -> bytes | None:
    """Check ``manifest_id`` and return the signed bytes, or None on failure.

    Input that violates the canonicalization restrictions (unsafe
    integer, lone surrogate) is a failed check, never a crash.
    """
    try:
        recomputed = mf.manifest_id(manifest)
        data = mf.canonical_bytes(manifest)
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        results.append({"check": "manifest_id", "ok": False, "detail": str(exc)})
        return None
    results.append(
        {"check": "manifest_id", "ok": recomputed == manifest.get("manifest_id")}
    )
    return data


def _check_sources(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Collection manifests: no response bodies are supplied, so every
    source is unverifiable (spec, "Collection verification")."""
    results: list[dict[str, Any]] = []
    for source in manifest["sources"]:
        name = source["name"]
        results.append(
            {
                "check": f"source {name}",
                "ok": False,
                "unverifiable": True,
                "detail": "response body not supplied",
            }
        )
        if "server_manifest" in source:
            results.append(
                {
                    "check": f"server manifest {name}",
                    "ok": False,
                    "unverifiable": True,
                    "detail": "server manifest not supplied",
                }
            )
    return results


def _run_checks(manifest: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    try:
        mf.validate(manifest)
        results.append({"check": "schema", "ok": True})
        schema_ok = True
    except (jsonschema.ValidationError, TypeError) as exc:
        results.append(
            {"check": "schema", "ok": False, "detail": str(exc).splitlines()[0]}
        )
        schema_ok = False

    data = _canonical(manifest, results)

    if schema_ok:
        if "sources" in manifest:
            results.extend(_check_sources(manifest))
        else:
            results.extend(_check_artifacts(manifest, root))

    if data is not None:
        for sig in _manifest_signatures(manifest):
            results.append(_verify_signature(sig, data))
    return results


def _outcome(results: list[dict[str, Any]]) -> str:
    if any(r["ok"] is not True and not r.get("unverifiable") for r in results):
        return "failed"
    if any(r.get("unverifiable") for r in results):
        return "incomplete"
    return "verified"


EXIT_CODES = {"verified": 0, "failed": 1, "incomplete": 3}


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    try:
        manifest = mf.read_manifest(manifest_path)
    except (OSError, ValueError, TypeError) as exc:
        return _fail(f"cannot read manifest: {exc}")

    root = Path(args.root) if args.root else manifest_path.parent
    results = _run_checks(manifest, root)
    outcome = _outcome(results)
    for r in results:
        if r["ok"] is True:
            status = "ok  "
        elif r.get("unverifiable"):
            status = "n/a "
        else:
            status = "FAIL"
        print(f"[{status}] {r['check']}")
        if r.get("detail"):
            print(f"       {r['detail']}")
    if outcome == "verified":
        print(f"OK: {manifest_path} verifies")
    elif outcome == "incomplete":
        print(f"INCOMPLETE: {manifest_path}: not all checks could be performed")
    return EXIT_CODES[outcome]


def cmd_report(args: argparse.Namespace) -> int:
    """Machine-readable report (JSON) of the verification checks."""
    import json

    manifest_path = Path(args.manifest)
    try:
        manifest = mf.read_manifest(manifest_path)
    except (OSError, ValueError, TypeError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 1

    root = Path(args.root) if args.root else manifest_path.parent
    results = _run_checks(manifest, root)
    outcome = _outcome(results)
    print(
        json.dumps(
            {
                "manifest": str(manifest_path),
                "checks": results,
                "outcome": outcome,
                "ok": outcome == "verified",
            }
        )
    )
    return EXIT_CODES[outcome]


def _verify_signature(sig: dict[str, Any], data: bytes) -> dict[str, Any]:
    """Verify one signature object against the canonical bytes."""
    from .signing import SignatureResult, SigningError, Unverifiable, get_backend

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
    except Unverifiable as exc:
        check["unverifiable"] = True
        check["detail"] = str(exc)
        return check
    except (SigningError, KeyError) as exc:
        check["detail"] = str(exc)
        return check
    if valid:
        check["ok"] = True
    else:
        check["detail"] = "signature is invalid"
    return check


def cmd_sign(args: argparse.Namespace) -> int:
    from .signing import SigningError, get_backend

    manifest_path = Path(args.output)
    if not manifest_path.exists():
        return _fail(f"{manifest_path} does not exist; start with `dpp init`")

    try:
        manifest = mf.read_manifest(manifest_path)
    except (OSError, ValueError, TypeError) as exc:
        return _fail(f"cannot read manifest: {exc}")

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

    # One manifest, one signature: signing again replaces the previous one.
    manifest["signature"] = result.to_dict()

    manifest = mf.recompute_id(manifest)
    mf.write_manifest(manifest, manifest_path)
    print(
        f"{manifest_path}: signed with {result.backend}/{result.key_id} "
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

    p_init = sub.add_parser("init", help="create an unsigned manifest skeleton")
    p_init.add_argument("-o", "--output", default=DEFAULT_MANIFEST)
    p_init.add_argument("--domain")
    p_init.add_argument("--description")
    p_init.add_argument("--created")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_add = sub.add_parser("add", help="add files (hash + size)")
    p_add.add_argument("files", nargs="+", metavar="FILE")
    p_add.add_argument("-o", "--output", default=DEFAULT_MANIFEST)
    p_add.add_argument("--algo", default="sha256", choices=["sha256", "sha512"])
    p_add.set_defaults(func=cmd_add)

    p_sign = sub.add_parser("sign", help="sign a manifest")
    p_sign.add_argument("-o", "--output", default=DEFAULT_MANIFEST)
    p_sign.add_argument("--backend", required=True, choices=["gpg", "pkcs7", "sigstore"])
    p_sign.add_argument("--key", help="key_id/fingerprint of the signing key")
    p_sign.add_argument("--signed-by", help="identifier of the signer (if not yet in the manifest)")
    p_sign.add_argument("--cert", help="X.509 certificate PEM path (pkcs7 backend)")
    p_sign.add_argument("--privkey", help="private key PEM path (pkcs7 backend)")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="verify a manifest")
    p_verify.add_argument("manifest", nargs="?", default=DEFAULT_MANIFEST)
    p_verify.add_argument("--root", help="directory with the artifact files")
    p_verify.set_defaults(func=cmd_verify)

    p_report = sub.add_parser("report", help="machine-readable verification report")
    p_report.add_argument("manifest", nargs="?", default=DEFAULT_MANIFEST)
    p_report.add_argument("--root", help="directory with the artifact files")
    p_report.set_defaults(func=cmd_report)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return cast(int, args.func(args))


if __name__ == "__main__":
    sys.exit(main())
