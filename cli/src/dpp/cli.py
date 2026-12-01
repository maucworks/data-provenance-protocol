# SPDX-License-Identifier: GPL-3.0-or-later
"""DPP command-line interface.

Commands:
- ``init``   create an unsigned manifest skeleton
- ``add``    add files (path, sha256, size) to a manifest
- ``sign``   attach a signature (gpg, pkcs7; sigstore is experimental)
- ``verify`` schema, manifest_id, signature, artifacts or collection
  sources, optionally the ``supersedes`` chain and a trust policy
- ``report`` machine-readable verification report (same checks)

Exit codes: 0 = verified, 1 = failure (verification or operational),
3 = incomplete (nothing failed, but a check was unverifiable),
2 = usage error (argparse).
"""

from __future__ import annotations

import argparse
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import jsonschema

from . import __version__
from . import manifest as mf
from .casefold import fold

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
MAX_CHAIN_DEPTH = 1000


@dataclass
class Options:
    """What the caller supplies besides the manifest itself."""

    root: Path
    recursive: bool = False
    predecessors: list[Path] = field(default_factory=list)
    responses: dict[str, Path] = field(default_factory=dict)
    server_manifests: dict[str, Path] = field(default_factory=dict)
    trust_keys: set[str] = field(default_factory=set)
    trust_identities: set[str] = field(default_factory=set)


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


def _hash_check(
    name: str, source: Any, expected_hash: str, declared: int | None
) -> dict[str, Any]:
    """Hash an open file once, counting bytes, and compare with the claim."""
    algo = expected_hash.split(":", 1)[0]
    actual, count, truncated = mf.hash_counted(source, algo, declared)
    if truncated or (declared is not None and count != declared):
        got = f"more than {declared}" if truncated else str(count)
        return {"check": name, "ok": False, "detail": f"size mismatch: {got} != {declared}"}
    if actual != expected_hash:
        return {
            "check": name,
            "ok": False,
            "detail": f"hash mismatch: {actual} != {expected_hash}",
        }
    return {"check": name, "ok": True}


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
        groups.setdefault(fold(path), []).append(path)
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

    for artifact in artifacts:
        name = f"artifact {artifact['path']}"
        if artifact["path"] in problems:
            results.append({"check": name, "ok": False, "detail": problems[artifact["path"]]})
            continue
        try:
            with mf.open_regular_file(root, artifact["path"]) as handle:
                results.append(
                    _hash_check(name, handle, artifact["hash"], artifact.get("size"))
                )
        except mf.ArtifactOpenError as exc:
            results.append({"check": name, "ok": False, "detail": str(exc)})
    return results


def _canonical(manifest: dict[str, Any], results: list[dict[str, Any]], label: str = "") -> bytes | None:
    """Check ``manifest_id`` and return the signed bytes, or None on failure.

    Input that violates the canonicalization restrictions (unsafe
    integer, lone surrogate) is a failed check, never a crash.
    """
    try:
        recomputed = mf.manifest_id(manifest)
        data = mf.canonical_bytes(manifest)
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        results.append({"check": f"{label}manifest_id", "ok": False, "detail": str(exc)})
        return None
    results.append(
        {"check": f"{label}manifest_id", "ok": recomputed == manifest.get("manifest_id")}
    )
    return data


def _trust_check(sig_check: dict[str, Any], opts: Options) -> dict[str, Any] | None:
    """Apply the recipient's trust policy to an established signer."""
    if not (opts.trust_keys or opts.trust_identities) or sig_check["ok"] is not True:
        return None
    signer = sig_check["signer"]
    key_id = str(signer["key_id"])
    identity = key_id.rsplit("|", 1)[0]
    trusted = (
        key_id.lower() in opts.trust_keys
        or key_id in opts.trust_identities
        or identity in opts.trust_identities
    )
    if trusted:
        return {"check": "trusted signer", "ok": True}
    return {
        "check": "trusted signer",
        "ok": False,
        "detail": f"{key_id} is not in the trust policy",
    }


def _core_checks(
    manifest: dict[str, Any], opts: Options, label: str = "", trust: bool = True
) -> tuple[list[dict[str, Any]], bool]:
    """Schema, manifest_id and signature: steps 2 to 4 of "Verification"."""
    results: list[dict[str, Any]] = []
    try:
        mf.validate(manifest)
        results.append({"check": f"{label}schema", "ok": True})
        schema_ok = True
    except (jsonschema.ValidationError, TypeError) as exc:
        results.append(
            {"check": f"{label}schema", "ok": False, "detail": str(exc).splitlines()[0]}
        )
        schema_ok = False

    data = _canonical(manifest, results, label)
    if data is not None:
        for sig in _manifest_signatures(manifest):
            check = _verify_signature(sig, data, manifest.get("signed_by"), label)
            results.append(check)
            if trust and (verdict := _trust_check(check, opts)) is not None:
                results.append(verdict)
    return results, schema_ok


def _read_manifest_arg(path: Path, label: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    try:
        return mf.read_manifest(path), None
    except (OSError, ValueError, TypeError) as exc:
        return None, {"check": label, "ok": False, "detail": f"cannot read manifest: {exc}"}


def _check_sources(
    manifest: dict[str, Any], opts: Options
) -> list[dict[str, Any]]:
    """Collection manifests (spec, "Collection verification").

    A response body or server manifest the caller does not supply leaves
    the entry unverifiable; the hash alone proves only that the collector
    recorded it.
    """
    results: list[dict[str, Any]] = []
    sources = manifest["sources"]
    names = [source["name"] for source in sources]
    keys = [fold(name) for name in names]
    duplicates = {key for key in keys if keys.count(key) > 1}
    if duplicates:
        results.append(
            {
                "check": "sources: unique names",
                "ok": False,
                "detail": "duplicate source name under the path case-folding rule",
            }
        )
    for kind, supplied in (("--response", opts.responses), ("--server-manifest", opts.server_manifests)):
        for name in supplied:
            if name not in names:
                results.append(
                    {"check": f"{kind} {name}", "ok": False, "detail": "no source with this name"}
                )
            elif fold(name) in duplicates:
                results.append(
                    {"check": f"{kind} {name}", "ok": False, "detail": "source name is ambiguous"}
                )
    for source in sources:
        name = source["name"]
        if fold(name) in duplicates:
            continue
        label = f"source {name}"
        body = opts.responses.get(name)
        if body is None:
            results.append(
                {"check": label, "ok": False, "unverifiable": True,
                 "detail": "response body not supplied"}
            )
        else:
            try:
                with mf.open_regular_file(body.resolve().parent, body.name) as handle:
                    results.append(
                        _hash_check(label, handle, source["response_hash"], source.get("response_size"))
                    )
            except mf.ArtifactOpenError as exc:
                results.append({"check": label, "ok": False, "detail": str(exc)})
        if "server_manifest" in source:
            results.extend(_check_server_manifest(name, source["server_manifest"], opts))
    return results


def _check_server_manifest(name: str, claimed_id: str, opts: Options) -> list[dict[str, Any]]:
    label = f"server manifest {name}"
    path = opts.server_manifests.get(name)
    if path is None:
        return [{"check": label, "ok": False, "unverifiable": True,
                 "detail": "server manifest not supplied"}]
    server, problem = _read_manifest_arg(path, label)
    if server is None:
        assert problem is not None
        return [problem]
    results: list[dict[str, Any]] = []
    try:
        recomputed = mf.manifest_id(server)
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        return [{"check": label, "ok": False, "detail": str(exc)}]
    results.append(
        {
            "check": f"{label}: id matches the collection manifest",
            "ok": recomputed == claimed_id,
            **({} if recomputed == claimed_id else {"detail": f"{recomputed} != {claimed_id}"}),
        }
    )
    if server.get("schema") != "dpp/1.0":
        results.append({"check": label, "ok": False, "detail": "not a dpp/1.0 manifest"})
        return results
    core, _ = _core_checks(server, opts, label=f"{label}: ", trust=False)
    return results + core


def _check_chain(manifest: dict[str, Any], opts: Options) -> list[dict[str, Any]]:
    """Follow ``supersedes`` through the manifests the caller supplied."""
    results: list[dict[str, Any]] = []
    known: dict[str, dict[str, Any]] = {}
    for path in opts.predecessors:
        loaded, problem = _read_manifest_arg(path, f"predecessor file {path}")
        if loaded is None:
            assert problem is not None
            results.append(problem)
            continue
        stated = loaded.get("manifest_id")
        if isinstance(stated, str):
            known[stated] = loaded
        try:
            known.setdefault(mf.manifest_id(loaded), loaded)
        except (ValueError, TypeError, UnicodeEncodeError):
            pass

    seen: set[str] = set()
    current = manifest
    for depth in range(MAX_CHAIN_DEPTH + 1):
        target = current.get("supersedes")
        if target is None:
            results.append({"check": "chain", "ok": True,
                            "detail": f"ends after {depth} predecessor(s)"})
            return results
        label = f"predecessor {str(target)[:19]}"
        if target in seen or target == current.get("manifest_id"):
            results.append({"check": label, "ok": False, "detail": "cycle in supersedes chain"})
            return results
        seen.add(target)
        pred = known.get(target)
        if pred is None:
            results.append({"check": label, "ok": False, "unverifiable": True,
                            "detail": "predecessor manifest not supplied"})
            return results
        if pred.get("schema") != "dpp/1.0":
            results.append({"check": label, "ok": False, "detail": "not a dpp/1.0 manifest"})
            return results
        core, _ = _core_checks(pred, opts, label=f"{label}: ", trust=False)
        results.extend(core)
        if any(r["ok"] is not True for r in core):
            return results
        current = pred
    results.append({"check": "chain", "ok": False,
                    "detail": f"chain longer than {MAX_CHAIN_DEPTH}"})
    return results


def _run_checks(manifest: dict[str, Any], opts: Options) -> list[dict[str, Any]]:
    results, schema_ok = _core_checks(manifest, opts)
    if schema_ok:
        if "sources" in manifest:
            results.extend(_check_sources(manifest, opts))
        else:
            results.extend(_check_artifacts(manifest, opts.root))
    if opts.recursive and schema_ok:
        results.extend(_check_chain(manifest, opts))
    return results


def _outcome(results: list[dict[str, Any]]) -> str:
    if any(r["ok"] is not True and not r.get("unverifiable") for r in results):
        return "failed"
    if any(r.get("unverifiable") for r in results):
        return "incomplete"
    return "verified"


EXIT_CODES = {"verified": 0, "failed": 1, "incomplete": 3}


def _options(args: argparse.Namespace, manifest_path: Path) -> Options:
    return Options(
        root=Path(args.root) if args.root else manifest_path.parent,
        recursive=args.recursive,
        predecessors=[Path(p) for p in args.predecessor],
        responses=dict(args.response),
        server_manifests=dict(args.server_manifest),
        trust_keys={k.lower() for k in args.trust_key},
        trust_identities=set(args.trust_identity),
    )


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    try:
        manifest = mf.read_manifest(manifest_path)
    except (OSError, ValueError, TypeError) as exc:
        return _fail(f"cannot read manifest: {exc}")

    results = _run_checks(manifest, _options(args, manifest_path))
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
        if r["ok"] is True and "signer" in r:
            signer = r["signer"]
            print(f"       signer: {signer['signed_by']} [{signer['backend']} {signer['key_id']}]")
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

    results = _run_checks(manifest, _options(args, manifest_path))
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


def _verify_signature(
    sig: dict[str, Any], data: bytes, signed_by: Any = None, label: str = ""
) -> dict[str, Any]:
    """Verify one signature object against the canonical bytes.

    On success the established signer is reported; whether to trust it is
    the recipient's policy (see ``_trust_check``).
    """
    from .signing import SignatureResult, SigningError, Unverifiable, get_backend

    check: dict[str, Any] = {
        "check": f"{label}signature ({sig.get('backend')}, {sig.get('key_id')})",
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
        check["signer"] = {
            "backend": result.backend,
            "key_id": result.key_id,
            "signed_by": signed_by,
        }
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
    if not manifest.get("signed_by"):
        return _fail("signed_by is required: pass --signed-by")

    try:
        data = mf.canonical_bytes(manifest)
        backend = get_backend(
            args.backend,
            gnupg_home=None,
            cert_path=args.cert,
            key_path=args.privkey,
        )
        result = backend.sign(data, key_id=args.key)
    except (SigningError, ValueError, TypeError) as exc:
        return _fail(str(exc))

    # One manifest, one signature: signing again replaces the previous one.
    manifest["signature"] = result.to_dict()
    manifest = mf.recompute_id(manifest)
    try:
        mf.validate(manifest)
    except (jsonschema.ValidationError, TypeError) as exc:
        return _fail(f"the signed manifest is not schema-valid: {str(exc).splitlines()[0]}")
    mf.write_manifest(manifest, manifest_path)
    print(
        f"{manifest_path}: signed with {result.backend}/{result.key_id} "
        f"({manifest['manifest_id']})"
    )
    return 0


def _name_path(value: str) -> tuple[str, Path]:
    name, sep, path = value.partition("=")
    if not sep or not name or not path:
        raise argparse.ArgumentTypeError("expected NAME=PATH")
    return name, Path(path)


def _add_verify_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("manifest", nargs="?", default=DEFAULT_MANIFEST)
    parser.add_argument("--root", help="directory with the artifact files")
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="also verify the supersedes chain, using the --predecessor manifests",
    )
    parser.add_argument(
        "--predecessor",
        action="append",
        default=[],
        metavar="FILE",
        help="manifest that may be a predecessor (repeatable)",
    )
    parser.add_argument(
        "--response",
        action="append",
        default=[],
        type=_name_path,
        metavar="NAME=PATH",
        help="collection manifest: the response body fetched from source NAME",
    )
    parser.add_argument(
        "--server-manifest",
        action="append",
        default=[],
        type=_name_path,
        metavar="NAME=PATH",
        help="collection manifest: the server-side manifest of source NAME",
    )
    parser.add_argument(
        "--trust-key",
        action="append",
        default=[],
        metavar="KEY_ID",
        help="accept only signers with this gpg/pkcs7 key_id (repeatable)",
    )
    parser.add_argument(
        "--trust-identity",
        action="append",
        default=[],
        metavar="IDENTITY",
        help="accept only this sigstore identity, or identity|issuer (repeatable)",
    )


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
    p_sign.add_argument(
        "--backend",
        required=True,
        choices=["gpg", "pkcs7", "sigstore"],
        help="signing backend (sigstore is experimental: set DPP_EXPERIMENTAL_SIGSTORE=1)",
    )
    p_sign.add_argument("--key", help="key_id/fingerprint of the signing key")
    p_sign.add_argument("--signed-by", help="identifier of the signer (if not yet in the manifest)")
    p_sign.add_argument("--cert", help="X.509 certificate PEM path (pkcs7 backend)")
    p_sign.add_argument("--privkey", help="private key PEM path (pkcs7 backend)")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="verify a manifest")
    _add_verify_options(p_verify)
    p_verify.set_defaults(func=cmd_verify)

    p_report = sub.add_parser("report", help="machine-readable verification report")
    _add_verify_options(p_report)
    p_report.set_defaults(func=cmd_report)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return cast(int, args.func(args))


if __name__ == "__main__":
    sys.exit(main())
