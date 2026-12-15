# SPDX-License-Identifier: MIT
"""Manifest loading, schema validation, hashing and builders (spec only).

The DPP manifest lives as JSON next to the data it covers (in-band
discovery). Functions here keep callers domain-agnostic: artifacts are
only ``path`` + ``hash`` + optional ``size``, never domain fields.

Moved from the GPL CLI in S-1 (logic unchanged, only the license
header and the package path changed), plus two additions frozen at
S-0: :func:`hash_stream` (the stream core :func:`hash_counted`
delegates to) and :func:`hash_bytes`. Filesystem traversal with
symlink refusal (``open_regular_file``) stays in the GPL CLI, as do
all signing backends; see plans/PLAN-DPP-spec-split.md.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import IO, Any

import jsonschema

from .canonical import canonicalize, manifest_id

SCHEMA_SERVER = "manifest-schema.json"
SCHEMA_COLLECTION = "collection-manifest-schema.json"

__all__ = [
    "SCHEMA_COLLECTION",
    "SCHEMA_SERVER",
    "canonical_bytes",
    "hash_bytes",
    "hash_counted",
    "hash_stream",
    "load_schema",
    "manifest_id",
    "new_manifest",
    "read_manifest",
    "recompute_id",
    "schema_for",
    "validate",
    "write_manifest",
]


def _schema_path(name: str) -> Traversable:
    """Locate a JSON schema bundled with the package (see ``dpp_spec/schemas``)."""
    resource = files("dpp_spec").joinpath("schemas", name)
    if not resource.is_file():
        raise FileNotFoundError(f"schema {name!r} is not bundled with dpp_spec")
    return resource


def load_schema(name: str) -> dict[str, Any]:
    data = json.loads(_schema_path(name).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(f"schema {name!r} is not a JSON object")
    return data


def schema_for(manifest: dict[str, Any]) -> str:
    schema_name = manifest.get("schema")
    if schema_name == "dpp-collection/1.0":
        return SCHEMA_COLLECTION
    if schema_name == "dpp/1.0":
        return SCHEMA_SERVER
    raise TypeError(f"unknown schema identifier: {schema_name!r}")


def _check_timestamp(value: str, where: str) -> None:
    """The schema pattern fixes the shape; this rejects impossible dates."""
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise jsonschema.ValidationError(f"{where}: invalid timestamp {value!r}") from exc


def validate(manifest: dict[str, Any]) -> None:
    """Validate a manifest against its JSON schema; raise on failure."""
    jsonschema.validate(manifest, load_schema(schema_for(manifest)))
    _check_timestamp(manifest["created"], "created")
    for i, source in enumerate(manifest.get("sources", [])):
        _check_timestamp(source["fetch_time"], f"sources[{i}].fetch_time")


def hash_stream(
    source: IO[bytes], algo: str = "sha256", limit: int | None = None
) -> tuple[str, int, bool]:
    """Hash an open binary stream and count the bytes actually read.

    Size comes from the bytes that were hashed, never from ``stat``
    (a file can change between the two, and special files report 0).
    With ``limit`` the read stops after ``limit + 1`` bytes, so a file
    larger than declared cannot make the verifier read without bound;
    the third element is then True and the hash is not meaningful.
    """
    h = hashlib.new(algo)
    count = 0
    while True:
        want = 65536 if limit is None else min(65536, limit + 1 - count)
        if want <= 0:
            return f"{algo}:{h.hexdigest()}", count, True
        chunk = source.read(want)
        if not chunk:
            return f"{algo}:{h.hexdigest()}", count, False
        h.update(chunk)
        count += len(chunk)


def hash_counted(
    source: Path | IO[bytes], algo: str = "sha256", limit: int | None = None
) -> tuple[str, int, bool]:
    """Hash a file or stream and count the bytes actually read.

    Thin wrapper over :func:`hash_stream`; see it for the contract.
    """
    if isinstance(source, Path):
        with source.open("rb") as f:
            return hash_stream(f, algo, limit)
    return hash_stream(source, algo, limit)


def hash_bytes(data: bytes, algo: str = "sha256") -> tuple[str, int]:
    """Hash in-memory bytes (what library builders hand over).

    Returns ``(algo:hex, size)``; hashing cannot truncate because the
    input length is known up front.
    """
    h = hashlib.new(algo)
    h.update(data)
    return f"{algo}:{h.hexdigest()}", len(data)


def new_manifest(
    created: str | None = None,
    domain: str | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    """Create an unsigned manifest skeleton (not yet schema-valid).

    ``signature`` and ``signed_by`` are added by ``dpp sign``; until then the
    manifest is a working state and fails full schema validation.
    """
    manifest: dict[str, Any] = {
        "schema": "dpp/1.0",
        "created": created or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "artifacts": [],
        "metadata": {},
        "extensions": {},
        "supersedes": None,
    }
    if domain is not None:
        manifest["domain"] = domain
    if description is not None:
        manifest["description"] = description
    manifest["manifest_id"] = manifest_id(manifest)
    return manifest


def recompute_id(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``manifest`` with a fresh derived ``manifest_id``."""
    copy = dict(manifest)
    copy["manifest_id"] = manifest_id(copy)
    return copy


def canonical_bytes(manifest: dict[str, Any]) -> bytes:
    """The byte string a signature is computed over.

    Same canonical serialization as ``manifest_id``: excludes
    ``signature`` and ``manifest_id``, includes ``signed_by``.
    """
    body = {
        k: v for k, v in manifest.items() if k not in ("signature", "manifest_id")
    }
    return canonicalize(body).encode("utf-8")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate object key: {key!r}")
        obj[key] = value
    return obj


def read_manifest(path: Path) -> dict[str, Any]:
    """Read a manifest; duplicate object keys are rejected (spec, step 1)."""
    with path.open(encoding="utf-8") as f:
        manifest = json.load(f, object_pairs_hook=_no_duplicate_keys)
    if not isinstance(manifest, dict):
        raise TypeError(f"{path}: manifest must be a JSON object")
    return manifest


def write_manifest(manifest: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
        f.write("\n")
