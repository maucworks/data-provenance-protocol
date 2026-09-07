"""Manifest loading, schema validation, artifact hashing and helpers.

The DPP manifest lives as JSON next to the data it covers (in-band
discovery). Functions here keep the CLI domain-agnostic: artifacts are
only ``path`` + ``hash`` + optional ``size``, never domain fields.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema

from .canonical import canonicalize, manifest_id

SCHEMA_SERVER = "manifest-schema.json"
SCHEMA_COLLECTION = "collection-manifest-schema.json"

__all__ = [
    "SCHEMA_COLLECTION",
    "SCHEMA_SERVER",
    "artifact_for",
    "canonical_bytes",
    "hash_file",
    "load_schema",
    "manifest_id",
    "new_manifest",
    "read_manifest",
    "recompute_id",
    "schema_for",
    "validate",
    "write_manifest",
]


def _schema_path(name: str) -> Path:
    """Locate a JSON schema in the ``spec/`` directory of the checkout."""
    here = Path(__file__).resolve().parent
    d = here
    while True:
        candidate = d / "spec" / name
        if candidate.is_file():
            return candidate
        if d.parent == d:
            raise FileNotFoundError(
                f"schema {name!r} not found (searched upward from {here})"
            )
        d = d.parent


def load_schema(name: str) -> dict[str, Any]:
    with _schema_path(name).open(encoding="utf-8") as f:
        data = json.load(f)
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


def validate(manifest: dict[str, Any]) -> None:
    """Validate a manifest against its JSON schema; raise on failure."""
    jsonschema.validate(manifest, load_schema(schema_for(manifest)))


def hash_file(path: Path, algo: str = "sha256") -> str:
    return f"{algo}:" + _digest(path, algo)


def _digest(path: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def artifact_for(path: Path, algo: str = "sha256") -> dict[str, Any]:
    """Hash a file into an artifact object (relative path within delivery)."""
    return {
        "path": path.as_posix(),
        "hash": hash_file(path, algo),
        "size": path.stat().st_size,
    }


def new_manifest(
    created: str | None = None,
    domain: str | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    """Create an unsigned manifest skeleton (not yet schema-valid).

    ``signature`` and ``signed_by`` are added by ``sign``; until then the
    manifest is a working state and fails full schema validation.
    """
    manifest: dict[str, Any] = {
        "schema": "dpp/1.0",
        "created": created or datetime.now(UTC).isoformat().replace("+00:00", "Z"),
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


def read_manifest(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as f:
        manifest = json.load(f)
    if not isinstance(manifest, dict):
        raise TypeError(f"{path}: manifest must be a JSON object")
    return manifest


def write_manifest(manifest: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
        f.write("\n")
