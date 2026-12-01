# SPDX-License-Identifier: GPL-3.0-or-later
"""Manifest loading, schema validation, artifact hashing and helpers.

The DPP manifest lives as JSON next to the data it covers (in-band
discovery). Functions here keep the CLI domain-agnostic: artifacts are
only ``path`` + ``hash`` + optional ``size``, never domain fields.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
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


def _schema_path(name: str) -> Traversable:
    """Locate a JSON schema bundled with the package (see ``dpp/schemas``)."""
    resource = files("dpp").joinpath("schemas", name)
    if not resource.is_file():
        raise FileNotFoundError(f"schema {name!r} is not bundled with dpp")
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


def hash_file(path: Path, algo: str = "sha256") -> str:
    return f"{algo}:" + _digest(path, algo)


def _digest(path: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ArtifactOpenError(Exception):
    """A file named by a manifest cannot be opened safely."""


def _open_at(name: str, flags: int, dir_fd: int) -> int:
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            try:
                if stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode):
                    raise ArtifactOpenError("symbolic link not allowed") from exc
            except OSError:
                pass
            raise ArtifactOpenError("not a directory") from exc
        if exc.errno == errno.ENOENT:
            raise ArtifactOpenError("missing file") from exc
        raise ArtifactOpenError(f"cannot open: {exc.strerror}") from exc


def open_regular_file(root: Path, rel: str) -> IO[bytes]:
    """Open ``rel`` below ``root`` without following symbolic links.

    Every component is opened relative to the previous directory
    descriptor with ``O_NOFOLLOW``, so a path cannot be swapped for a
    symbolic link between a check and the open: check and open are one
    operation. Only regular files are returned; FIFOs and devices are
    refused after ``fstat`` and never read.
    """
    parts = rel.split("/")
    if rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise ArtifactOpenError("invalid path")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        raise ArtifactOpenError(f"cannot open delivery root: {exc.strerror}") from exc
    try:
        for part in parts[:-1]:
            next_fd = _open_at(part, dir_flags, dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        fd = _open_at(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd
        )
    finally:
        os.close(dir_fd)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ArtifactOpenError("not a regular file")
    return os.fdopen(fd, "rb")


def hash_counted(
    source: Path | IO[bytes], algo: str, limit: int | None = None
) -> tuple[str, int, bool]:
    """Hash a file and count the bytes actually read, in one pass.

    Size comes from the bytes that were hashed, never from ``stat``
    (a file can change between the two, and special files report 0).
    With ``limit`` the read stops after ``limit + 1`` bytes, so a file
    larger than declared cannot make the verifier read without bound;
    the third element is then True and the hash is not meaningful.
    """
    if isinstance(source, Path):
        with source.open("rb") as f:
            return hash_counted(f, algo, limit)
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
