# SPDX-License-Identifier: MIT
"""Artifact path rules (spec logic, no filesystem access).

Path validation that no schema pattern can express (spec, "Artifact
paths"): byte lengths, NFC normalization, and uniqueness under full
Unicode case folding. A collision makes the whole delivery ambiguous
on a case-insensitive file system, so every member of the colliding
group is reported, not only the later one.

Extracted from the GPL CLI verifier in S-1 (logic unchanged, only the
license header and a public function boundary); see
plans/PLAN-DPP-spec-split.md. Builders call :func:`check_paths`
*before* hashing any byte, mirroring ``dpp verify``.
"""

from __future__ import annotations

import unicodedata
from typing import Any

from .casefold import fold

MAX_PATH_BYTES = 1024
MAX_SEGMENT_BYTES = 255

__all__ = [
    "MAX_PATH_BYTES",
    "MAX_SEGMENT_BYTES",
    "check_paths",
    "path_problem",
]


def path_problem(path: str) -> str | None:
    """Return why ``path`` is invalid, or None when it is fine."""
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


def check_paths(artifacts: list[dict[str, Any]]) -> dict[str, str]:
    """Vet every artifact path before any file is touched.

    Returns a mapping of path to problem. Paths that fail a rule and
    paths that collide with another path under case folding are all
    reported, so callers can fail without reading a single byte.
    """
    problems: dict[str, str] = {}
    groups: dict[str, list[str]] = {}
    for artifact in artifacts:
        path = artifact["path"]
        if (problem := path_problem(path)) is not None:
            problems[path] = problem
        groups.setdefault(fold(path), []).append(path)
    for members in groups.values():
        if len(members) > 1:
            for path in members:
                problems[path] = (
                    "duplicate path"
                    if len(set(members)) == 1
                    else f"path collides with another path ({', '.join(sorted(set(members)))})"
                )
    return problems
