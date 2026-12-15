# SPDX-License-Identifier: MIT
"""DPP spec helpers (MIT).

Single source of truth for building DPP manifests: canonicalization
(RFC 8785/JCS with DPP restrictions), ``manifest_id``, schema
validation, field rules, path and case-fold checks, and stream
hashing. No signing backends, no key handling, no signer-acceptance
rules live here; the GPL CLI is the only signer.

S-1 status: the surface from ``plans/PLAN-DPP-spec-split.md``
section 1 has landed (see ``canonical.py``, ``casefold.py``,
``paths.py``, ``manifest.py``).
"""

from __future__ import annotations

from .canonical import MAX_SAFE_INTEGER, canonicalize, manifest_id
from .casefold import fold
from .manifest import (
    SCHEMA_COLLECTION,
    SCHEMA_SERVER,
    canonical_bytes,
    hash_bytes,
    hash_counted,
    hash_stream,
    load_schema,
    new_manifest,
    read_manifest,
    recompute_id,
    schema_for,
    validate,
    write_manifest,
)
from .paths import MAX_PATH_BYTES, MAX_SEGMENT_BYTES, check_paths, path_problem

__version__ = "1.0.1"

__all__ = [
    "MAX_PATH_BYTES",
    "MAX_SAFE_INTEGER",
    "MAX_SEGMENT_BYTES",
    "SCHEMA_COLLECTION",
    "SCHEMA_SERVER",
    "__version__",
    "canonical_bytes",
    "canonicalize",
    "check_paths",
    "fold",
    "hash_bytes",
    "hash_counted",
    "hash_stream",
    "load_schema",
    "manifest_id",
    "new_manifest",
    "path_problem",
    "read_manifest",
    "recompute_id",
    "schema_for",
    "validate",
    "write_manifest",
]
