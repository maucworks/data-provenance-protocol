"""DPP canonicalization and manifest ID (reference implementation).

This module implements the normative canonicalization rules from the
DPP specification (see spec/dpp-specification.org, "Manifest hash
calculation"). It is the authoritative reference that other
implementations (CLI, web demo) are tested against via the shared test
vectors in cli/tests/fixtures/vectors/canonicalization-v1.json.

Rules:
- object keys sorted recursively by Unicode code point
- compact separators (``,`` and ``:``), no insignificant whitespace
- UTF-8 output, no ASCII-escaping of non-ASCII characters
- no trailing commas
"""

from __future__ import annotations

import hashlib
import math
from typing import Any


def canonicalize(value: Any) -> str:
    """Serialize ``value`` to its canonical JSON byte-string.

    Returns a ``str``; hashing is a separate step so callers can choose
    the digest (the manifest uses SHA-256).
    """
    if isinstance(value, dict):
        inner = ",".join(
            f"{canonicalize(k)}:{canonicalize(v)}"
            for k, v in sorted(value.items())
        )
        return "{" + inner + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, str):
        return '"' + value + '"'
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        # JSON numbers: reject non-finite to keep hashing deterministic.
        if math.isnan(value) or math.isinf(value):
            raise ValueError("non-finite float is not valid JSON")
        return repr(value)
    raise TypeError(f"unsupported type for canonical JSON: {type(value)!r}")


def manifest_id(manifest: dict[str, Any]) -> str:
    """Compute the DPP ``manifest_id`` URN for a manifest.

    ``manifest_id`` is a derived field and never part of its own
    preimage: both the ``signature`` field and the ``manifest_id``
    field itself are excluded from the canonical bytes. Removing or
    replacing the signature does not change the ``manifest_id``.
    """
    body = {
        k: v for k, v in manifest.items() if k not in ("signature", "manifest_id")
    }
    canonical = canonicalize(body).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return f"urn:sha256:{digest}"
