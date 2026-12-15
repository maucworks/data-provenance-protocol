# SPDX-License-Identifier: MIT
"""DPP canonicalization and manifest ID (spec helpers).

This module implements the normative canonicalization rules from the
DPP specification (see spec/dpp-specification.org, "Manifest hash
calculation"): the JSON Canonicalization Scheme, RFC 8785 (JCS). It is
the single source of truth other implementations build on, tested via
the shared test vectors in spec/testvectors/canonicalization-v1.json.

Moved verbatim from the GPL CLI in S-1 (only the license header and
the package path changed); see plans/PLAN-DPP-spec-split.md.

Rules (RFC 8785):
- object keys sorted recursively by UTF-16 code units
- no insignificant whitespace
- strings escaped as in ECMAScript ``JSON.stringify``: ``\\"``, ``\\\\``,
  ``\\b \\f \\n \\r \\t``, other control characters below U+0020 as
  lowercase ``\\u00xx``; everything else is emitted as raw UTF-8
- numbers serialized as ECMAScript ``Number.prototype.toString``
  (shortest round-trip digits)

DPP profile on top of JCS: integers outside the IEEE 754 safe range
(|n| > 2**53 - 1) and non-finite numbers are rejected, as are strings
containing lone surrogates.
"""

from __future__ import annotations

import hashlib
import math
from decimal import Decimal
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _string(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif ch < " ":
            out.append(f"\\u{ord(ch):04x}")
        elif "\ud800" <= ch <= "\udfff":
            raise ValueError("lone surrogate is not valid in canonical JSON")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _number(value: float) -> str:
    """ECMAScript Number-to-string (RFC 8785, section 3.2.2.3)."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError("non-finite float is not valid JSON")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    _, digit_tuple, exp = Decimal(repr(abs(value))).as_tuple()
    digits = "".join(map(str, digit_tuple)).rstrip("0")
    # abs(value) = 0.<digits> * 10**n
    n = len("".join(map(str, digit_tuple))) + int(exp)
    k = len(digits)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * -n + digits
    else:
        e = n - 1
        exp_s = f"e{'+' if e >= 0 else '-'}{abs(e)}"
        body = digits + exp_s if k == 1 else digits[0] + "." + digits[1:] + exp_s
    return sign + body


def canonicalize(value: Any) -> str:
    """Serialize ``value`` to its canonical JSON (RFC 8785) text.

    Returns a ``str``; the canonical byte string is its UTF-8 encoding.
    Hashing is a separate step so callers can choose the digest (the
    manifest uses SHA-256).
    """
    if isinstance(value, dict):
        # UTF-16 code unit order == bytewise order of the UTF-16BE encoding.
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        inner = ",".join(f"{_string(k)}:{canonicalize(v)}" for k, v in items)
        return "{" + inner + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("integer outside the IEEE 754 safe range")
        return str(value)
    if isinstance(value, float):
        return _number(value)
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
