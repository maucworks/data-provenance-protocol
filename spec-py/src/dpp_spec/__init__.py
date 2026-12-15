# SPDX-License-Identifier: MIT
"""DPP spec helpers (MIT).

Single source of truth for building DPP manifests: canonicalization
(RFC 8785/JCS with DPP restrictions), ``manifest_id``, schema
validation, field rules, path and case-fold checks, and stream
hashing. No signing backends, no key handling, no trust policy live
here; the GPL CLI is the only signer.

S-0 scaffold: the surface from ``plans/PLAN-DPP-spec-split.md``
section 1 lands here in S-1.
"""

from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__"]
