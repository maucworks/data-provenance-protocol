# SPDX-License-Identifier: GPL-3.0-or-later
"""Signing backend interface.

A backend signs the canonical manifest byte string and verifies
signatures over it. See the specification, "Signing" section.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class SignatureResult:
    """A signature as stored in a DPP manifest ``signature`` object."""

    backend: str
    key_id: str
    value: str  # base64-encoded signature

    def to_dict(self) -> dict[str, str]:
        return {"backend": self.backend, "key_id": self.key_id, "value": self.value}


class SigningError(Exception):
    """Raised when signing or verification cannot be completed."""


class Unverifiable(SigningError):
    """The check could not be performed (backend or key not available).

    Distinct from an invalid signature: the verifier has no evidence
    either way (spec, "Verification": outcome *unverifiable*).
    """


class SigningBackend(Protocol):
    """A signing backend (gpg, pkcs7, sigstore)."""

    @property
    def name(self) -> str: ...

    def sign(self, data: bytes, key_id: str | None = None) -> SignatureResult:
        """Sign ``data`` (the canonical manifest bytes)."""

    def verify(self, data: bytes, signature: SignatureResult) -> bool:
        """Return True iff ``signature`` is valid over ``data``."""