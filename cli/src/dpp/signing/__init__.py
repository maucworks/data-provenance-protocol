# SPDX-License-Identifier: GPL-3.0-or-later
"""Signing backend registry.

``get_backend`` returns a backend by name; backends are instantiated
lazily so an unavailable backend only fails when actually used.
"""

from __future__ import annotations

import os
from typing import Any

from .base import SignatureResult, SigningBackend, SigningError, Unverifiable
from .gpg import GpgBackend
from .pkcs7 import Pkcs7Backend
from .sigstore import SigstoreBackend


SIGSTORE_SWITCH = "DPP_EXPERIMENTAL_SIGSTORE"


def get_backend(name: str, **kwargs: Any) -> SigningBackend:
    if name == "gpg":
        return GpgBackend(gnupg_home=kwargs.get("gnupg_home"))
    if name == "pkcs7":
        return Pkcs7Backend(
            cert_path=kwargs.get("cert_path"),
            key_path=kwargs.get("key_path"),
        )
    if name == "sigstore":
        if os.environ.get(SIGSTORE_SWITCH) != "1":
            raise Unverifiable(
                "the sigstore backend is experimental and disabled; "
                f"set {SIGSTORE_SWITCH}=1 to enable it"
            )
        return SigstoreBackend(offline=kwargs.get("offline", False))
    raise SigningError(f"unknown backend: {name!r}")


__all__ = [
    "SignatureResult",
    "SigningBackend",
    "SigningError",
    "Unverifiable",
    "get_backend",
]
