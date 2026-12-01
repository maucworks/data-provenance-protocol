"""Signing backend registry.

``get_backend`` returns a backend by name; backends are instantiated
lazily so an unavailable backend only fails when actually used.
"""

from __future__ import annotations

from typing import Any

from .base import SignatureResult, SigningBackend, SigningError, Unverifiable
from .gpg import GpgBackend
from .pkcs7 import Pkcs7Backend
from .sigstore import SigstoreBackend


def get_backend(name: str, **kwargs: Any) -> SigningBackend:
    if name == "gpg":
        return GpgBackend(gnupg_home=kwargs.get("gnupg_home"))
    if name == "pkcs7":
        return Pkcs7Backend(
            cert_path=kwargs.get("cert_path"),
            key_path=kwargs.get("key_path"),
        )
    if name == "sigstore":
        return SigstoreBackend(offline=kwargs.get("offline", False))
    raise SigningError(f"unknown backend: {name!r}")


__all__ = [
    "SignatureResult",
    "SigningBackend",
    "SigningError",
    "Unverifiable",
    "get_backend",
]
