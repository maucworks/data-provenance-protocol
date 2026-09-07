"""Signing backend registry.

``get_backend`` returns a backend by name; backends are instantiated
lazily so an unavailable backend only fails when actually used.
"""

from __future__ import annotations

from typing import Any

from .base import SignatureResult, SigningBackend, SigningError
from .gpg import GpgBackend
from .pkcs7 import Pkcs7Backend


def get_backend(name: str, **kwargs: Any) -> SigningBackend:
    if name == "gpg":
        return GpgBackend(gnupg_home=kwargs.get("gnupg_home"))
    if name == "pkcs7":
        return Pkcs7Backend(
            cert_path=kwargs.get("cert_path"),
            key_path=kwargs.get("key_path"),
        )
    if name == "sigstore":
        raise SigningError(
            f"backend {name!r} is nog niet geimplementeerd (volgt in een later milestone)"
        )
    raise SigningError(f"onbekende backend: {name!r}")


__all__ = ["SignatureResult", "SigningBackend", "SigningError", "get_backend"]