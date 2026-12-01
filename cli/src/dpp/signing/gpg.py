# SPDX-License-Identifier: GPL-3.0-or-later
"""GPG signing backend (OpenPGP via GnuPG)."""

from __future__ import annotations

import base64
import os
import tempfile
from dataclasses import dataclass

import gnupg  # type: ignore[import-untyped]

from .base import SignatureResult, SigningError, Unverifiable


@dataclass
class GpgBackend:
    """Sign and verify detached OpenPGP signatures.

    Uses the user's default GnuPG home unless ``gnupg_home`` is given
    or ``DPP_GNUPGHOME`` is set (used by tests and CI). Keys are
    distributed out of band; this backend does not manage keys beyond
    what GnuPG already does.
    """

    gnupg_home: str | None = None

    @property
    def name(self) -> str:
        return "gpg"

    def _gpg(self) -> gnupg.GPG:
        home = self.gnupg_home or os.environ.get("DPP_GNUPGHOME")
        try:
            return gnupg.GPG(gnupghome=home)
        except OSError as exc:  # gnupg binary missing
            raise Unverifiable(f"gpg is not available: {exc}") from exc

    def sign(self, data: bytes, key_id: str | None = None) -> SignatureResult:
        gpg = self._gpg()
        kwargs = {"keyid": key_id} if key_id else {}
        # Loopback pinentry: no interactive agent prompt. The passphrase
        # (if the key has one) comes from DPP_GPG_PASSPHRASE; without it,
        # a passphrase-protected key fails fast with a clear error instead
        # of hanging on a prompt.
        passphrase = os.environ.get("DPP_GPG_PASSPHRASE")
        signed = gpg.sign(
            data,
            detach=True,
            binary=False,  # ASCII-armored detached signature
            passphrase=passphrase,
            extra_args=["--pinentry-mode", "loopback"],
            **kwargs,
        )
        if not signed.data:
            detail = signed.stderr.strip()
            if "Bad passphrase" in detail or "PINENTRY" in detail:
                raise SigningError(
                    "gpg key is protected by a passphrase; set DPP_GPG_PASSPHRASE"
                )
            raise SigningError(f"gpg signing failed: {detail}")
        key_id_out = (signed.fingerprint or signed.key_id or key_id or "").lower()
        if not key_id_out:
            raise SigningError("gpg returned no key_id")
        value = base64.b64encode(signed.data).decode("ascii")
        return SignatureResult(backend=self.name, key_id=key_id_out, value=value)

    def verify(self, data: bytes, signature: SignatureResult) -> bool:
        if signature.backend != self.name:
            return False
        gpg = self._gpg()
        try:
            sig_bytes = base64.b64decode(signature.value, validate=True)
        except (ValueError, TypeError) as exc:
            raise SigningError(f"invalid base64 signature: {exc}") from exc
        # python-gnupg's verify_data takes a signature *file path*.
        with tempfile.NamedTemporaryFile(suffix=".sig", delete=False) as f:
            f.write(sig_bytes)
            sig_path = f.name
        try:
            verified = gpg.verify_data(sig_path, data)
        finally:
            os.unlink(sig_path)
        key_status = (verified.key_status or "").lower()
        if "expired" in key_status or "revoked" in key_status:
            raise SigningError(f"signing key problem: {verified.key_status}")
        if not verified.valid:
            if "no public key" in (verified.status or "").lower():
                raise Unverifiable(
                    "public key not available in the keyring "
                    f"(key_id {signature.key_id})"
                )
            return False
        # The manifest names the signing key by full fingerprint; short or
        # long key IDs are rejected (collidable), and a missing
        # fingerprint never passes.
        fingerprint = (verified.fingerprint or "").lower()
        want = signature.key_id.lower()
        return bool(fingerprint) and fingerprint == want