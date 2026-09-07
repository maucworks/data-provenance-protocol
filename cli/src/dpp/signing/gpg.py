"""GPG signing backend (OpenPGP via GnuPG)."""

from __future__ import annotations

import base64
import os
import tempfile
from dataclasses import dataclass

import gnupg  # type: ignore[import-untyped]

from .base import SignatureResult, SigningError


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
            raise SigningError(f"gpg is niet beschikbaar: {exc}") from exc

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
                    "gpg-sleutel is beveiligd met een passphrase; zet DPP_GPG_PASSPHRASE"
                )
            raise SigningError(f"gpg signing mislukt: {detail}")
        key_id_out = signed.fingerprint or signed.key_id or key_id or ""
        if not key_id_out:
            raise SigningError("gpg gaf geen key_id terug")
        value = base64.b64encode(signed.data).decode("ascii")
        return SignatureResult(backend=self.name, key_id=key_id_out, value=value)

    def verify(self, data: bytes, signature: SignatureResult) -> bool:
        if signature.backend != self.name:
            return False
        gpg = self._gpg()
        try:
            sig_bytes = base64.b64decode(signature.value)
        except (ValueError, TypeError) as exc:
            raise SigningError(f"ongeldige base64 signature: {exc}") from exc
        # python-gnupg's verify_data takes a signature *file path*.
        with tempfile.NamedTemporaryFile(suffix=".sig", delete=False) as f:
            f.write(sig_bytes)
            sig_path = f.name
        try:
            verified = gpg.verify_data(sig_path, data)
        finally:
            os.unlink(sig_path)
        if not verified.valid:
            return False
        # If the manifest pins a key, the signing key must match.
        if signature.key_id:
            fingerprint = (verified.fingerprint or "").lower()
            want = signature.key_id.lower()
            if fingerprint and want not in (fingerprint, fingerprint[-16:]):
                return False
        return True