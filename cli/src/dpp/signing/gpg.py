# SPDX-License-Identifier: GPL-3.0-or-later
"""GPG signing backend (OpenPGP via GnuPG)."""

from __future__ import annotations

import base64
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass

import gnupg  # type: ignore[import-untyped]

from .base import SignatureResult, SigningError, Unverifiable

#: OpenPGP hash algorithm numbers (RFC 4880, RFC 9580) the verifier
#: accepts as "SHA-256 or stronger" (spec, "GPG signing").
_STRONG_DIGESTS = {8: "SHA256", 9: "SHA384", 10: "SHA512", 12: "SHA3-256", 14: "SHA3-512"}
_WEAK_DIGESTS = {1: "MD5", 2: "SHA1", 3: "RIPEMD160", 11: "SHA224"}


def _parse_gpg_version(text: str) -> tuple[int, int]:
    """First ``gpg --version`` line to a ``(major, minor)`` pair."""
    first = text.splitlines()[0] if text else ""
    match = re.search(r"(\d+)\.(\d+)", first)
    if not match:
        raise Unverifiable(f"cannot parse gpg version from {first!r}")
    return int(match.group(1)), int(match.group(2))


def _check_gpg_version(gpgbinary: str) -> None:
    try:
        out = subprocess.run(
            [gpgbinary, "--version"], check=True, capture_output=True, text=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise Unverifiable(f"gpg is not available: {exc}") from exc
    if _parse_gpg_version(out) < (2, 2):
        raise Unverifiable(
            f"gpg >= 2.2 is required, found {out.splitlines()[0]!r}"
        )


def _key_problem(key_status: str | None) -> str | None:
    """Reason when GnuPG reports the signing key unusable, else None.

    A revoked key is as unusable as an expired one; both are a *fail*,
    never a silent pass (spec, "GPG signing").
    """
    status = (key_status or "").lower()
    if "expired" in status:
        return "signing key has expired"
    if "revoked" in status:
        return "signing key was revoked"
    return None


def _signature_digests(gpgbinary: str, sig_path: str) -> list[int]:
    """Hash algorithm numbers of every Signature packet in the file."""
    try:
        out = subprocess.run(
            [gpgbinary, "--batch", "--list-packets", sig_path],
            check=True, capture_output=True, text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    return [int(n) for n in re.findall(r"digest algo (\d+)", out)]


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
            gpg = gnupg.GPG(gnupghome=home)
        except OSError as exc:  # gnupg binary missing
            raise Unverifiable(f"gpg is not available: {exc}") from exc
        _check_gpg_version(gpg.gpgbinary)
        return gpg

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

    def _check_digest(self, gpgbinary: str, sig_bytes: bytes) -> None:
        """Reject signature digests weaker than SHA-256.

        The spec ("GPG signing") requires SHA-256 or stronger; a
        weaker digest is a failed signature with a reason, never a
        silent pass.
        """
        with tempfile.NamedTemporaryFile(suffix=".sig", delete=False) as f:
            f.write(sig_bytes)
            sig_path = f.name
        try:
            algos = _signature_digests(gpgbinary, sig_path)
        finally:
            os.unlink(sig_path)
        if not algos:
            raise SigningError("cannot establish the gpg signature digest")
        for algo in algos:
            if algo in _STRONG_DIGESTS:
                continue
            name = _WEAK_DIGESTS.get(algo, f"unknown algorithm {algo}")
            raise SigningError(
                f"gpg signature digest {name} is weaker than SHA-256"
            )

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
        if (problem := _key_problem(verified.key_status)) is not None:
            raise SigningError(f"signing key problem: {problem}")
        if not verified.valid:
            if "no public key" in (verified.status or "").lower():
                raise Unverifiable(
                    "public key not available in the keyring "
                    f"(key_id {signature.key_id})"
                )
            return False
        self._check_digest(gpg.gpgbinary, sig_bytes)
        # The manifest names the signing key by full fingerprint; short or
        # long key IDs are rejected (collidable), and a missing
        # fingerprint never passes.
        fingerprint = (verified.fingerprint or "").lower()
        want = signature.key_id.lower()
        return bool(fingerprint) and fingerprint == want