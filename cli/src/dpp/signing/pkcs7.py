# SPDX-License-Identifier: GPL-3.0-or-later
"""PKCS#7 (CMS) signing backend via OpenSSL.

Signs and verifies detached CMS (PKCS#7) signatures with X.509
certificates, suitable for organizations with existing PKI. Uses the
``openssl`` binary so no Python crypto dependency is needed; the cert
is embedded in the detached signature and serves as the verification
key (self-contained, no CA required at verify time).
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .base import SignatureResult, SigningError, Unverifiable

#: Message-digest OIDs (as dotted strings) the verifier accepts as
#: "SHA-256 or stronger" (spec, "PKCS#7 (X.509)").
_ACCEPT_DIGESTS = {
    "2.16.840.1.101.3.4.2.1",  # sha256
    "2.16.840.1.101.3.4.2.2",  # sha384
    "2.16.840.1.101.3.4.2.3",  # sha512
    "2.16.840.1.101.3.4.2.6",  # sha512-256
    "2.16.840.1.101.3.4.2.8",  # sha3-256
    "2.16.840.1.101.3.4.2.9",  # sha3-384
    "2.16.840.1.101.3.4.2.10",  # sha3-512
}
#: Signature-scheme OIDs that are known weak (any digest below SHA-256).
_WEAK_SCHEMES = {
    "1.2.840.113549.1.1.2",  # md2WithRSAEncryption
    "1.2.840.113549.1.1.4",  # md5WithRSAEncryption
    "1.2.840.113549.1.1.5",  # sha1WithRSAEncryption
    "1.3.14.3.2.29",  # sha1WithRSASignature
    "1.2.840.10040.4.3",  # dsa-with-SHA1
    "1.2.840.10045.4.1",  # ecdsa-with-SHA1
    "1.2.840.10045.4.3.1",  # ecdsa-with-SHA224
}


def _digest_oids(sig_bytes: bytes) -> tuple[list[str], list[str]]:
    """Message-digest and outer-signature OIDs of a CMS SignedData.

    Reads ``openssl cms -cmsout -print`` and collects the ``algorithm``
    OIDs that sit under ``digestAlgorithm(s)`` (the message digest the
    spec rule covers) and under ``sig_alg`` (the signer-info signature
    scheme). Anything else in the structure, including the embedded
    certificate's own signature which is not validated with
    ``-noverify``, is out of scope.
    """
    with tempfile.TemporaryDirectory() as td:
        sig_file = Path(td) / "sig.der"
        sig_file.write_bytes(sig_bytes)
        try:
            out = subprocess.run(
                ["openssl", "cms", "-in", str(sig_file), "-inform", "DER",
                 "-cmsout", "-print"],
                check=True, capture_output=True, text=True,
            ).stdout
        except (OSError, subprocess.CalledProcessError):
            return [], []
    digests: list[str] = []
    schemes: list[str] = []
    mode: str | None = None
    for line in out.splitlines():
        stripped = line.strip()
        if stripped in ("digestAlgorithms:", "digestAlgorithm:"):
            mode = "digest"
            continue
        if stripped == "sig_alg:":
            mode = "scheme"
            continue
        match = re.match(r"algorithm:\s*([\w-]+)\s+\(([0-9.]+)\)", stripped)
        if match and mode in ("digest", "scheme"):
            (digests if mode == "digest" else schemes).append(match.group(2))
            if mode == "scheme":
                mode = None
            continue
        if mode == "digest" and not stripped.startswith(("algorithm:", "parameter:")):
            mode = None
    return digests, schemes


def _check_digest_oids(digests: list[str], schemes: list[str]) -> None:
    """Policy over parsed OIDs: raise on anything weaker than SHA-256.

    Unknown outer signature schemes pass: only the message digest is
    normative, and only known-weak schemes are rejected.
    """
    for oid in digests:
        if oid not in _ACCEPT_DIGESTS:
            raise SigningError(
                f"pkcs7 signature digest {oid} is weaker than SHA-256"
            )
    for oid in schemes:
        if oid in _WEAK_SCHEMES:
            raise SigningError(
                f"pkcs7 outer signature scheme {oid} is weaker than SHA-256"
            )


def _check_digest(sig_bytes: bytes) -> None:
    """Reject CMS digests weaker than SHA-256 (spec, "PKCS#7 (X.509)").

    A weaker digest is a failed signature with a reason, never a silent
    pass.
    """
    digests, schemes = _digest_oids(sig_bytes)
    # No digests found means the structure is broken; openssl
    # verification below fails it as invalid (False), not as an error.
    _check_digest_oids(digests, schemes)


@dataclass
class Pkcs7Backend:
    """Detached CMS signing with an X.509 certificate + private key.

    ``cert_path``/``key_path`` point to PEM files (private key may share
    the cert file). Falls back to ``DPP_PKCS7_CERT`` / ``DPP_PKCS7_KEY``
    when not given, so the CLI stays thin.
    """

    cert_path: str | None = None
    key_path: str | None = None

    @property
    def name(self) -> str:
        return "pkcs7"

    def _cert(self) -> Path:
        path = self.cert_path or os.environ.get("DPP_PKCS7_CERT")
        if not path or not Path(path).is_file():
            raise SigningError(
                "pkcs7 requires a certificate (--cert or DPP_PKCS7_CERT)"
            )
        return Path(path)

    def _key(self) -> Path:
        path = self.key_path or os.environ.get("DPP_PKCS7_KEY")
        if not path or not Path(path).is_file():
            raise SigningError(
                "pkcs7 requires a private key (--privkey or DPP_PKCS7_KEY)"
            )
        return Path(path)

    @staticmethod
    def _cert_fingerprint(cert: Path) -> str:
        der = subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-outform", "DER"],
            check=True, capture_output=True,
        ).stdout
        return hashlib.sha256(der).hexdigest()

    def sign(self, data: bytes, key_id: str | None = None) -> SignatureResult:
        cert, key = self._cert(), self._key()
        try:
            with tempfile.TemporaryDirectory() as td:
                data_file = Path(td) / "data.bin"
                sig_file = Path(td) / "sig.der"
                data_file.write_bytes(data)
                subprocess.run(
                    [
                        "openssl", "cms", "-sign", "-binary",
                        "-in", str(data_file),
                        "-signer", str(cert),
                        "-inkey", str(key),
                        "-outform", "DER",
                        "-out", str(sig_file),
                    ],
                    check=True, capture_output=True,
                )
                sig_bytes = sig_file.read_bytes()
        except subprocess.CalledProcessError as exc:
            raise SigningError(f"openssl cms -sign failed: {exc.stderr.decode(errors='replace').strip()}") from exc

        fingerprint = self._cert_fingerprint(cert)
        if key_id and key_id.lower() != fingerprint:
            raise SigningError(
                f"certificate fingerprint {fingerprint} does not match given key_id {key_id}"
            )
        value = base64.b64encode(sig_bytes).decode("ascii")
        return SignatureResult(backend=self.name, key_id=fingerprint, value=value)

    def verify(self, data: bytes, signature: SignatureResult) -> bool:
        if signature.backend != self.name:
            return False
        try:
            sig_bytes = base64.b64decode(signature.value, validate=True)
        except (ValueError, TypeError) as exc:
            raise SigningError(f"invalid base64 signature: {exc}") from exc
        # Digest policy before cryptography: a weak digest fails with
        # a reason even where openssl would only say the signature
        # is invalid.
        _check_digest(sig_bytes)
        try:
            with tempfile.TemporaryDirectory() as td:
                data_file = Path(td) / "data.bin"
                sig_file = Path(td) / "sig.der"
                signer_file = Path(td) / "signer.pem"
                data_file.write_bytes(data)
                sig_file.write_bytes(sig_bytes)
                # -noverify: verify the signature cryptographically without
                # checking the certificate chain (self-contained).
                result = subprocess.run(
                    [
                        "openssl", "cms", "-verify", "-binary",
                        "-in", str(sig_file), "-inform", "DER",
                        "-content", str(data_file),
                        "-noverify", "-signer", str(signer_file),
                        "-out", os.devnull,
                    ],
                    check=False,
                    capture_output=True,
                )
                if result.returncode != 0:
                    return False
                if not signer_file.is_file():
                    return False
                fingerprint = self._cert_fingerprint(signer_file)
        except OSError as exc:
            raise Unverifiable(f"openssl not found: {exc}") from exc

        # No chain validation (-noverify): the signature only proves the
        # bytes belong to the embedded certificate. The key_id pin (full
        # SHA-256 of the DER certificate) is what identifies the signer,
        # so it is mandatory and compared in full.
        return bool(signature.key_id) and fingerprint.lower() == signature.key_id.lower()