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
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .base import SignatureResult, SigningError, Unverifiable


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