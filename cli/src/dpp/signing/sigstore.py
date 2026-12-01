# SPDX-License-Identifier: GPL-3.0-or-later
"""Sigstore keyless signing backend.

Uses the ``sigstore`` CLI for keyless signing with short-lived Fulcio
certificates backed by Rekor transparency log. Requires an OIDC token
and the OIDC issuer URL.

Environment variables:
    DPP_SIGSTORE_TOKEN         Raw OIDC JWT token
    DPP_SIGSTORE_TOKEN_FILE    Path to file containing the OIDC token
    SIGSTORE_IDENTITY_TOKEN    Fallback token variable (sigstore convention)
    SIGSTORE_ID_TOKEN          Fallback token variable

The signer identity and OIDC issuer are read from the Fulcio certificate in
the bundle. The OIDC token is passed to the sigstore CLI through the
SIGSTORE_IDENTITY_TOKEN environment variable, never through argv.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .base import SignatureResult, SigningError


def _get_oidc_token() -> str:
    for var in ("DPP_SIGSTORE_TOKEN", "SIGSTORE_IDENTITY_TOKEN", "SIGSTORE_ID_TOKEN"):
        token = os.environ.get(var)
        if token:
            return token
    path = os.environ.get("DPP_SIGSTORE_TOKEN_FILE")
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SigningError(f"cannot read OIDC token from {path}: {exc}") from exc
    raise SigningError(
        "sigstore requires an OIDC token: set DPP_SIGSTORE_TOKEN, "
        "DPP_SIGSTORE_TOKEN_FILE or SIGSTORE_IDENTITY_TOKEN"
    )


_OID_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"
_OID_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1"


def _der_utf8string(data: bytes) -> str:
    """Decode a DER UTF8String (tag 0x0c) into text."""
    if len(data) < 2 or data[0] != 0x0C:
        raise SigningError("malformed issuer extension in certificate")
    length = data[1]
    offset = 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or len(data) < 2 + n:
            raise SigningError("malformed issuer extension in certificate")
        length = int.from_bytes(data[2:2 + n], "big")
        offset = 2 + n
    content = data[offset:offset + length]
    if len(content) != length:
        raise SigningError("malformed issuer extension in certificate")
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SigningError("malformed issuer extension in certificate") from exc


def parse_bundle_identity(bundle_json: str) -> tuple[str, str]:
    """Return ``(identity, issuer)`` from the signer certificate in a bundle."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID, ObjectIdentifier
    except ImportError as exc:
        raise SigningError(
            "the 'cryptography' package is required: install dpp[sigstore]"
        ) from exc

    try:
        bundle = json.loads(bundle_json)
    except (json.JSONDecodeError, TypeError) as exc:
        raise SigningError(f"sigstore bundle is not valid JSON: {exc}") from exc
    material = bundle.get("verificationMaterial") if isinstance(bundle, dict) else None
    if not isinstance(material, dict):
        raise SigningError("sigstore bundle has no verificationMaterial")

    raw: object = None
    cert_obj = material.get("certificate")
    if isinstance(cert_obj, dict):
        raw = cert_obj.get("rawBytes")
    if not raw:
        chain = material.get("x509CertificateChain")
        certs = chain.get("certificates") if isinstance(chain, dict) else None
        if isinstance(certs, list) and certs and isinstance(certs[0], dict):
            raw = certs[0].get("rawBytes")
    if not raw or not isinstance(raw, str):
        raise SigningError("sigstore bundle contains no certificate")

    try:
        cert = x509.load_der_x509_certificate(base64.b64decode(raw))
    except ValueError as exc:
        raise SigningError(f"cannot parse certificate in sigstore bundle: {exc}") from exc

    try:
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound as exc:
        raise SigningError("certificate has no Subject Alternative Name") from exc
    assert isinstance(san, x509.SubjectAlternativeName)
    emails = san.get_values_for_type(x509.RFC822Name)
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    identity = emails[0] if emails else (uris[0] if uris else "")
    if not identity:
        raise SigningError("certificate SAN has no email or URI identity")

    issuer = ""
    try:
        ext = cert.extensions.get_extension_for_oid(ObjectIdentifier(_OID_ISSUER_V2))
        issuer = _der_utf8string(ext.value.public_bytes())
    except x509.ExtensionNotFound:
        try:
            ext = cert.extensions.get_extension_for_oid(
                ObjectIdentifier(_OID_ISSUER_V1)
            )
            issuer = ext.value.public_bytes().decode("utf-8")
        except x509.ExtensionNotFound:
            pass
        except UnicodeDecodeError as exc:
            raise SigningError("malformed issuer extension in certificate") from exc
    if not issuer:
        raise SigningError("certificate has no OIDC issuer extension")
    return identity, issuer


@dataclass
class SigstoreBackend:
    """Keyless signing via Sigstore (Fulcio + Rekor)."""

    offline: bool = False

    @property
    def name(self) -> str:
        return "sigstore"

    def _run_sigstore(
        self, args: list[str], extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, "-m", "sigstore"] + args
        env = {**os.environ, **extra_env} if extra_env else None
        try:
            return subprocess.run(
                cmd, check=True, capture_output=True, text=True, env=env
            )
        except FileNotFoundError as exc:
            raise SigningError(
                "sigstore not found: install with pip install sigstore"
            ) from exc
        except subprocess.CalledProcessError as exc:
            raise SigningError(
                f"sigstore failed: {exc.stderr.strip() or exc.stdout.strip()}"
            ) from exc

    def sign(self, data: bytes, key_id: str | None = None) -> SignatureResult:
        token = _get_oidc_token()
        with tempfile.TemporaryDirectory() as td:
            data_file = Path(td) / "data.bin"
            bundle_file = Path(td) / "bundle.sigstore"
            data_file.write_bytes(data)
            self._run_sigstore(
                ["sign", "--bundle", str(bundle_file), str(data_file)],
                extra_env={"SIGSTORE_IDENTITY_TOKEN": token},
            )
            bundle_raw = bundle_file.read_text(encoding="utf-8")
        identity, issuer = parse_bundle_identity(bundle_raw)
        return SignatureResult(
            backend=self.name, key_id=f"{identity}|{issuer}", value=bundle_raw
        )

    def verify(self, data: bytes, signature: SignatureResult) -> bool:
        if signature.backend != self.name:
            return False
        parts = signature.key_id.rsplit("|", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return False
        cert_identity, cert_issuer = parts
        try:
            bundle_identity, bundle_issuer = parse_bundle_identity(signature.value)
        except SigningError:
            return False
        if (bundle_identity, bundle_issuer) != (cert_identity, cert_issuer):
            return False
        with tempfile.TemporaryDirectory() as td:
            data_file = Path(td) / "data.bin"
            bundle_file = Path(td) / "bundle.sigstore"
            data_file.write_bytes(data)
            bundle_file.write_text(signature.value, encoding="utf-8")
            args = [
                "verify", "identity",
                "--bundle", str(bundle_file),
                "--cert-identity", cert_identity,
                "--cert-oidc-issuer", cert_issuer,
            ]
            if self.offline:
                args.append("--offline")
            try:
                self._run_sigstore(args + [str(data_file)])
                return True
            except SigningError:
                return False
