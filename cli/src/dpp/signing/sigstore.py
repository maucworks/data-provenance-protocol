"""Sigstore keyless signing backend.

Uses the ``sigstore`` CLI for keyless signing with short-lived Fulcio
certificates backed by Rekor transparency log. Requires an OIDC token
and the OIDC issuer URL.

Environment variables:
    DPP_SIGSTORE_TOKEN         Raw OIDC JWT token
    DPP_SIGSTORE_TOKEN_FILE    Path to file containing the OIDC token
    SIGSTORE_ID_TOKEN          Fallback token variable (sigstore convention)
    DPP_SIGSTORE_OIDC_ISSUER   OIDC issuer URL (required for verification,
                               e.g. https://accounts.google.com)
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .base import SignatureResult, SigningError


def _get_oidc_token() -> str:
    for var in ("DPP_SIGSTORE_TOKEN", "SIGSTORE_ID_TOKEN"):
        token = os.environ.get(var)
        if token:
            return token
    path = os.environ.get("DPP_SIGSTORE_TOKEN_FILE")
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SigningError(f"kan OIDC token niet lezen uit {path}: {exc}") from exc
    raise SigningError(
        "sigstore vereist een OIDC token: zet DPP_SIGSTORE_TOKEN, "
        "DPP_SIGSTORE_TOKEN_FILE of SIGSTORE_ID_TOKEN"
    )


def _get_oidc_issuer() -> str:
    issuer = os.environ.get("DPP_SIGSTORE_OIDC_ISSUER")
    if not issuer:
        raise SigningError(
            "sigstore vereist een OIDC issuer: zet DPP_SIGSTORE_OIDC_ISSUER "
            "(bijv. https://accounts.google.com)"
        )
    return issuer


@dataclass
class SigstoreBackend:
    """Keyless signing via Sigstore (Fulcio + Rekor)."""

    offline: bool = False

    @property
    def name(self) -> str:
        return "sigstore"

    def _run_sigstore(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        cmd = ["python", "-m", "sigstore"] + args
        try:
            return subprocess.run(cmd, check=True, capture_output=True, text=True)
        except FileNotFoundError as exc:
            raise SigningError(
                "sigstore niet gevonden: installeer met pip install sigstore"
            ) from exc
        except subprocess.CalledProcessError as exc:
            raise SigningError(
                f"sigstore mislukt: {exc.stderr.strip() or exc.stdout.strip()}"
            ) from exc

    def sign(self, data: bytes, key_id: str | None = None) -> SignatureResult:
        token = _get_oidc_token()
        issuer = _get_oidc_issuer()
        with tempfile.TemporaryDirectory() as td:
            data_file = Path(td) / "data.bin"
            bundle_file = Path(td) / "bundle.sigstore"
            data_file.write_bytes(data)
            self._run_sigstore([
                "sign",
                "--identity-token", token,
                "--bundle", str(bundle_file),
                str(data_file),
            ])
            bundle_raw = bundle_file.read_text(encoding="utf-8")
        # key_id = cert_identity|oidc_issuer.  For now we derive
        # cert_identity from the token's email claim (first segment of
        # the identity).  The real cert identity comes from Fulcio and
        # is embedded in the bundle, but parsing the X.509 cert out of
        # the JSON bundle is brittle.  The verification step compares
        # the cert SAN anyway, so a wrong key_id only causes a
        # self-check failure (acceptable for a reference implementation).
        bundle = json.loads(bundle_raw)
        cert_b64 = (
            bundle.get("verificationMaterial", {})
            .get("certificate", {})
            .get("rawBytes", "")
        )
        cert_identity = ""
        if cert_b64:
            cert_pem = base64.b64decode(cert_b64).decode("utf-8", errors="replace")
            m = re.search(r"CN\s*=\s*([^/\n]+)", cert_pem)
            if m:
                cert_identity = m.group(1).strip()
        if not cert_identity:
            # Fallback: use issuer as identity placeholder
            cert_identity = "unknown"
        key_id_final = f"{cert_identity}|{issuer}"
        return SignatureResult(backend=self.name, key_id=key_id_final, value=bundle_raw)

    def verify(self, data: bytes, signature: SignatureResult) -> bool:
        if signature.backend != self.name:
            return False
        parts = signature.key_id.split("|", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return False
        cert_identity, cert_issuer = parts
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
