"""Tests for the Sigstore signing backend (mocked, no OIDC token required)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from dpp.signing import SignatureResult, SigningError, get_backend

BUNDLE_TEMPLATE = {
    "schemaVersion": "0.1.0",
    "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
    "verificationMaterial": {
        "certificate": {
            "rawBytes": "",  # filled by fixture
        },
        "tlogEntries": [],
    },
    "dsseEnvelope": {
        "payloadType": "application/vnd.in-toto+json",
        "payload": "",
        "signatures": [{"keyid": "", "sig": ""}],
    },
}


def _fake_cert_pem(cn: str = "DPP Test <test@mauc.nl>") -> str:
    return (
        "-----BEGIN CERTIFICATE-----\n"
        f"MIIBkTCB+wIUKFkBAjA {cn}\n"
        "-----END CERTIFICATE-----\n"
    )


def _fake_bundle(cn: str = "DPP Test <test@mauc.nl>") -> str:
    import base64
    b = dict(BUNDLE_TEMPLATE)
    b["verificationMaterial"]["certificate"]["rawBytes"] = (
        base64.b64encode(_fake_cert_pem(cn).encode()).decode()
    )
    return json.dumps(b)


def _mock_sigstore_sign(*args, **kwargs):
    """Simulate ``python -m sigstore sign`` by writing a bundle file."""
    argv = args[0] if args else kwargs.get("args", [])
    bundle_path = None
    for i, a in enumerate(argv):
        if a == "--bundle" and i + 1 < len(argv):
            bundle_path = argv[i + 1]
    if bundle_path:
        Path(bundle_path).write_text(_fake_bundle(), encoding="utf-8")
    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


def _mock_sigstore_verify(*args, **kwargs):
    """Simulate ``python -m sigstore verify identity`` succeeding."""
    return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")


class TestSigstoreSigning:
    """Signing tests use a fake bundle (no OIDC/network)."""

    def test_sign_returns_key_id_with_issuer(self):
        backend = get_backend("sigstore")
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="fake-token"),
            patch("dpp.signing.sigstore._get_oidc_issuer", return_value="https://example.com"),
            patch("subprocess.run", side_effect=_mock_sigstore_sign),
        ):
            result = backend.sign(b"hello", key_id=None)
        assert result.backend == "sigstore"
        assert "|https://example.com" in result.key_id
        assert result.value  # JSON bundle

    def test_sign_uses_custom_issuer(self):
        backend = get_backend("sigstore")
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="tok"),
            patch("dpp.signing.sigstore._get_oidc_issuer", return_value="https://custom.idp"),
            patch("subprocess.run", side_effect=_mock_sigstore_sign),
        ):
            result = backend.sign(b"data")
        assert "https://custom.idp" in result.key_id

    def test_sign_fails_without_token(self):
        backend = get_backend("sigstore")
        with (
            patch.dict("os.environ", {}, clear=True),
            pytest.raises(SigningError, match="OIDC token"),
        ):
            backend.sign(b"data")

    def test_sign_fails_without_issuer(self):
        backend = get_backend("sigstore")
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="tok"),
            patch("dpp.signing.sigstore._get_oidc_issuer", side_effect=SigningError("no issuer")),
            pytest.raises(SigningError),
        ):
            backend.sign(b"data")


class TestSigstoreVerification:
    """Verification tests mock the sigstore CLI."""

    def test_verify_ok(self):
        backend = get_backend("sigstore")
        sig = SignatureResult(
            backend="sigstore",
            key_id="test@mauc.nl|https://accounts.google.com",
            value=_fake_bundle(),
        )
        with patch("subprocess.run", side_effect=_mock_sigstore_verify):
            assert backend.verify(b"data", sig) is True

    def test_verify_rejects_tampered_data(self):
        def _fail_verify(*args, **kwargs):
            raise subprocess.CalledProcessError(1, args[0], stderr="verification failed")
        backend = get_backend("sigstore")
        sig = SignatureResult(
            backend="sigstore",
            key_id="test@mauc.nl|https://accounts.google.com",
            value=_fake_bundle(),
        )
        with patch("subprocess.run", side_effect=_fail_verify):
            assert backend.verify(b"tampered", sig) is False

    def test_verify_wrong_backend_rejects(self):
        backend = get_backend("sigstore")
        sig = SignatureResult(backend="gpg", key_id="K", value="V")
        assert backend.verify(b"data", sig) is False

    def test_verify_bad_key_id_format(self):
        backend = get_backend("sigstore")
        sig = SignatureResult(backend="sigstore", key_id="no-pipe", value="{}")
        assert backend.verify(b"data", sig) is False
