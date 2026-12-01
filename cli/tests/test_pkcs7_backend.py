# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the PKCS#7 (CMS) signing backend."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from dpp.signing import SignatureResult, SigningError, get_backend


@pytest.fixture
def self_signed_cert(tmp_path: Path) -> tuple[Path, Path]:
    """Self-signed cert + private key PEM for PKCS#7 tests."""
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "365", "-nodes", "-subj", "/CN=DPP Test",
        ],
        check=True, capture_output=True,
    )
    return cert, key


def test_pkcs7_sign_returns_fingerprint(self_signed_cert: tuple[Path, Path]):
    cert, key = self_signed_cert
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    result = backend.sign(b"hello world")
    assert result.backend == "pkcs7"
    assert len(result.key_id) == 64  # SHA-256 hex
    assert result.value


def test_pkcs7_sign_verify_roundtrip(self_signed_cert: tuple[Path, Path]):
    cert, key = self_signed_cert
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    data = b"provenance test payload"
    signed = backend.sign(data)
    assert backend.verify(data, signed) is True


def test_pkcs7_tamper_detected(self_signed_cert: tuple[Path, Path]):
    cert, key = self_signed_cert
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    signed = backend.sign(b"original")
    assert backend.verify(b"tampered", signed) is False


def test_pkcs7_wrong_backend_rejects(self_signed_cert: tuple[Path, Path]):
    cert, key = self_signed_cert
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    fake = SignatureResult(backend="gpg", key_id="K", value="V")
    assert backend.verify(b"data", fake) is False


def test_pkcs7_missing_cert_fails():
    with pytest.raises(SigningError, match="(?i)certifica"):
        backend = get_backend("pkcs7", cert_path=None, key_path=None)
        backend.sign(b"data")


def test_pkcs7_missing_key_fails(self_signed_cert: tuple[Path, Path]):
    cert, _ = self_signed_cert
    with pytest.raises(SigningError, match="(?i)private key"):
        backend = get_backend("pkcs7", cert_path=str(cert), key_path=None)
        backend.sign(b"data")


def test_pkcs7_empty_key_id_rejected(self_signed_cert: tuple[Path, Path]):
    cert, key = self_signed_cert
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    signed = backend.sign(b"payload")
    unpinned = SignatureResult(backend="pkcs7", key_id="", value=signed.value)
    assert backend.verify(b"payload", unpinned) is False


def test_pkcs7_fingerprint_suffix_rejected(self_signed_cert: tuple[Path, Path]):
    cert, key = self_signed_cert
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    signed = backend.sign(b"payload")
    short = SignatureResult(
        backend="pkcs7", key_id=signed.key_id[-16:], value=signed.value
    )
    assert backend.verify(b"payload", short) is False
