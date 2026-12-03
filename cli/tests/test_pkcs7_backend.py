# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the PKCS#7 (CMS) signing backend."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from dpp.signing import SignatureResult, SigningError, get_backend
from dpp.signing.pkcs7 import _check_digest_oids, _digest_oids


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


def _cms_sign(cert: Path, key: Path, data: bytes, digest: str, tmp_path: Path) -> bytes:
    """Raw openssl CMS signature with an explicit digest (the backend
    signs with the default, so the weak one is made by hand)."""
    data_file = tmp_path / "payload.bin"
    sig_file = tmp_path / f"{digest.lower()}.der"
    data_file.write_bytes(data)
    subprocess.run(
        ["openssl", "cms", "-sign", "-binary", "-in", str(data_file),
         "-signer", str(cert), "-inkey", str(key), "-md", digest,
         "-outform", "DER", "-out", str(sig_file)],
        check=True, capture_output=True,
    )
    return sig_file.read_bytes()


def test_pkcs7_sha1_digest_fails_with_the_reason(self_signed_cert, tmp_path: Path):
    import base64

    cert, key = self_signed_cert
    raw = _cms_sign(cert, key, b"digest policy payload", "sha1", tmp_path)
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    res = SignatureResult(
        backend="pkcs7", key_id=backend.sign(b"payload").key_id,
        value=base64.b64encode(raw).decode("ascii"),
    )
    with pytest.raises(SigningError, match="(?i)sha1|weaker|1.3.14.3.2.26"):
        backend.verify(b"digest policy payload", res)


def test_pkcs7_sha512_digest_is_accepted(self_signed_cert, tmp_path: Path):
    import base64

    cert, key = self_signed_cert
    raw = _cms_sign(cert, key, b"digest policy payload", "sha512", tmp_path)
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    res = SignatureResult(
        backend="pkcs7", key_id=backend.sign(b"payload").key_id,
        value=base64.b64encode(raw).decode("ascii"),
    )
    assert backend.verify(b"digest policy payload", res) is True


def test_pkcs7_digest_oids_reads_both_contexts(self_signed_cert, tmp_path: Path):
    cert, key = self_signed_cert
    backend = get_backend("pkcs7", cert_path=str(cert), key_path=str(key))
    raw = backend.sign(b"payload").value
    import base64

    digests, schemes = _digest_oids(base64.b64decode(raw))
    assert digests and all(
        oid == "2.16.840.1.101.3.4.2.1" for oid in digests
    ), digests
    assert not any(oid in schemes for oid in digests)


def test_pkcs7_digest_policy_matrix():
    sha256 = "2.16.840.1.101.3.4.2.1"
    sha512 = "2.16.840.1.101.3.4.2.3"
    rsa_sha256 = "1.2.840.113549.1.1.11"
    rsa_sha1 = "1.2.840.113549.1.1.5"
    # Strong digest, strong or unknown outer scheme: pass.
    _check_digest_oids([sha256], [rsa_sha256])
    _check_digest_oids([sha512], ["1.2.3.4"])
    _check_digest_oids([], [])
    # Weak or unknown message digest: fail.
    with pytest.raises(SigningError, match="(?i)weaker"):
        _check_digest_oids(["1.3.14.3.2.26"], [rsa_sha256])
    with pytest.raises(SigningError, match="(?i)weaker"):
        _check_digest_oids(["9.9.9.9"], [rsa_sha256])
    # Weak outer scheme with a strong digest: fail.
    with pytest.raises(SigningError, match="(?i)weaker"):
        _check_digest_oids([sha256], [rsa_sha1])
