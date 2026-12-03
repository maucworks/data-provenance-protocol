# SPDX-License-Identifier: GPL-3.0-or-later
"""GPG signing backend tests.

Keys are generated passphrase-less with ``gpg --quick-generate-key``
(loopback + batch): deterministic and free of agent/pinentry friction.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dpp.signing import SigningError, Unverifiable, get_backend
from dpp.signing.base import SignatureResult
from dpp.signing.gpg import (
    _check_gpg_version,
    _key_problem,
    _parse_gpg_version,
)


@pytest.fixture
def gpg_backend(tmp_path: Path):
    homedir = tmp_path / "gnupghome"
    homedir.mkdir(mode=0o700)
    subprocess.run(
        [
            "gpg", "--batch", "--homedir", str(homedir),
            "--pinentry-mode", "loopback", "--passphrase", "",
            "--quick-generate-key", "Test <test@mauc.nl>", "rsa2048", "sign", "1y",
        ],
        check=True,
        capture_output=True,
    )
    return get_backend("gpg", gnupg_home=str(homedir))


@pytest.fixture
def gpg_fingerprint(gpg_backend):
    # A throwaway sign returns the signing fingerprint.
    return gpg_backend.sign(b"probe", key_id=None).key_id


def test_sign_verify_roundtrip(gpg_backend, gpg_fingerprint):
    res = gpg_backend.sign(b"canonical manifest", key_id=gpg_fingerprint)
    assert res.backend == "gpg"
    assert res.key_id == gpg_fingerprint
    assert gpg_backend.verify(b"canonical manifest", res)


def test_verify_rejects_tampered_data(gpg_backend, gpg_fingerprint):
    res = gpg_backend.sign(b"canonical manifest", key_id=gpg_fingerprint)
    assert not gpg_backend.verify(b"canonical manifest + extra byte", res)


def test_verify_rejects_unknown_backend(gpg_backend, gpg_fingerprint):
    res = gpg_backend.sign(b"data", key_id=gpg_fingerprint)
    other = SignatureResult(backend="pkcs7", key_id=res.key_id, value=res.value)
    assert not gpg_backend.verify(b"data", other)


def test_unknown_backend_raises():
    with pytest.raises(SigningError):
        get_backend("bogus")


def test_invalid_base64_signature(gpg_backend):
    bogus = SignatureResult(backend="gpg", key_id="", value="not-base64!")
    with pytest.raises(SigningError):
        gpg_backend.verify(b"data", bogus)

def test_gpg_short_key_id_rejected(gpg_backend, gpg_fingerprint):
    res = gpg_backend.sign(b"payload", key_id=gpg_fingerprint)
    short = SignatureResult(backend="gpg", key_id=gpg_fingerprint[-16:], value=res.value)
    assert gpg_backend.verify(b"payload", short) is False


def test_gpg_empty_key_id_rejected(gpg_backend, gpg_fingerprint):
    res = gpg_backend.sign(b"payload", key_id=gpg_fingerprint)
    unpinned = SignatureResult(backend="gpg", key_id="", value=res.value)
    assert gpg_backend.verify(b"payload", unpinned) is False


def test_gpg_missing_public_key_is_unverifiable(gpg_backend, gpg_fingerprint, tmp_path):
    from dpp.signing.base import Unverifiable

    res = gpg_backend.sign(b"payload", key_id=gpg_fingerprint)
    empty = tmp_path / "empty-home"
    empty.mkdir(mode=0o700)
    other = get_backend("gpg", gnupg_home=str(empty))
    with pytest.raises(Unverifiable):
        other.verify(b"payload", res)


def test_gpg_signature_value_must_be_strict_base64(gpg_backend, gpg_fingerprint):
    res = gpg_backend.sign(b"payload", key_id=gpg_fingerprint)
    assert res.key_id == res.key_id.lower()
    dirty = SignatureResult(backend="gpg", key_id=res.key_id, value=res.value[:8] + "!!" + res.value[8:])
    with pytest.raises(SigningError):
        gpg_backend.verify(b"payload", dirty)


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "keys"


def _fixture_key(home: Path, name: str) -> str:
    """Import a static fixture public key; return its fingerprint."""
    home.mkdir(mode=0o700, exist_ok=True)
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--import",
         str(FIXTURES / f"{name}.pub.asc")],
        check=True, capture_output=True,
    )
    out = subprocess.run(
        ["gpg", "--batch", "--homedir", str(home),
         "--list-keys", "--with-colons"],
        check=True, capture_output=True, text=True,
    ).stdout
    return next(
        line.split(":")[9] for line in out.splitlines() if line.startswith("fpr")
    ).lower()


def _fixture_signature(name: str, fingerprint: str) -> SignatureResult:
    import base64

    value = base64.b64encode(
        (FIXTURES / f"{name}.sig").read_bytes()
    ).decode("ascii")
    return SignatureResult(backend="gpg", key_id=fingerprint, value=value)


def _fixture_data(name: str) -> bytes:
    return (FIXTURES / f"{name}.bin").read_bytes()


def test_gpg_expired_key_fails_with_the_reason(tmp_path: Path):
    # Static fixture: no clocks, no sleeps (see fixtures/keys/README.md).
    home = tmp_path / "expired-home"
    fingerprint = _fixture_key(home, "expired")
    backend = get_backend("gpg", gnupg_home=str(home))
    with pytest.raises(SigningError, match="(?i)expired"):
        backend.verify(
            _fixture_data("expired-data"),
            _fixture_signature("expired-data", fingerprint),
        )


def test_gpg_revoked_key_fails_with_the_reason(tmp_path: Path):
    # Static fixture: gpg cannot revoke without a TTY (see
    # fixtures/keys/README.md), so this key was revoked once with PGPy.
    home = tmp_path / "revoked-home"
    fingerprint = _fixture_key(home, "revoked")
    backend = get_backend("gpg", gnupg_home=str(home))
    with pytest.raises(SigningError, match="(?i)revoked"):
        backend.verify(
            _fixture_data("revoked-data"),
            _fixture_signature("revoked-data", fingerprint),
        )


def _sha_sig(gpg_backend, gpg_fingerprint, tmp_path: Path, digest: str, data: bytes) -> SignatureResult:
    import base64

    sig_path = tmp_path / f"{digest.lower()}.sig"
    data_path = tmp_path / "payload.bin"
    data_path.write_bytes(data)
    subprocess.run(
        ["gpg", "--batch", "--homedir", gpg_backend.gnupg_home,
         "--pinentry-mode", "loopback", "--passphrase", "",
         "--local-user", gpg_fingerprint, "--digest-algo", digest,
         "--detach-sign", "--armor", "--output", str(sig_path), str(data_path)],
        check=True, capture_output=True,
    )
    value = base64.b64encode(sig_path.read_bytes()).decode("ascii")
    return SignatureResult(backend="gpg", key_id=gpg_fingerprint, value=value)


def test_gpg_sha1_digest_fails_with_the_reason(gpg_backend, gpg_fingerprint, tmp_path: Path):
    # The spec requires SHA-256 or stronger; the backend signs with a
    # strong digest by default, so the weak one is made with raw gpg.
    res = _sha_sig(gpg_backend, gpg_fingerprint, tmp_path, "SHA1", b"digest policy payload")
    with pytest.raises(SigningError, match="(?i)SHA1|weaker"):
        gpg_backend.verify(b"digest policy payload", res)


def test_gpg_sha512_digest_is_accepted(gpg_backend, gpg_fingerprint, tmp_path: Path):
    res = _sha_sig(gpg_backend, gpg_fingerprint, tmp_path, "SHA512", b"digest policy payload")
    assert gpg_backend.verify(b"digest policy payload", res) is True


def test_key_problem_maps_gpg_status():
    assert _key_problem("signature expired") == "signing key has expired"
    assert _key_problem("key has expired on 2020-12-31") == "signing key has expired"
    assert _key_problem("KeyRevoked") == "signing key was revoked"
    assert _key_problem("the key was revoked") == "signing key was revoked"
    assert _key_problem(None) is None
    assert _key_problem("valid") is None
    assert _key_problem("") is None


def test_parse_gpg_version():
    assert _parse_gpg_version("gpg (GnuPG) 2.5.24\nlibgcrypt 1.11.2") == (2, 5)
    assert _parse_gpg_version("gpg (GnuPG) 2.2.0") == (2, 2)
    assert _parse_gpg_version("gpg (GnuPG) 1.4.23") == (1, 4)
    with pytest.raises(Unverifiable, match="(?i)version"):
        _parse_gpg_version("no version here")


def test_gpg_below_2_2_is_unverifiable(tmp_path: Path):
    fake = tmp_path / "gpg"
    fake.write_text('#!/bin/sh\necho "gpg (GnuPG) 1.4.23"\n')
    fake.chmod(0o755)
    with pytest.raises(Unverifiable, match="2.2"):
        _check_gpg_version(str(fake))


def test_gpg_missing_binary_is_unverifiable():
    with pytest.raises(Unverifiable, match="(?i)not available"):
        _check_gpg_version("/nonexistent-gpg-binary")
