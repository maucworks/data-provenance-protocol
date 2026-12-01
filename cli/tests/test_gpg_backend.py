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

from dpp.signing import SigningError, get_backend
from dpp.signing.base import SignatureResult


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
