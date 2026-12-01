# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the Sigstore signing backend (mocked CLI, synthetic certificates)."""

from __future__ import annotations

import base64
import datetime
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from dpp.signing import SignatureResult, SigningError, get_backend
from dpp.signing.sigstore import parse_bundle_identity

EMAIL = "test@mauc.nl"
DEFAULT_SAN = x509.RFC822Name(EMAIL)
URI = "https://github.com/mauc/repo/.github/workflows/ci.yml@refs/heads/main"
ISSUER = "https://accounts.google.com"
OID_V2 = ObjectIdentifier("1.3.6.1.4.1.57264.1.8")
OID_V1 = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")


@pytest.fixture(autouse=True)
def _enable_sigstore(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DPP_EXPERIMENTAL_SIGSTORE", "1")


def _utf8string(text: str) -> bytes:
    raw = text.encode()
    assert len(raw) < 128
    return bytes([0x0C, len(raw)]) + raw


def _make_cert(
    san: x509.GeneralName | None = DEFAULT_SAN,
    issuer_v2: str | None = ISSUER,
    issuer_v1: str | None = None,
) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sigstore-intermediate")])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(minutes=10))
    )
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([san]), critical=True)
    if issuer_v2 is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(OID_V2, _utf8string(issuer_v2)), critical=False
        )
    if issuer_v1 is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(OID_V1, issuer_v1.encode()), critical=False
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _bundle(der: bytes, layout: str = "v03") -> str:
    raw = base64.b64encode(der).decode()
    if layout == "v03":
        material: dict[str, Any] = {"certificate": {"rawBytes": raw}}
    else:
        material = {"x509CertificateChain": {"certificates": [{"rawBytes": raw}]}}
    return json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle", "verificationMaterial": material})


def _mock_sign_with(bundle_json: str, calls: list[Any] | None = None) -> Any:
    def _run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        argv = args[0]
        if calls is not None:
            calls.append((argv, kwargs))
        if "--bundle" in argv:
            Path(argv[argv.index("--bundle") + 1]).write_text(bundle_json, encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    return _run


def _ok(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")


LAYOUTS = ["v03", "v01"]


class TestParseBundleIdentity:
    @pytest.mark.parametrize("layout", LAYOUTS)
    def test_email_san_and_v2_issuer(self, layout: str) -> None:
        assert parse_bundle_identity(_bundle(_make_cert(), layout)) == (EMAIL, ISSUER)

    @pytest.mark.parametrize("layout", LAYOUTS)
    def test_uri_san(self, layout: str) -> None:
        der = _make_cert(san=x509.UniformResourceIdentifier(URI))
        assert parse_bundle_identity(_bundle(der, layout)) == (URI, ISSUER)

    @pytest.mark.parametrize("layout", LAYOUTS)
    def test_v1_issuer_only(self, layout: str) -> None:
        der = _make_cert(issuer_v2=None, issuer_v1=ISSUER)
        assert parse_bundle_identity(_bundle(der, layout)) == (EMAIL, ISSUER)

    def test_missing_san(self) -> None:
        with pytest.raises(SigningError, match="Subject Alternative Name"):
            parse_bundle_identity(_bundle(_make_cert(san=None)))

    def test_san_without_identity(self) -> None:
        der = _make_cert(san=x509.DNSName("example.com"))
        with pytest.raises(SigningError, match="identity"):
            parse_bundle_identity(_bundle(der))

    def test_missing_issuer(self) -> None:
        with pytest.raises(SigningError, match="issuer"):
            parse_bundle_identity(_bundle(_make_cert(issuer_v2=None)))

    def test_garbage_bundle(self) -> None:
        with pytest.raises(SigningError):
            parse_bundle_identity("not json")

    def test_no_certificate(self) -> None:
        with pytest.raises(SigningError, match="no certificate"):
            parse_bundle_identity(json.dumps({"verificationMaterial": {}}))

    def test_garbage_certificate(self) -> None:
        bad = base64.b64encode(b"garbage").decode()
        bundle = json.dumps({"verificationMaterial": {"certificate": {"rawBytes": bad}}})
        with pytest.raises(SigningError):
            parse_bundle_identity(bundle)


class TestSigstoreSigning:
    @pytest.mark.parametrize("layout", LAYOUTS)
    def test_sign_key_id_from_certificate(self, layout: str) -> None:
        bundle = _bundle(_make_cert(), layout)
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="secret-token"),
            patch("subprocess.run", side_effect=_mock_sign_with(bundle)),
        ):
            result = get_backend("sigstore").sign(b"hello")
        assert result.backend == "sigstore"
        assert result.key_id == f"{EMAIL}|{ISSUER}"
        assert "unknown" not in result.key_id
        assert result.value == bundle

    def test_sign_uri_identity(self) -> None:
        bundle = _bundle(_make_cert(san=x509.UniformResourceIdentifier(URI)))
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="tok"),
            patch("subprocess.run", side_effect=_mock_sign_with(bundle)),
        ):
            result = get_backend("sigstore").sign(b"data")
        assert result.key_id == f"{URI}|{ISSUER}"

    def test_sign_token_not_in_argv(self) -> None:
        calls: list[Any] = []
        bundle = _bundle(_make_cert())
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="secret-token"),
            patch("subprocess.run", side_effect=_mock_sign_with(bundle, calls)),
        ):
            get_backend("sigstore").sign(b"data")
        argv, kwargs = calls[0]
        assert argv[:3] == [sys.executable, "-m", "sigstore"]
        assert "secret-token" not in argv
        assert "--identity-token" not in argv
        assert kwargs["env"]["SIGSTORE_IDENTITY_TOKEN"] == "secret-token"

    def test_sign_accepts_sigstore_identity_token(self) -> None:
        bundle = _bundle(_make_cert())
        with (
            patch.dict(
                "os.environ",
                {
                    "DPP_EXPERIMENTAL_SIGSTORE": "1",
                    "SIGSTORE_IDENTITY_TOKEN": "token-from-ci",
                },
                clear=True,
            ),
            patch("subprocess.run", side_effect=_mock_sign_with(bundle)) as run,
        ):
            get_backend("sigstore").sign(b"data")
        assert run.call_args.kwargs["env"]["SIGSTORE_IDENTITY_TOKEN"] == "token-from-ci"

    def test_sign_fails_without_token(self) -> None:
        with (
            patch.dict("os.environ", {"DPP_EXPERIMENTAL_SIGSTORE": "1"}, clear=True),
            pytest.raises(SigningError, match="OIDC token"),
        ):
            get_backend("sigstore").sign(b"data")

    def test_sign_fails_on_bundle_without_identity(self) -> None:
        bundle = _bundle(_make_cert(san=None))
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="tok"),
            patch("subprocess.run", side_effect=_mock_sign_with(bundle)),
            pytest.raises(SigningError),
        ):
            get_backend("sigstore").sign(b"data")


class TestSigstoreVerification:
    def _sig(self, key_id: str | None = None, layout: str = "v03") -> SignatureResult:
        return SignatureResult(
            backend="sigstore",
            key_id=key_id or f"{EMAIL}|{ISSUER}",
            value=_bundle(_make_cert(), layout),
        )

    @pytest.mark.parametrize("layout", LAYOUTS)
    def test_verify_ok(self, layout: str) -> None:
        with patch("subprocess.run", side_effect=_ok):
            assert get_backend("sigstore").verify(b"data", self._sig(layout=layout)) is True

    def test_verify_passes_identity_and_offline(self) -> None:
        calls: list[Any] = []

        def _run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(args[0])
            return _ok(*args)

        backend = get_backend("sigstore")
        backend.offline = True  # type: ignore[attr-defined]
        with patch("subprocess.run", side_effect=_run):
            assert backend.verify(b"data", self._sig()) is True
        argv = calls[0]
        assert argv[argv.index("--cert-identity") + 1] == EMAIL
        assert argv[argv.index("--cert-oidc-issuer") + 1] == ISSUER
        assert "--offline" in argv

    def test_verify_rejects_identity_mismatch(self) -> None:
        with patch("subprocess.run", side_effect=_ok) as run:
            sig = self._sig(key_id=f"other@mauc.nl|{ISSUER}")
            assert get_backend("sigstore").verify(b"data", sig) is False
            run.assert_not_called()

    def test_verify_rejects_issuer_mismatch(self) -> None:
        with patch("subprocess.run", side_effect=_ok):
            sig = self._sig(key_id=f"{EMAIL}|https://evil.example")
            assert get_backend("sigstore").verify(b"data", sig) is False

    def test_verify_rejects_unparseable_bundle(self) -> None:
        sig = SignatureResult(backend="sigstore", key_id=f"{EMAIL}|{ISSUER}", value="nope")
        with patch("subprocess.run", side_effect=_ok):
            assert get_backend("sigstore").verify(b"data", sig) is False

    def test_verify_rejects_tampered_data(self) -> None:
        def _fail(*args: Any, **kwargs: Any) -> None:
            raise subprocess.CalledProcessError(1, args[0], stderr="verification failed")

        with patch("subprocess.run", side_effect=_fail):
            assert get_backend("sigstore").verify(b"tampered", self._sig()) is False

    def test_verify_wrong_backend_rejects(self) -> None:
        sig = SignatureResult(backend="gpg", key_id="K", value="V")
        assert get_backend("sigstore").verify(b"data", sig) is False

    def test_verify_bad_key_id_format(self) -> None:
        sig = SignatureResult(backend="sigstore", key_id="no-pipe", value="{}")
        assert get_backend("sigstore").verify(b"data", sig) is False

    def test_sign_verify_round_trip(self) -> None:
        bundle = _bundle(_make_cert())
        backend = get_backend("sigstore")
        with (
            patch("dpp.signing.sigstore._get_oidc_token", return_value="tok"),
            patch("subprocess.run", side_effect=_mock_sign_with(bundle)),
        ):
            sig = backend.sign(b"data")
        with patch("subprocess.run", side_effect=_ok):
            assert backend.verify(b"data", sig) is True
