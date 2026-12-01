# Sigstore example (real keyless signature)

This directory holds one real DPP delivery signed with Sigstore keyless
signing against the public Sigstore instance (Fulcio and Rekor), not a
synthetic or mocked bundle.

- `body.txt`: the artifact; it records the commit of the signing run.
- `manifest.json`: the manifest with the Sigstore bundle embedded in
  `signature.value`.
- `sign.log`: the signing step's own log from the workflow run.

The signer identity is a GitHub Actions workflow identity:

```text
https://github.com/maucworks/data-provenance-protocol/.github/workflows/sigstore-run.yml@refs/heads/sigstore-run
issuer: https://token.actions.githubusercontent.com
```

The signature was made in workflow run
<https://github.com/maucworks/data-provenance-protocol/actions/runs/46688492505>
on 1 December 2026. The workflow was a one-off on the `sigstore-run` branch
and was removed after the run; the certificate and the Rekor entry are the
durable record. The Rekor entry is permanent:

- log index: `4203300753`
- log ID: `wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=`
- integrated time: `1796141618` (2026-12-01T16:13:38Z)
- entry kind: `hashedrekord` 0.0.1

## Verify

The Sigstore backend is experimental and off by default. With the `sigstore`
extra installed:

```bash
cd spec/examples/sigstore
DPP_EXPERIMENTAL_SIGSTORE=1 dpp verify manifest.json \
  --trust-identity "https://github.com/maucworks/data-provenance-protocol/.github/workflows/sigstore-run.yml@refs/heads/sigstore-run|https://token.actions.githubusercontent.com"
```

Expected result: every check passes, including `trusted signer`, and the
command exits `0`. Verification needs network access to fetch the Sigstore
trust root and the Rekor entry. The backend has an offline mode, but the CLI
does not expose it.

## How it was made

The workflow installed the CLI and `sigstore==4.6.0`, obtained an ambient
OIDC token with `python -m sigstore get-identity-token`, and ran:

```bash
DPP_EXPERIMENTAL_SIGSTORE=1 dpp sign -o manifest.json --backend sigstore
```

The token travelled in `SIGSTORE_IDENTITY_TOKEN`, never on the command line.
The same command can be repeated with another delivery, but every successful
run adds a permanent Rekor entry.
