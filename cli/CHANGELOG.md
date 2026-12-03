# Changelog

## 0.1.1 (3 Dec 2026)

Security and errata release over 0.1.0.

- Digest enforcement in both backends: signatures weaker than
  SHA-256 fail verification with a reason (spec S3). GPG refuses to
  run against gpg < 2.2.
- Key-policy tests: expired and revoked GPG keys fail with a reason;
  static fixtures (public halves only) because GnuPG cannot revoke
  without a TTY.
- End-to-end verification vectors: 18 vectors in
  `spec/testvectors/verification-v1.json` with CLI and web runners
  comparing (check, outcome) pairs.
- Collection manifests accept optional `extensions` (backward
  compatible erratum; the extension model promises it).
- Spec clarifications: symlink rule vacuous for supplied files (S2),
  `signed_by` is a free-form claim, never proof of identity.
- Conformance index: `spec/COVERAGE.md` maps all requirements to
  tests; `check-coverage.py` and a coverage floor of 80 run in CI.
- CI: trusted publishing to PyPI/TestPyPI, GHCR mirror image of the
  web demo, Pages deployment of the `$id` URLs.
- Web demo: inline SVG favicon; Lighthouse 100/100; Playwright
  no-requests-during-verify check.

## 0.1.0 (3 Dec 2026)

First release. Reference CLI for the Data Provenance Protocol (DPP)
spec v1.0: `init`, `add`, `sign`, `verify`, `report` over server-side
and collection manifests, with GPG and PKCS#7 signing, keyless
Sigstore as an experimental extra, and a `supersedes` chain.

Install: `pip install data-provenance-protocol` (provides the `dpp`
command; Python 3.12+). The wheel bundles the JSON schemas and the GPL
licence text; dependencies are hash-pinned in `requirements*.txt`.

### Accepted risks and limitations in 0.1.0

- No outside reviewer has read the spec (parked; recorded risk).
  Automated readers plus the shared vectors are the only review.
- Sigstore is informative in the spec and experimental in the CLI
  (off unless `DPP_EXPERIMENTAL_SIGSTORE=1`); it shells out to the
  `sigstore` command and has no offline mode. It has run once against
  the public Fulcio and Rekor (see `spec/examples/sigstore/`).
- POSIX only: safe opening needs `O_NOFOLLOW`; Windows is unsupported.
- Schema patterns use lookahead; verifiers without lookahead-capable
  engines must implement the rules in code (the spec says so).
- Revoked GPG keys fail verification. Expiry is covered by a
  live-key test; revocation by a static fixture of a really revoked
  key (GnuPG cannot revoke without a TTY, so the fixture was made
  once and its secrets destroyed).
- `gpg` 2.2 or later is required; older versions are refused with a
  clear message rather than trusted.
