# Changelog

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
