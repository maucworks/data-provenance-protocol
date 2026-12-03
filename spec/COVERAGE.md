# Requirement coverage

Every paragraph of `dpp-specification.org` that states a rule with an
RFC 2119 keyword is indexed in `requirements.json` (see
`spec/build-requirements.py`). This file maps each indexed requirement
to the tests that pin it, so an untested rule is visible. `R-*` ids
are content-derived and stable across edits; sections and line numbers
are where the rule lives today.

`spec/check-coverage.py` fails if any requirement id from
`requirements.json` is missing below. Run it in CI next to the
requirements freshness check.

Conventions: `cli/tests/*` run under pytest, `web/tests/*` under
vitest, `vectors/*` are cases in `testvectors/verification-v1.json`
run by both `test_verification_vectors.py` (CLI) and
`verification-vectors.test.ts` (web). "Real run" means a human or CI
run outside the test suite whose evidence is kept in the repo.

## Normative requirements

| ID | Rule (short) | Covered by |
|---|---|---|
| R-51afe91c8fe2 | Artifact path grammar (relative, no traversal, no forbidden characters, no device names) | `test_formats.py` (formats-v1, Python and Node), `test_examples.py` (invalid-artifact-path-traversal rejected), `test_verify_options.py` (traversal example), web `paths.test.ts` and `schema.test.ts`, vectors v8 |
| R-c756b3695e55 | Paths are NFC, byte limits (1024 total, 255 per segment) | `test_formats.py`, web `paths.test.ts` (NFD rejected, 1024/1025 and 255/256 byte boundaries), vectors v9 |
| R-38d7f6b636ef | Full Unicode case folding (C+F, 15.0.0, NFC again, runtime tables forbidden) | `test_casefold.py` (every table entry), web casefold tests, vectors v9 (collision) and v10 (duplicate names) |
| R-c08e1f840b4d | Vet every path before reading any file | `test_verify_options.py` (safe opening: vet-then-read, no TOCTOU), web `artifactChecks` (problems map built before reads), vectors v9 |
| R-05468f32d30b | No symlink following, regular files only, check-and-open as one operation; vacuous for supplied files, where vetting, counting and exact matching still apply | `test_verify_options.py` (symlink refusal in every component), `test_cli.py` (safe opening). Web: blobs have no links; the S2 sentence (added 3 Dec 2026) states vetting, counting and matching still apply |
| R-6b7ae811af1b | Size is bytes read while hashing, at most size+1 read | Web size tests in `verify.test.ts`, `test_verification_vectors.py` v2-wrong-size (CLI side) |
| R-07f6763173dd | Lowercase hex, strict base64, lowercase key ids, UTF-8 without BOM | `test_formats.py`, strict base64 tests in `test_gpg_backend.py` and `test_pkcs7_backend.py`, web `json.test.ts` and `verify.test.ts` (BOM, duplicate keys), vectors v15 (tampered manifest) |
| R-70cd3e17705f | Timestamps in range, Feb 29 rejected, no epoch conversion | `test_formats.py`, `test_examples.py` (invalid-created-offset rejected), web format tests |
| R-8a22476cd3e9 | No unsafe integers, non-finite numbers, lone surrogates, duplicate keys | `test_canonical_edge.py`, web JSON strictness tests, vectors v7 (unsafe integer fails closed in both) |
| R-1f8abe3f2474 | Integer-token rule (no fraction, no exponent) | `test_canonicalization_vectors.py` (dpp-integer-token-boundary: 6.0, 6e0, -0.0, 1e21, 2^53-1) |
| R-521ce49991bc | UTF-8 without BOM, dup keys and surrogates after unescaping, 1.0 equals 1 | Web `json.test.ts` and `verify.test.ts`, `test_canonical_edge.py`, `test_canonicalization_vectors.py` |
| R-f6714aaf47a2 | JCS vectors normative, implementations reproduce all | `test_canonicalization_vectors.py`, web canonical tests over the same file |
| R-048ad3115781 | Report the established signer; unknown signer is not a failure | `test_verify_options.py` (signer reported, trust policy), vectors (trusted signer rows) |
| R-51c33bec7d45 | signed_by is a free-form claim; report as claimed, never as proof | Web `verify.test.ts` (signer shown as claim, "not an established identity"), `test_verify_options.py` (signer reported alongside key_id), cold-reader test WP-17 (both readers set free-form names, both verifiers echo them) |
| R-767fa3150e1f | GPG rules: detached armor, full fingerprint, digest SHA-256+, expired/revoked fail | `test_gpg_backend.py` (roundtrip, fingerprint rules, SHA-1/SHA-512 digests, expired and revoked fixtures, version floor), `test_verify_options.py` (CLI reason surfacing), vectors v1 (gpg) |
| R-c5d71670b715 | PKCS#7 rules: DER CMS, full cert fingerprint, digest SHA-256+ | `test_pkcs7_backend.py` (roundtrip, tamper, SHA-1/SHA-512 digests, policy matrix), vectors v4 |
| R-b1c293a7a725 | Exactly one signature object, one signed_by | `test_examples.py` (invalid-signature-array rejected), schema tests |
| R-0a7db531b022 | failed/incomplete/verified; unverifiable is never pass; unrequested checks listed | Web `summarizeChecks`/`overallOutcome` tests, vectors (all three outcomes on both sides) |
| R-8d2175046f8a | Verification steps in order; lookahead implemented in code where missing | `test_verification_vectors.py` (check order pinned per vector), `test_formats.py` and web `formats.test.ts` plus `schema.test.ts` (pattern parity; both engines support lookahead, so the fallback is not exercised) |
| R-59a805d97909 | Predecessor must be dpp/1.0 and valid; collection cannot chain | `test_verify_options.py` (predecessor required, tampered predecessor fails, collection rejected as predecessor), `test_examples.py` (rev4 points at rev3), web predecessor tests in `verify.test.ts` |
| R-a32b79d01cf9 | Chains terminate; cycles fail | `test_verify_options.py` (stated-id self-loop names the cycle). Unbounded-chain depth bound (`MAX_CHAIN_DEPTH`) is code-inspected, not tested: building 1001 signed manifests is impractical |
| R-b9587d222b96 | Extensions keyed by domain, MAY be multiple, ignored when unknown | `test_examples.py` (manifests carrying `extensions` validate). Domain-aware validation is unimplemented (a MAY), so there is nothing to test |
| R-70714d9f4349 | Collection verification: bodies by name, unique names, sizes, unverifiable unless supplied | `test_verify_options.py` (collection, duplicate and invalid-path names), vectors v10-v14 on both sides |
| R-d0166616a268 | Conformance: parse, hash, verify a normative backend, check artifacts, report | This table as a whole; the vector runners are the conformance suite |
| R-f8c15bbc6061 | Conformance MAY: Sigstore, extensions, chaining, collections | `test_sigstore_backend.py`, chain and collection tests, real Sigstore run in `spec/examples/sigstore/` |

## Informative sections (no conformance claim, tracked so they stay honest)

| ID | Rule (short) | Covered by |
|---|---|---|
| R-8c2195ff55f7 | Sigstore shape (informative) | `test_sigstore_backend.py` (mocked CLI, synthetic certificates), real keyless run verified by the CLI (`spec/examples/sigstore/`, Rekor index 4203300753) |
| R-3296ff3016f4 | Example keys are throwaway and MUST NOT be reused | Inspection, not a test: `spec/examples/` holds only `.pub.asc`/`.pem` public files; private halves destroyed. Test-only secret-free fixtures live under `cli/tests/fixtures/` |
| R-13a531949942 | Vectors normative, implementations MUST agree | The vector runners themselves (`test_verification_vectors.py`, `verification-vectors.test.ts`); disagreements fail loudly |

## Known gaps (accepted or follow-up)

- Unbounded chains: the depth bound is not exercised (see R-a32b79d01cf9).
- Schema lookahead fallback for engines without lookahead: not exercised (both implementations use native regex).
- `dpp-rs`/WASM third implementation: post-grant (`plans/PLAN-DPP-rust.md`).
- Human outside reader: parked; automated cold-reader test is WP-17.
