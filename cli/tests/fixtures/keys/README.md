# Static GPG test keys (public artifacts only)

Two permanently unusable keys for the key-policy tests. No secret
material lives here on purpose: verification needs only the public
half, and GnuPG refuses to sign with expired or revoked keys anyway,
so a committed secret could never be exercised.

- `expired.*`: RSA key generated under `--faked-system-time
  20200101T000000` with a 1-year lifetime, so it has been expired
  since 2020-12-31. The detached signature over `expired-data.bin`
  was made under `--faked-system-time 20200601T000000`, while the key
  was still valid. Generation is a one-off by a developer; the
  checked-in files are static and deterministic (no clocks, no
  sleeps in the test).
- `revoked.*`: RSA key generated with PGPy, self-certified, used to
  sign `revoked-data.bin`, then revoked with a key-revocation
  signature (`pub:r` in `--list-keys`). GnuPG cannot revoke without
  a TTY, which is why this key was made with a library instead.
  Same one-off rule: the files are static, the secrets never left
  the generating machine.

Both keys are throwaways for `cli/tests/` only (`Expired
<expired@mauc.nl>`, `Revoked <revoked@mauc.nl>`). Never import them
into a real keyring, never trust them, never sign real data with
anything derived from them. Regeneration instructions are in the
WP-01 work notes, not here, to keep this directory to what the
tests read.
