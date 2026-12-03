# dpp CLI

Reference implementation of the Data Provenance Protocol (DPP).

See the specification in `../spec/dpp-specification.org` for the
protocol, and `../AGENTS.md` / `plans/` in the admin repo for the
planning.

## Installation (development)

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
dpp init -o manifest.json
dpp add model.ifc meta/project.json -o manifest.json
dpp sign --backend gpg --signed-by "Name <email>" -o manifest.json
dpp verify manifest.json
dpp report manifest.json
```

`init` and `add` build the manifest up: their output is not schema-valid
until `sign` has added `signed_by` and `signature`. Only the signed
manifest verifies.

The CLI runs on Python 3.12. External binaries: `gpg` >= 2.2 for the `gpg`
backend (older versions are refused with a clear message) and `openssl`
for the `pkcs7` backend (the Sigstore backend, which is experimental,
needs the `sigstore` package). Signing is non-interactive:

- Key without passphrase: works without input.
- Key with passphrase: set `DPP_GPG_PASSPHRASE`; without that var
  `sign` fails immediately with a clear error (no prompt).
- `DPP_GNUPGHOME` points to an alternative keyring (tests/CI).

Create GPG test keys without passphrase like this:

```bash
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Name <email>' rsa2048 sign 1y
```

## Verifying

```bash
dpp verify manifest.json                      # schema, manifest_id, signature, artifacts
dpp verify rev4.json --recursive --predecessor rev3.json     # also follow `supersedes`
dpp verify collection.json --response NAME=body.bin --server-manifest NAME=server.json
dpp verify manifest.json --trust-key <key_id> # accept only this signer
dpp report manifest.json                      # the same checks as JSON
```

Exit codes: `0` verified, `1` failed or operational error, `2` usage error,
`3` incomplete (nothing failed, but a check could not be performed, for
example when the public key is not in the keyring). A valid signature from a
signer you have no policy for is reported, not rejected: `--trust-key`
(gpg and pkcs7 `key_id`) and `--trust-identity` (Sigstore) make it a failure
for any other signer. Artifact files are opened without following symbolic
links; a symbolic link anywhere in a path fails the artifact.

The signed manifests in `../spec/examples/` verify with the published test
keys: import `example-key.pub.asc` into a keyring and point `DPP_GNUPGHOME`
at it (the PKCS#7 example carries its certificate in the signature).

## Sigstore (experimental)

The `sigstore` backend is off unless `DPP_EXPERIMENTAL_SIGSTORE=1` is set;
without it a Sigstore signature is `unverifiable`. It needs the extra
(`pip install -e ".[sigstore]"`). The OIDC token is read from
`DPP_SIGSTORE_TOKEN`, `DPP_SIGSTORE_TOKEN_FILE`, `SIGSTORE_IDENTITY_TOKEN` or
`SIGSTORE_ID_TOKEN`, and passed to the `sigstore` command through the
environment, not on the command line. The backend runs that command with the
same interpreter as the CLI.

The backend has been run end to end against the public Fulcio and Rekor
services with a GitHub Actions workflow identity. `../spec/examples/sigstore/`
holds the signed manifest and its body; its `README.md` gives the identity,
the Rekor log index and the verification command.

## Reproducible installs

`requirements.txt`, `requirements-dev.txt` and `requirements-sigstore.txt` pin
every dependency with hashes (made with `uv pip compile --generate-hashes`):

```bash
pip install --require-hashes -r requirements-dev.txt && pip install --no-deps -e .
```

Regenerate them after changing dependencies in `pyproject.toml`.

## Tests

`pytest` runs the suite. One test runs every schema pattern in both Python and
Node to catch regular-expression differences; set `DPP_REQUIRE_NODE=1` in CI so
that a missing `node` fails instead of skipping it.
