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

The CLI runs on Python 3.12. For signing verification `gpg` >= 2.2
is required. Signing is non-interactive:

- Key without passphrase: works without input.
- Key with passphrase: set `DPP_GPG_PASSPHRASE`; without that var
  `sign` fails immediately with a clear error (no prompt).
- `DPP_GNUPGHOME` points to an alternative keyring (tests/CI).

Create GPG test keys without passphrase like this:

```bash
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Name <email>' rsa2048 sign 1y
```
