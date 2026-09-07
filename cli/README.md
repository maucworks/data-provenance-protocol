# dpp CLI

Referentie-implementatie van het Data Provenance Protocol (DPP).

Zie de specificatie in `../spec/dpp-specification.org` voor het
protocol, en `../AGENTS.md` / `plans/` in de admin-repo voor de
planning.

## Installatie (development)

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Gebruik

```bash
dpp init -o manifest.json
dpp add model.ifc meta/project.json -o manifest.json
dpp sign --backend gpg --signed-by "Naam <email>" -o manifest.json
dpp verify manifest.json
dpp report manifest.json
```

De CLI draait op Python 3.12. Voor signing-verificatie is `gpg` >= 2.2
nodig. Signing is non-interactief:

- Sleutel zonder passphrase: werkt zonder input.
- Sleutel met passphrase: zet `DPP_GPG_PASSPHRASE`; zonder die var
  faalt `sign` direct met een duidelijke fout (geen prompt).
- `DPP_GNUPGHOME` wijst naar een alternatieve keyring (tests/CI).

GPG-testkeys zonder passphrase maak je zo:

```bash
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Naam <email>' rsa2048 sign 1y
```
