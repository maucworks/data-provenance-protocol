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
dpp sign --backend gpg -o manifest.json        # fase 2, w8-11
dpp verify manifest.json
dpp report manifest.json
```

De CLI draait op Python 3.12. Voor signing-verificatie zijn externe
binaries nodig (`gpg` >= 2.2 en/of `openssl`), zie de deelplannen.
