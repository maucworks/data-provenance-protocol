# DPP spec helpers (`dpp-spec`)

MIT-licensed spec-only helpers for the Data Provenance Protocol.
This package is the single source of truth libraries import when
they *build* DPP manifests: canonicalization (RFC 8785/JCS with DPP
restrictions), `manifest_id`, schema validation against the CC0
schemas, field rules, path and case-fold checks, and stream hashing.
It never signs, never handles keys, and never decides trust.

License map: the specification text, schemas and test vectors in
`../spec/` are CC0-1.0; this package is MIT; the reference CLI in
`../cli/` (`data-provenance-protocol`) is GPL-3.0-or-later and is the
only signer (`dpp sign`) and trust decider; the web demo in `../web/`
is MIT. LGPL libraries such as `ifckit` may depend on this MIT
package (permitted direction) but must never import the GPL CLI:
signing crosses the process boundary as files via `dpp sign`
(see `196-ifckit-admin/AGENTS.md`: no GPL code links into LGPL
libraries; precedent CreaBIM).

Status: S-0 scaffold (see `plans/PLAN-DPP-spec-split.md`). No moved
logic yet; the surface lands in S-1.

## Install

```sh
pip install -e spec-py[dev]
```

Python 3.12 required.

## Checks

```sh
cd spec-py
ruff check src tests
mypy --strict src
PYTHONPATH=src pytest -q
```

Licence: MIT (see `LICENSE`). Schemas and test vectors keep their
CC0-1.0 terms alongside.
