# GIS demonstrator prototype (WP-12)

Collection manifest over open Dutch geo-data, signed and verifiable.
Fetches 3 layers (BAG3D buildings, BGT road and water parts) around a
point in Rotterdam with PyGISKit, stores one canonical GeoJSON body
per source, assembles a `dpp-collection/1.0` manifest, signs it with a
throwaway demo key and verifies it. See `plans/PLAN-DPP-demo-gis.md`
for the full plan; this directory is the running prototype.

## Prerequisites

- Python 3.10-12 with `giskit`, `geopandas`, `shapely`, `pyproj`,
  `httpx` (the app-onderlegger venv has them all).
- `gpg` >= 2.2 for the demo signing key (generated on first run,
  documented as a throwaway).
- `dpp` on PATH: the released `data-provenance-protocol` package
  (0.1.1 or later, for the collection `extensions` field) or an
  editable install of `cli/`.
- Network access to PDOK and 3DBAG (open services, no key).

## Run (about a minute, radius 25 m)

```bash
python demo/gis/run.py --out /tmp/opencode/gisdemo/delivery
```

This fetches, records per-source URL/timestamp/hash, writes
`responses/*.geojson`, `recipe.json` and `manifest.json`, generates
the demo GPG key under `<out>/.gnupg`, signs, and verifies. Expected
tail output (3 Dec 2026):

```text
source responses/bag3d_lod22.geojson: 15 features, sha256:68401757...
source responses/bgt_wegdeel.geojson: 11 features, sha256:236c329d...
source responses/bgt_waterdeel.geojson: 1 features, sha256:62b3ba4b...
delivery/manifest.json: signed with gpg/25a5cbfb...
[ok  ] schema
[ok  ] manifest_id
[ok  ] signature (gpg, 25a5cbfb...)
       signer: Onderlegger Demo <demo@mauc.nl> [...]
[ok  ] source responses/bag3d_lod22.geojson
[ok  ] source responses/bgt_wegdeel.geojson
[ok  ] source responses/bgt_waterdeel.geojson
OK: delivery/manifest.json verifies
```

## Tamper check

Change one byte in a body and re-verify (pass `--response` for each
source, as in `run.py`): the run fails exactly that source with a
hash mismatch; `manifest_id` and `signature` still pass.

## Web check

The same delivery verifies in the web demo as `incomplete`, all
three source checks passing, signature `unverifiable` (browser
policy, documented in `web/README.md`).

## Notes and limits (prototype, not product)

- The per-source `url` is the collection endpoint URL from the
  provider config (tile sub-requests are an implementation detail,
  noted in `extensions` only by feature count). `received_hash` is
  the hash of the layer bytes as received (including giskit
  `_`-columns); `response_hash` covers the stored canonical body.
- The demo key is a throwaway (`demo@mauc.nl`, 1-year expiry,
  generated on first run). Production deliveries use the service
  key, never this one. No secrets are committed.
- `demo/gis/delivery/` style output dirs are yours: pass `--out`
  anywhere; nothing is written into the repo.
