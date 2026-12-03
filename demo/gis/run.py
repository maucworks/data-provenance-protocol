#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""GIS demonstrator prototype (WP-12): PDOK collection with DPP manifest.

Runs a fixed PyGISKit recipe headless, stores one canonical GeoJSON
response body per source layer, assembles a signed dpp-collection
manifest and verifies it. Uses only the PyPI ``dpp`` CLI plus giskit;
the manifest assembly needs nothing but hashlib and a minimal JCS
(ASCII-only), so the bytes are auditable.
"""
# Generated with the assistance of an AI coding tool.

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path


def jcs(value: object) -> str:
    """Minimal JCS for ASCII-only documents (objects, arrays, strings,
    integers, booleans, null)."""
    if isinstance(value, dict):
        return "{" + ",".join(
            f"{jcs(k)}:{jcs(value[k])}" for k in sorted(value.keys())
        ) + "}"
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, str):
        value.encode("ascii")
        return json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if value is None:
        return "null"
    raise ValueError(f"unsupported value: {value!r}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


GPG_KEY_PARAMS = """Key-Type: RSA
Key-Length: 2048
Key-Usage: sign
Name-Real: Onderlegger Demo
Name-Email: demo@mauc.nl
Expire-Date: 1y
%no-protection
%commit
"""

RECIPE_LAYERS = [
    ("bag3d", "bag3d", "lod22"),
    ("pdok", "bgt", "wegdeel"),
    ("pdok", "bgt", "waterdeel"),
]


def ensure_keyring(home: Path) -> str:
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    keys = subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--list-keys",
         "--with-colons"],
        check=False, capture_output=True, text=True,
    ).stdout
    for line in keys.splitlines():
        if line.startswith("fpr"):
            return line.split(":")[9].lower()
    params = home / "keyparams"
    params.write_text(GPG_KEY_PARAMS, encoding="utf-8")
    subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--gen-key",
         str(params)],
        check=True, capture_output=True,
    )
    params.unlink()
    keys = subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), "--list-keys",
         "--with-colons"],
        check=True, capture_output=True, text=True,
    ).stdout
    fingerprint = next(
        line.split(":")[9] for line in keys.splitlines()
        if line.startswith("fpr")
    ).lower()
    print(f"demo signing key: {fingerprint}")
    return fingerprint


def run_dpp(args: list[str], env: dict) -> str:
    out = subprocess.run(
        ["dpp"] + args, check=True, capture_output=True, text=True,
        env=env,
    ).stdout
    print(out.strip())
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lat", type=float, default=51.9270)
    parser.add_argument("--lon", type=float, default=4.4715)
    parser.add_argument("--radius", type=int, default=25)
    parser.add_argument("--out", type=Path, default=Path("delivery"))
    parser.add_argument("--signed-by", default="Onderlegger Demo <demo@mauc.nl>")
    options = parser.parse_args()

    try:
        from giskit.config.discovery import get_provider_config
        from giskit.core.recipe import Recipe
        from giskit.core.runner import RecipeRunner
    except ImportError as exc:
        sys.exit(f"giskit is required for the prototype: {exc}")

    import asyncio

    out = options.out
    responses = out / "responses"
    responses.mkdir(parents=True, exist_ok=True)

    recipe_dict = {
        "name": "dpp-demo-gis",
        "location": {
            "type": "point",
            "value": [options.lon, options.lat],
            "radius": options.radius,
            "crs": "EPSG:4326",
        },
        "datasets": [
            {"provider": p, "service": s, "layers": [layer]}
            for p, s, layer in RECIPE_LAYERS
        ],
        "output": {"path": "demo.gpkg", "format": "gpkg",
                   "crs": "EPSG:28992", "overwrite": True},
    }
    recipe_path = out / "recipe.json"
    recipe_path.write_text(json.dumps(recipe_dict, indent=2), encoding="utf-8")

    async def fetch() -> dict:
        recipe = Recipe.from_file(recipe_path)
        runner = RecipeRunner(recipe, out)
        result = await runner.execute()
        if result is None:
            sys.exit("no data downloaded; check network and services")
        return result[0]

    layers = asyncio.run(fetch())
    fetched_at = datetime.now(UTC).replace(microsecond=0).strftime(
        "%Y-%m-%dT%H:%M:%SZ")

    sources = []
    extensions: dict = {"gis-collection": {"sources": []}}
    for provider, service, layer in RECIPE_LAYERS:
        key = next((k for k in layers if layer in k), None)
        if key is None:
            sys.exit(f"recipe did not return a layer for {layer}")
        gdf = layers[key]
        received = gdf.to_json().encode("utf-8")
        clean = gdf.drop(
            columns=[c for c in gdf.columns if c.startswith("_")],
            errors="ignore",
        )
        body = json.dumps(
            json.loads(clean.to_json()), sort_keys=True,
            separators=(",", ":"), ensure_ascii=True,
        ).encode("utf-8") + b"\n"
        name = f"responses/{service}_{layer}.geojson"
        (out / name).write_bytes(body)
        config = get_provider_config(provider) or {}
        base = (config.get("services", {}).get(service, {}).get("url", "")
                or f"unknown:{provider}/{service}")
        sources.append({
            "name": name,
            "url": f"{base.rstrip('/')}/collections/{layer}",
            "fetch_time": fetched_at,
            "response_hash": f"sha256:{sha256_hex(body)}",
            "response_size": len(body),
        })
        extensions["gis-collection"]["sources"].append({
            "provider": provider,
            "service": service,
            "layer": layer,
            "features": len(gdf),
            "received_hash": f"sha256:{sha256_hex(received)}",
        })
        print(f"source {name}: {len(gdf)} features, "
              f"sha256:{sha256_hex(body)[:16]}...")

    manifest: dict = {
        "schema": "dpp-collection/1.0",
        "created": fetched_at,
        "tool": "onderlegger-demo",
        "session_id": f"demo-{uuid.uuid4().hex[:8]}",
        "sources": sources,
        "extensions": extensions,
        "signed_by": options.signed_by,
    }
    manifest["manifest_id"] = "urn:sha256:" + sha256_hex(
        jcs({k: v for k, v in manifest.items() if k != "manifest_id"})
        .encode("ascii"))
    manifest_path = out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n",
                             encoding="utf-8")

    env = dict(os_environ())
    home = out / ".gnupg"
    env["DPP_GNUPGHOME"] = str(home)
    ensure_keyring(home)
    run_dpp(["sign", "-o", str(manifest_path), "--backend", "gpg",
             "--signed-by", options.signed_by], env)
    verify_args = ["verify", str(manifest_path), "--root", str(out)]
    for source in sources:
        verify_args += ["--response",
                        f"{source['name']}={out / source['name']}"]
    run_dpp(verify_args, env)
    print(f"delivery in {out.resolve()}")
    return 0


def os_environ() -> dict:
    import os
    return dict(os.environ)


if __name__ == "__main__":
    raise SystemExit(main())
