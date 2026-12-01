# SPDX-License-Identifier: CC0-1.0
"""Derive casefold-15.0.0.json from the Unicode CaseFolding-15.0.0.txt file.

Only the common (C) and full (F) statuses are kept. The simple (S) and Turkic
(T) statuses are excluded. C and F never share a code point, so their union is
the full case folding used by the DPP artifact path rule. Run from any
directory:

    python3 spec/testvectors/generate_casefold.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "CaseFolding-15.0.0.txt"
OUTPUT = HERE / "casefold-15.0.0.json"
VERSION = "15.0.0"
SOURCE_SHA256 = "cdd49e55eae3bbf1f0a3f6580c974a0263cb86a6a08daa10fbf705b4808a56f7"
KEPT_STATUSES = ("C", "F")


def main() -> None:
    raw = SOURCE.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SOURCE_SHA256:
        raise SystemExit(f"{SOURCE.name}: SHA-256 {digest} differs from the pinned value")

    full: dict[str, list[str]] = {}
    for line in raw.decode("utf-8").splitlines():
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        code, status, mapping, _ = (field.strip() for field in body.split(";", 3))
        if status not in KEPT_STATUSES:
            continue
        key = f"{int(code, 16):04X}"
        if key in full:
            raise SystemExit(f"duplicate code point {key} in {SOURCE.name}")
        full[key] = [f"{int(cp, 16):04X}" for cp in mapping.split()]

    document = {
        "version": VERSION,
        "source": SOURCE.name,
        "source_sha256": digest,
        "statuses": list(KEPT_STATUSES),
        "full": dict(sorted(full.items(), key=lambda item: int(item[0], 16))),
    }
    OUTPUT.write_text(json.dumps(document, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT.name}: {len(full)} entries")


if __name__ == "__main__":
    main()
