#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Fail if any requirement id from requirements.json is missing from
COVERAGE.md, or if COVERAGE.md names an id that no longer exists."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SPEC = Path(__file__).resolve().parent
INDEX = json.loads((SPEC / "requirements.json").read_text(encoding="utf-8"))
COVERAGE = (SPEC / "COVERAGE.md").read_text(encoding="utf-8")

indexed = {r["id"] for r in INDEX["requirements"]}
mentioned = set(re.findall(r"\bR-[0-9a-f]{12}\b", COVERAGE))

missing = sorted(indexed - mentioned)
stale = sorted(mentioned - indexed)
if missing or stale:
    for req_id in missing:
        print(f"COVERAGE.md is missing requirement {req_id}", file=sys.stderr)
    for req_id in stale:
        print(f"COVERAGE.md names unknown requirement {req_id}", file=sys.stderr)
    sys.exit(1)
print(f"COVERAGE.md covers all {len(indexed)} requirements")
