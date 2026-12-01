# SPDX-License-Identifier: GPL-3.0-or-later
"""Full Unicode case folding for artifact path comparison.

The table is read from ``data/casefold-15.0.0.json``, a copy of
``spec/testvectors/casefold-15.0.0.json``, so that every implementation folds
with the same data and not with its runtime's Unicode tables.
"""

from __future__ import annotations

import json
import unicodedata
from functools import cache
from importlib.resources import files


@cache
def _table() -> dict[int, str]:
    text = (
        files("dpp").joinpath("data/casefold-15.0.0.json").read_text(encoding="utf-8")
    )
    full = json.loads(text)["full"]
    return {
        int(code, 16): "".join(chr(int(cp, 16)) for cp in target)
        for code, target in full.items()
    }


def fold(path: str) -> str:
    """Return the comparison key of ``path``: NFC(fold(NFC(path)))."""
    table = _table()
    folded = "".join(
        table.get(ord(char), char) for char in unicodedata.normalize("NFC", path)
    )
    return unicodedata.normalize("NFC", folded)
