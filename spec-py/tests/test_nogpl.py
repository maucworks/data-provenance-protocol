# SPDX-License-Identifier: MIT
"""No GPL-only concept may live in this package (S-1 guard).

`dpp_spec` is MIT so LGPL libraries can import it. Any signing
backend, key handling or trust-policy name here would drag the GPL
boundary into every downstream. This test fails the build if those
names appear, mirroring WP-18 in the CLI.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "dpp_spec"

BANNED_TOKENS = (
    "gpg",
    "gnupg",
    "gnupghome",
    "openssl",
    "sigstore",
    "keyring",
    "privkey",
    "trust",
)

BANNED_IMPORTS = (
    "dpp",  # the GPL CLI package itself (dpp_spec is fine)
    "gnupg",
    "sigstore",
)


def _source_files() -> list[Path]:
    return sorted(SRC.glob("*.py"))


def test_no_banned_tokens_in_source() -> None:
    assert _source_files(), "no source files found"
    for path in _source_files():
        lowered = path.read_text(encoding="utf-8").lower()
        for token in BANNED_TOKENS:
            assert token not in lowered, f"{path.name} mentions {token!r}"


def test_no_banned_imports() -> None:
    for path in _source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in BANNED_IMPORTS, f"{path.name} imports {alias.name!r}"
            elif isinstance(node, ast.ImportFrom):
                if node.module is None or node.level > 0:
                    continue
                top = node.module.split(".")[0]
                assert top not in BANNED_IMPORTS, (
                    f"{path.name} imports from {node.module!r}"
                )
