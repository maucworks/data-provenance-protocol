# SPDX-License-Identifier: GPL-3.0-or-later
"""Contract numbers enforced in CI (WP-18).

The grant application promises test coverage >= 80%, fixed
dependencies and no shell injection. These tests fail when the
contract breaks, so CI stays green only while it holds. The coverage
floor itself lives in the CI workflow (``--cov-fail-under=80``);
everything checkable without network lives here.
"""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

SRC = Path(__file__).resolve().parents[1] / "src" / "dpp"
CLI = Path(__file__).resolve().parents[1]
with open(CLI / "pyproject.toml", "rb") as handle:
    PROJECT = tomllib.load(handle)["project"]


def test_no_shell_or_eval_in_src():
    """No eval/exec, no shell=True, no os.system/popen in the CLI.

    The Sigstore backend shells out to ``python -m sigstore`` with an
    argument list and the token in the environment; that call passes
    this test because it never touches a shell.
    """
    offenders: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_bytes(), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name):
                name = func.id
            elif isinstance(func, ast.Attribute):
                name = func.attr
            else:
                continue
            if name in ("eval", "exec"):
                offenders.append(f"{path.name}: {name}() call")
            elif name in ("system", "popen"):
                offenders.append(f"{path.name}: os.{name}() call")
            for keyword in node.keywords:
                if keyword.arg == "shell" and not (
                    isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is False
                ):
                    offenders.append(f"{path.name}: shell=True")
    assert offenders == []


def _pins(lockfile: str) -> dict[str, str]:
    """``name -> version`` pins; every pin must carry hashes."""
    pins: dict[str, str] = {}
    current = ""
    hashes = 0
    for line in (CLI / lockfile).read_text(encoding="utf-8").splitlines():
        if line and not line.startswith((" ", "#")):
            if current:
                assert hashes > 0, f"{lockfile}: {current} has no hashes"
            current = line.split("==")[0].strip()
            pins[current] = line.split("==")[1].strip().split()[0]
            hashes = 0
        elif line.strip().startswith("--hash"):
            hashes += 1
    if current:
        assert hashes > 0, f"{lockfile}: {current} has no hashes"
    return pins


def _wanted(extras: list[str]) -> dict[str, Requirement]:
    wanted = [Requirement(dep) for dep in PROJECT["dependencies"]]
    for extra in extras:
        wanted += [
            Requirement(dep)
            for dep in PROJECT["optional-dependencies"][extra]
        ]
    return {req.name: req for req in wanted}


@pytest.mark.parametrize(
    "lockfile,extras",
    [
        ("requirements.txt", []),
        ("requirements-dev.txt", ["dev"]),
        ("requirements-sigstore.txt", ["sigstore"]),
    ],
)
def test_lockfile_covers_pyproject(lockfile: str, extras: list[str]):
    """Every dependency (plus extras) is pinned, hashed and compatible."""
    pins = _pins(lockfile)
    for name, req in _wanted(extras).items():
        assert name in pins, f"{lockfile} is missing {name}"
        assert Version(pins[name]) in req.specifier, (
            f"{lockfile}: {name}=={pins[name]} does not satisfy {req.specifier}"
        )
