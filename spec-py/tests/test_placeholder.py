# SPDX-License-Identifier: MIT
"""S-0 placeholder: the package imports and versions correctly.

Replaced by vector-driven tests in S-1/S-3
(plans/PLAN-DPP-spec-split.md).
"""

from dpp_spec import __version__


def test_version() -> None:
    assert __version__ == "1.0.0"
