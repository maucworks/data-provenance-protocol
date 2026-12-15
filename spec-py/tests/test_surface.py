# SPDX-License-Identifier: MIT
"""The S-1 surface is importable from the package root."""

import dpp_spec


def test_surface() -> None:
    for name in (
        "MAX_PATH_BYTES",
        "MAX_SAFE_INTEGER",
        "MAX_SEGMENT_BYTES",
        "SCHEMA_COLLECTION",
        "SCHEMA_SERVER",
        "canonical_bytes",
        "canonicalize",
        "check_paths",
        "fold",
        "hash_bytes",
        "hash_counted",
        "hash_stream",
        "load_schema",
        "manifest_id",
        "new_manifest",
        "path_problem",
        "read_manifest",
        "recompute_id",
        "schema_for",
        "validate",
        "write_manifest",
    ):
        assert name in dpp_spec.__all__, name
        assert callable(getattr(dpp_spec, name, None)) or isinstance(
            getattr(dpp_spec, name), (str, int)
        ), name
