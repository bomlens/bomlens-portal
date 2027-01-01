# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which routes there are for source matching, and who may use them.

A route added without a decision on that would let somebody else choose where
the names of a project's files are sent."""

from __future__ import annotations

import main

PROJECT = "/v1/projects/{project_id}/source-match"
ADMIN = "/v1/admin/source-match"


def test_the_routes_are_these() -> None:
    paths = main.app.openapi()["paths"]
    assert len(paths) > 100
    named = {
        path: set(methods)
        for path, methods in paths.items()
        if "source-match" in path or "source_match" in path
    }
    assert named == {
        PROJECT: {"get"},
        f"{PROJECT}/settings": {"get", "put"},
        f"{PROJECT}/release": {"post"},
        f"{PROJECT}/items": {"get"},
        f"{PROJECT}/items/{{item_id}}/files": {"get"},
        f"{PROJECT}/decisions": {"post"},
        f"{PROJECT}/preview": {"post"},
        f"{PROJECT}/bundles/{{bundle_id}}": {"get"},
        f"{PROJECT}/bundles/{{bundle_id}}/confirm": {"post"},
        ADMIN: {"get", "put", "delete"},
        f"{ADMIN}/test": {"post"},
    }


def test_no_answer_has_the_key() -> None:
    schemas = main.app.openapi()["components"]["schemas"]
    given = {
        name: set(schema.get("properties", {}))
        for name, schema in schemas.items()
        if "SourceMatch" in name
    }
    assert "api_key" in given["SourceMatchRegistrationIn"]
    assert [name for name, fields in given.items() if "api_key" in fields] == [
        "SourceMatchRegistrationIn"
    ]
