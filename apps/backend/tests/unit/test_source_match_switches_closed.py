# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""No route registers a match service or turns source matching on yet.

A scan asks whether it is to be matched, and a result can be read. The services
that change the answer have no route. The change that adds one brings the
screens and the documentation, and replaces this test.
"""

from __future__ import annotations

import ast
from pathlib import Path

import main

BACKEND = Path(__file__).resolve().parents[2]
UNCONNECTED = {"source_match_registration", "source_match_projects", "source_match_plan"}


def _imported(tree: ast.AST) -> set[str]:
    """The services a module imports, in any of the three spellings."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names |= {node.module} | {f"{node.module}.{a.name}" for a in node.names}
    return {name.split(".")[1] for name in names if name.startswith("services.")}


def test_the_three_spellings_are_seen() -> None:
    for source in (
        "import services.source_match_plan",
        "from services import source_match_plan",
        "def f():\n    from services.source_match_plan import plan_match",
    ):
        assert _imported(ast.parse(source)) & UNCONNECTED == {"source_match_plan"}, source


def test_only_a_scan_asks_and_no_route_changes_anything() -> None:
    users: dict[str, set[str]] = {}
    seen = 0
    for path in BACKEND.rglob("*.py"):
        relative = path.relative_to(BACKEND)
        if relative.parts[0] in ("tests", "alembic") or relative.parts[0].startswith("."):
            continue
        seen += 1
        used = _imported(ast.parse(path.read_text(encoding="utf-8"))) & UNCONNECTED
        if used:
            users[relative.as_posix()] = used
    assert seen > 300
    assert users == {
        "services/source_match_projects.py": {"source_match_registration"},
        # Decides on a request to release evidence, which no route opens.
        "services/change_request_service.py": {"source_match_projects"},
        # The engine task reads the switches.
        "tasks/scan_source.py": {"source_match_plan"},
        "tasks/scan_source_bomlens.py": {"source_match_plan"},
        "tasks/source_match_run.py": {"source_match_plan"},
    }


def test_the_only_route_reads() -> None:
    paths = main.app.openapi()["paths"]
    assert len(paths) > 100
    named = {
        path: set(methods)
        for path, methods in paths.items()
        if "source-match" in path or "source_match" in path
    }
    assert named == {"/v1/projects/{project_id}/source-match": {"get"}}
