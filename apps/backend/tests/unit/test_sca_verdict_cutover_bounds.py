# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0111 builds its index inside the migration transaction (2b-10a).

The cutover's time budget, which this file also bounded, went with the
cutover in stage 2b-17.
"""

from __future__ import annotations

import ast
from pathlib import Path

#: Seconds left for the cutover's commit and the save's own work.
MARGIN_SECONDS = 30

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0111_vuln_findings_unlinked_index.py"
)






def test_migration_0111_builds_inside_the_migration_transaction() -> None:
    """0111 must not commit mid-run: an autocommit block (needed by
    ``CONCURRENTLY``) releases the run's migration lock from ``alembic/env.py``
    and lets a second migrator run the same revision."""
    tree = ast.parse(MIGRATION.read_text(encoding="utf-8"))
    names = {
        node.attr if isinstance(node, ast.Attribute) else node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute | ast.Name)
    }
    assert "autocommit_block" not in names
    strings = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    create = [text for text in strings if text.startswith("CREATE INDEX")]
    assert create, "0111 builds its index"
    assert all("CONCURRENTLY" not in text for text in create)
