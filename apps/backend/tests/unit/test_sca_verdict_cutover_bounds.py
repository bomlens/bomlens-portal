# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The cutover ends well before a waiting scan save gives up (2b-10a, S2).

A scan save waits for the pair's judgment lock up to the ingest's wait. A
cutover that held the lock for that long, or longer, would let the save time
out while the cutover commits. The cutover's own budget, plus its wait for
the lock, plus a margin for the commit, stays under the save's wait.
"""

from __future__ import annotations

import ast
from pathlib import Path

from core.config import security_check_ingest_lock_timeout_seconds
from services import sca_verdict_cutover as cutover

#: Seconds left for the cutover's commit and the save's own work.
MARGIN_SECONDS = 30

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0111_vuln_findings_unlinked_index.py"
)


def test_a_cutover_ends_before_a_waiting_save_gives_up() -> None:
    assert (
        cutover.PAIR_SECONDS + cutover.LOCK_TIMEOUT_SECONDS + MARGIN_SECONDS
        < security_check_ingest_lock_timeout_seconds()
    )


def test_the_locks_after_the_judgment_lock_are_bounded_too() -> None:
    assert 0 < cutover.ROW_LOCK_TIMEOUT_SECONDS <= cutover.PAIR_SECONDS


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
