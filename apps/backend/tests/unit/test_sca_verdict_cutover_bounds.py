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


def test_migration_0111_takes_the_migration_lock_of_env_again() -> None:
    """0111 commits inside its autocommit block, which releases the run's
    migration lock; it takes the same key again (a literal there)."""
    env = (MIGRATION.parents[1] / "env.py").read_text(encoding="utf-8")
    key = next(
        node.value
        for node in ast.walk(ast.parse(env))
        if isinstance(node, ast.Assign)
        and any(getattr(t, "id", None) == "MIGRATION_ADVISORY_LOCK_KEY" for t in node.targets)
    )
    assert isinstance(key, ast.Constant)
    assert f"pg_advisory_xact_lock({key.value})" in MIGRATION.read_text(encoding="utf-8")
