# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every ``security_findings`` column is placed for the merge of unit 2b-03.

The fingerprint recompute folds a row into another only when the row holds
nothing but observations (:func:`services.sca_verdict.carries_judgment`). A
column added later for a verdict or a lifecycle would be lost by such a merge
unless the condition reads it, so each column is listed here as one or the
other, and a new column fails this test until it is placed.
"""

from __future__ import annotations

from models import SecurityFinding
from services.sca_verdict import (
    FINDING_COLUMN_OF,
    IDENTITY_JUDGMENT_COLUMNS,
    MOVED_SNAPSHOT_COLUMNS,
)

#: What a merge may fold into the survivor: the identity, the observation by
#: either path and the bookkeeping. The survivor keeps its own values.
OBSERVATION_COLUMNS = frozenset(
    {
        "id",
        "project_id",
        "check_type",
        "fingerprint",
        "fingerprint_version",
        "fingerprint_basis",
        "tool_family",
        "rule_id",
        "location_uri",
        "start_line",
        "resource_key",
        "snippet_sha256",
        "tool_fingerprints",
        "package_purl",
        "package_ref",
        "vulnerability_ref",
        "raw_inputs",
        "secret_category",
        "severity",
        "first_seen_at",
        "first_seen_run_id",
        "first_seen_baseline_at",
        "last_seen_baseline_at",
        "last_seen_baseline_run_id",
        "last_seen_at",
        "last_seen_run_id",
        "seen_run_count",
        "observed_by",
        "portal_last_seen_at",
        "portal_last_seen_scan_id",
        "created_at",
        "updated_at",
        # The SCA write token (0112): never NULL, so no judgment test can
        # read it, and the survivor keeps its own. A snapshot row relinked to
        # the survivor then holds the survivor's token, a different row's,
        # and an open drawer's save is refused once, as it should be.
        "verdict_changed_at",
        # The stored priority (3-06, 0123): derived, so the survivor keeps
        # its own until the next recompute of the pair rewrites it (in the
        # same transaction on the ingest path, else the daily backfill).
        "priority_tier",
        "priority_key",
        "priority_reasons",
        "priority_model",
        "priority_computed_at",
    }
)
#: Read by the condition as a count or by the recompute itself.
COUNTED_COLUMNS = frozenset({"reopened_count", "sla_paused_days", "active_exception_id"})


def test_every_column_is_an_observation_or_a_judgment() -> None:
    columns = {column.name for column in SecurityFinding.__table__.columns}
    judgment = set(IDENTITY_JUDGMENT_COLUMNS)
    assert not judgment & OBSERVATION_COLUMNS
    assert columns == judgment | OBSERVATION_COLUMNS | COUNTED_COLUMNS


def test_every_moved_verdict_column_is_a_judgment() -> None:
    assert {FINDING_COLUMN_OF[name] for name in MOVED_SNAPSHOT_COLUMNS} <= set(
        IDENTITY_JUDGMENT_COLUMNS
    )
    assert "verdict_status" in IDENTITY_JUDGMENT_COLUMNS
    assert "status" in IDENTITY_JUDGMENT_COLUMNS
