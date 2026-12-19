# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-09: how ``api.v1.policy_gate`` maps a ``CheckResult`` to the wire."""

from __future__ import annotations

import uuid

import pytest

from api.v1.policy_gate import _gate_check, _reason_codes
from services.gate_checks import CheckResult, SeverityCounts
from services.security_check_policy import CheckFieldSource, ResolvedCheckPolicy

GROUP = uuid.uuid4()


def _policy(mode: str = "block") -> ResolvedCheckPolicy:
    return ResolvedCheckPolicy(
        check_type="sast",
        block_severity="high",
        enforcement_mode=mode,
        missing_run_mode="pending",
        commit_status_enforcement_mode="observe",
        commit_status_observe_reason="no_protected_verdict_key",
        sources={
            "block_severity": CheckFieldSource(origin="group", group_id=GROUP),
            "enforcement_mode": CheckFieldSource(origin="organization", floored_group_id=GROUP),
            "missing_run_mode": CheckFieldSource(origin="default"),
        },
    )


@pytest.mark.parametrize(
    ("reason", "truncated", "blocked_by", "codes"),
    [
        (None, False, (), []),
        ("runs_failed", False, (), ["runs_failed"]),
        ("evidence_truncated", True, (), ["evidence_truncated"]),
        # A truncated run that stored every blocking row: judged, but flagged.
        (None, True, (), ["evidence_truncated"]),
        ("commit_unknown", True, (), ["commit_unknown", "evidence_truncated"]),
        (None, False, ("epss", "kev"), ["epss", "kev"]),
    ],
)
def test_reason_codes(
    reason: str | None, truncated: bool, blocked_by: tuple[str, ...], codes: list[str]
) -> None:
    check = CheckResult(
        check_type="sca",
        state="violation",
        verdict="fail",
        policy=_policy(),
        reason=reason,
        evidence_truncated=truncated,
        blocked_by=blocked_by,
    )
    assert _reason_codes(check) == codes


@pytest.mark.parametrize(
    ("mode", "decides"), [("block", True), ("warn", False), ("observe", False)]
)
def test_every_field_reaches_the_wire(mode: str, decides: bool) -> None:
    runs = (uuid.uuid4(), uuid.uuid4())
    check = CheckResult(
        check_type="sast",
        state="violation",
        verdict="fail",
        policy=_policy(mode),
        counts=SeverityCounts(critical=1, high=2, medium=3, low=4, info=5, unknown=6),
        excepted_counts=SeverityCounts(high=7),
        blocking_count=3,
        commit_sha="a" * 40,
        sha_source="caller",
        run_ids=runs,
    )
    wire = _gate_check(check).model_dump(mode="json")
    assert wire == {
        "check_type": "sast",
        "state": "violation",
        "verdict": "fail",
        "decides_overall": decides,
        "counts": {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5, "unknown": 6},
        "excepted_counts": {
            "critical": 0,
            "high": 7,
            "medium": 0,
            "low": 0,
            "info": 0,
            "unknown": 0,
        },
        "excepted_count": 7,
        "blocking_count": 3,
        "policy": {
            "block_severity": "high",
            "enforcement_mode": mode,
            "missing_run_mode": "pending",
            "commit_status_enforcement_mode": "observe",
            "commit_status_observe_reason": "no_protected_verdict_key",
            "sources": {
                "block_severity": {
                    "origin": "group",
                    "group_id": str(GROUP),
                    "floored_group_id": None,
                },
                "enforcement_mode": {
                    "origin": "organization",
                    "group_id": None,
                    "floored_group_id": str(GROUP),
                },
                "missing_run_mode": {
                    "origin": "default",
                    "group_id": None,
                    "floored_group_id": None,
                },
            },
        },
        "scan_id": None,
        "run_ids": [str(r) for r in runs],
        "commit_sha": "a" * 40,
        "sha_source": "caller",
        "reason_codes": [],
    }
