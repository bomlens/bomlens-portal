# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The approvals route answers every lock wait with ``Retry-After`` (2b-08c).

The SCA verdict's own busy refusal (``VulnerabilityBusy``) reaches this
route's renderer from the approval paths and from the findings routes that
reuse it; before unit 2b-08c it was rendered as a 503 without the header.
"""

from __future__ import annotations

import json

from starlette.requests import Request

from api.v1.transition_approvals import _problem_for
from services.transition_approval_service import ApprovalSubjectBusy
from services.vulnerability_service import VulnerabilityBusy, VulnerabilityConflict


def _request() -> Request:
    return Request(
        {"type": "http", "method": "POST", "path": "/v1/transition-approvals", "headers": []}
    )


def test_the_verdicts_busy_refusal_carries_retry_after() -> None:
    response = _problem_for(_request(), VulnerabilityBusy())
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "5"
    assert response.headers["content-type"].startswith("application/problem+json")


def test_the_approvals_busy_refusal_carries_retry_after() -> None:
    response = _problem_for(_request(), ApprovalSubjectBusy("busy"))
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "5"


def test_an_approval_taken_back_for_its_width_carries_none() -> None:
    response = _problem_for(_request(), ApprovalSubjectBusy("too wide", retry=False))
    assert response.status_code == 503
    assert "Retry-After" not in response.headers
    assert json.loads(bytes(response.body))["reason"] == "subject_busy"


def test_a_conflict_carries_none() -> None:
    response = _problem_for(_request(), VulnerabilityConflict("stale"))
    assert response.status_code == 409
    assert "Retry-After" not in response.headers
