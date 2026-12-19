# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-11: the commit status a set of gate results posts
(``plan_status``), the delivery outcome of a post (``deliver``), and the
``GATE_VERDICTS_ENABLED`` switch and its wiring."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import pytest

from core.config import gate_verdicts_enabled
from integrations.vcs import (
    PostedStatus,
    VcsBadGateway,
    VcsCredential,
    VcsInputError,
    VcsNotFound,
    VcsUnauthorized,
)
from services.gate_checks import CheckResult, SeverityCounts, verdict_of
from services.gate_verdict_posting import (
    DELIVERY_REASONS,
    HOST_STATES,
    POST_TIMEOUT_SECONDS,
    StatusPlan,
    deliver,
    plan_status,
    verdict_sha_source,
)
from services.gate_verdict_service import HEAD_LOCK_TIMEOUT_SECONDS
from services.security_check_policy import ResolvedCheckPolicy
from services.vcs_connection_service import ResolvedPublisher

ROOT = Path(__file__).resolve().parents[4]
SHA = "a" * 40


def gate(
    check_type: str = "sca",
    state: str = "pass",
    *,
    mode: str = "block",
    status_mode: str | None = None,
    missing: str = "failed",
    blocking: int = 0,
    blocked_by: tuple[str, ...] = (),
    sha_source: str | None = None,
    run_ids: tuple[uuid.UUID, ...] = (),
) -> CheckResult:
    policy = ResolvedCheckPolicy(
        check_type=check_type,
        block_severity="critical",
        enforcement_mode=mode,
        missing_run_mode=missing,
        commit_status_enforcement_mode=status_mode or mode,
        commit_status_observe_reason="upload" if status_mode == "observe" else None,
    )
    return CheckResult(
        check_type=check_type,
        state=state,  # type: ignore[arg-type]
        verdict=verdict_of(state, missing),  # type: ignore[arg-type]
        policy=policy,
        counts=SeverityCounts(critical=blocking),
        blocking_count=blocking,
        blocked_by=blocked_by,
        sha_source=sha_source,
        run_ids=run_ids,
    )


# ---------------------------------------------------------------------------
# plan_status
# ---------------------------------------------------------------------------


def test_every_gate_passing_is_success() -> None:
    assert plan_status([gate(), gate("sast", "not_applicable")]) == StatusPlan("success", "Passed")


def test_a_blocking_violation_fails_and_names_the_count() -> None:
    plan = plan_status([gate(state="violation", blocking=3)])
    assert plan == StatusPlan("failure", "Blocked: sca 3 at or above critical")
    assert plan.host_state == "failed"


def test_a_violation_by_another_blocker_names_it() -> None:
    plan = plan_status([gate(state="violation", blocked_by=("forbidden_license", "kev"))])
    assert plan.description == "Blocked: sca forbidden_license, kev"


@pytest.mark.parametrize(
    ("state", "missing", "target", "words"),
    [
        ("no_run", "failed", "failure", "Blocked: sca no completed run"),
        ("no_run", "pending", "pending", "Waiting: sca no completed run"),
        ("processing", "failed", "pending", "Waiting: sca in progress"),
        ("baseline_sha_mismatch", "failed", "failure", "Blocked: sca scan of another commit"),
    ],
)
def test_missing_runs_follow_the_missing_run_mode(
    state: str, missing: str, target: str, words: str
) -> None:
    assert plan_status([gate(state=state, missing=missing)]) == StatusPlan(target, words)


def test_a_failure_wins_over_a_pending() -> None:
    plan = plan_status(
        [gate(state="processing"), gate("secret_detection", "violation", blocking=1)]
    )
    assert plan.target_state == "failure"
    assert "Waiting" not in plan.description


def test_warn_keeps_success_with_a_note() -> None:
    plan = plan_status([gate(state="violation", mode="warn", blocking=2)])
    assert plan == StatusPlan("success", "Passed. Warning: sca 2 at or above critical")


def test_observe_keeps_success_and_counts_what_would_block() -> None:
    plan = plan_status(
        [
            gate(state="violation", mode="observe", blocking=2),
            gate("iac", "no_run", mode="observe"),
        ]
    )
    assert plan.target_state == "success"
    assert plan.description == (
        "Passed. Observed, would block: 2 finding(s); "
        "sca 2 at or above critical; iac no completed run"
    )


def test_the_commit_status_cap_decides_not_the_enforcement_mode() -> None:
    """An upload gate set to block is capped at observe for the status."""
    plan = plan_status([gate("sast", "violation", mode="block", status_mode="observe", blocking=4)])
    assert plan.target_state == "success"
    assert "Observed, would block: 4" in plan.description


def test_a_failure_still_reports_warnings_and_observations() -> None:
    plan = plan_status(
        [
            gate(state="violation", blocking=1),
            gate("sast", "violation", mode="warn", blocking=1),
            gate("iac", "violation", mode="observe", blocking=5),
        ]
    )
    assert plan.description.startswith("Blocked: sca 1 at or above critical. Warning: sast")
    assert "would block: 5" in plan.description


def test_upload_refusals_are_named_only_when_a_run_is_missing() -> None:
    missing = [gate(state="no_run")]
    assert plan_status(missing, [413, 422, 413]).description.endswith(
        "Upload refused: HTTP 413, 422"
    )
    assert "Upload refused" not in plan_status([gate()], [413]).description
    assert "Upload refused" not in plan_status(missing, []).description


def test_descriptions_are_ascii() -> None:
    plan = plan_status([gate(state="violation", blocking=1), gate("iac", "processing")], [500])
    assert plan.description.isascii()


def test_every_target_state_maps_to_an_adapter_state() -> None:
    from integrations.vcs.base import COMMIT_STATES
    from models.gate_verdict import GATE_VERDICT_TARGET_STATES

    assert set(HOST_STATES) == set(GATE_VERDICT_TARGET_STATES)
    assert set(HOST_STATES.values()) <= set(COMMIT_STATES)


def test_the_verdict_sha_source_is_caller_when_an_upload_counts() -> None:
    run = uuid.uuid4()
    sca = gate(sha_source="ref_head")
    assert verdict_sha_source([sca, gate("sast", sha_source="caller", run_ids=(run,))]) == "caller"
    assert verdict_sha_source([sca, gate("sast", sha_source="caller")]) == "ref_head"
    assert verdict_sha_source([gate("sast")]) is None


# ---------------------------------------------------------------------------
# deliver
# ---------------------------------------------------------------------------


class _Adapter:
    def __init__(self, outcome: Any, calls: list[dict[str, Any]]) -> None:
        self.outcome = outcome
        self.calls = calls

    async def __aenter__(self) -> _Adapter:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def post_commit_status(self, **values: Any) -> PostedStatus:
        self.calls.append(values)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        assert isinstance(self.outcome, PostedStatus)
        return self.outcome


def publisher(host_kind: str = "gitlab") -> ResolvedPublisher:
    return ResolvedPublisher(
        credential=VcsCredential(
            host_kind=host_kind,  # type: ignore[arg-type]
            api_base_url="https://host.example/api",
            token="t0ken",
            token_user_id="9",
        ),
        repo_full_name="acme/app",
        project_id=uuid.uuid4(),
    )


async def _deliver(outcome: Any, *, pipeline_id: int | None = 5, host_kind: str = "gitlab") -> Any:
    calls: list[dict[str, Any]] = []
    seen: dict[str, Any] = {}

    def factory(credential: VcsCredential, **kwargs: Any) -> _Adapter:
        seen.update(kwargs)
        return _Adapter(outcome, calls)

    result = await deliver(
        publisher(host_kind),
        commit_sha=SHA,
        status_name="bomlens-portal/app",
        plan=StatusPlan("failure", "Blocked"),
        pipeline_id=pipeline_id,
        adapter_factory=factory,
    )
    return result, calls, seen


async def test_a_post_sends_the_plan_with_a_short_timeout() -> None:
    result, calls, seen = await _deliver(PostedStatus(status=None))
    assert (result.posted, result.response_code, result.attempted) == (True, 201, True)
    assert calls == [
        {
            "repo_full_name": "acme/app",
            "sha": SHA,
            "state": "failed",
            "name": "bomlens-portal/app",
            "description": "Blocked",
            "pipeline_id": 5,
        }
    ]
    assert seen["timeout"] == POST_TIMEOUT_SECONDS < HEAD_LOCK_TIMEOUT_SECONDS


@pytest.mark.parametrize(
    ("error", "reason", "attempted"),
    [
        (VcsUnauthorized("x", response_code=403), "host_unauthorized", True),
        (VcsNotFound("x", response_code=404), "host_not_found", True),
        (VcsBadGateway("x", response_code=502), "host_unavailable", True),
        (VcsBadGateway("ConnectError"), "host_unavailable", True),
        (VcsInputError("bad name"), "host_refused", False),
    ],
)
async def test_a_host_error_is_a_reason_code(
    error: Exception, reason: str, attempted: bool
) -> None:
    result, _, _ = await _deliver(error)
    assert (result.posted, result.reason, result.attempted) == (False, reason, attempted)
    assert result.response_code == getattr(error, "response_code", None)
    assert reason in DELIVERY_REASONS


async def test_no_publisher_and_a_gitlab_post_without_pipeline_send_nothing() -> None:
    result = await deliver(
        None,
        commit_sha=SHA,
        status_name="bomlens-portal/app",
        plan=StatusPlan("success", "Passed"),
        pipeline_id=None,
    )
    assert (result.posted, result.reason, result.attempted) == (False, "no_connection", False)
    result, calls, _ = await _deliver(PostedStatus(status=None), pipeline_id=None)
    assert (result.reason, calls) == ("pipeline_id_required", [])
    result, calls, _ = await _deliver(
        PostedStatus(status=None), pipeline_id=None, host_kind="github"
    )
    assert result.posted and calls[0]["pipeline_id"] is None


async def test_the_same_state_answer_is_posted() -> None:
    result, _, _ = await _deliver(PostedStatus(status=None, unchanged=True))
    assert (result.posted, result.unchanged, result.response_code) == (True, True, 400)


def test_the_delivery_reasons_match_the_response_schema() -> None:
    from typing import get_args

    from schemas.gate_verdict import DeliveryReason

    assert set(get_args(DeliveryReason)) == set(DELIVERY_REASONS)


# ---------------------------------------------------------------------------
# The switch and its wiring
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, False),
        ("", False),
        ("false", False),
        ("no", False),
        ("1", True),
        ("TRUE", True),
        ("yes", True),
        (" on ", True),
    ],
)
def test_the_switch_reads_the_environment(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, expected: bool
) -> None:
    if raw is None:
        monkeypatch.delenv("GATE_VERDICTS_ENABLED", raising=False)
    else:
        monkeypatch.setenv("GATE_VERDICTS_ENABLED", raw)
    assert gate_verdicts_enabled() is expected


@pytest.mark.parametrize(
    ("path", "pattern"),
    [
        (".env.example", r"^# ?GATE_VERDICTS_ENABLED=false"),
        ("docker-compose.yml", r"GATE_VERDICTS_ENABLED: \$\{GATE_VERDICTS_ENABLED:-false\}"),
        ("docker-compose.dev.yml", r"GATE_VERDICTS_ENABLED: \$\{GATE_VERDICTS_ENABLED:-false\}"),
        ("charts/trustedoss/values.yaml", r"gateVerdicts: false"),
        (
            "charts/trustedoss/templates/configmap-env.yaml",
            r"GATE_VERDICTS_ENABLED: \{\{ \.Values\.env\.gateVerdicts",
        ),
        ("charts/trustedoss/README.md", r"env\.gateVerdicts\b"),
        ("docs-site/docs/reference/env-variables.md", r"GATE_VERDICTS_ENABLED"),
        (
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/reference/env-variables.md",
            r"GATE_VERDICTS_ENABLED",
        ),
        ("docs-site/docs/installation/helm.md", r"env\.gateVerdicts\b"),
        (
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/installation/helm.md",
            r"env\.gateVerdicts\b",
        ),
    ],
)
def test_the_switch_is_wired_everywhere(path: str, pattern: str) -> None:
    assert re.search(pattern, (ROOT / path).read_text(), re.MULTILINE), path


def test_the_openapi_cache_is_keyed_on_the_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    from main import app

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    off = set(app.openapi()["paths"])
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    on = set(app.openapi()["paths"])
    assert on - off == {"/v1/projects/{project_id}/gate-verdicts"}
    operation = app.openapi()["paths"]["/v1/projects/{project_id}/gate-verdicts"]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["required"] == ["commit_sha"]
    assert schema["additionalProperties"] is False
