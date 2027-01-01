# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-11: the commit status a set of gate results posts
(``plan_status``), the delivery outcome of a post (``deliver``), and the
``GATE_VERDICTS_ENABLED`` switch and its wiring."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast, get_args

import httpx
import pytest

from core.config import (
    gate_verdict_max_concurrent_per_project,
    gate_verdict_rate_limit,
    gate_verdicts_enabled,
)
from integrations.vcs import (
    GitHubAdapter,
    PostedStatus,
    VcsBadGateway,
    VcsCredential,
    VcsInputError,
    VcsNotFound,
    VcsRefused,
    VcsUnauthorized,
)
from integrations.vcs.base import GITHUB_DESCRIPTION_MAX
from models.gate_verdict import GATE_VERDICT_TARGET_STATES
from schemas.action_queue import GateBlocker
from schemas.policy_gate import GateCheck
from services import gate_checks
from services import gate_verdict_posting as posting
from services.gate_checks import CheckResult, SeverityCounts, verdict_of
from services.gate_verdict_posting import (
    DELIVERY_REASONS,
    HOST_STATES,
    POST_DEADLINE_SECONDS,
    POST_TIMEOUT_SECONDS,
    StatusPlan,
    carried_rejection_codes,
    deliver,
    described_language,
    enforced_overall,
    loggable_repository,
    plan_status,
    verdict_sha_source,
)
from services.gate_verdict_service import HEAD_LOCK_TIMEOUT_SECONDS
from services.host_text import TEXT
from services.security_check_policy import ResolvedCheckPolicy
from services.source_match_gate import EvidenceVerdict
from services.vcs_connection_service import (
    PublisherTarget,
    PublisherUnavailable,
    ResolvedPublisher,
)

ROOT = Path(__file__).resolve().parents[4]
SHA = "a" * 40


SCAN_ID = uuid.uuid4()
RUN = (uuid.uuid4(),)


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
    excepted: int = 0,
    scan_id: uuid.UUID | None = SCAN_ID,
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
        excepted_counts=SeverityCounts(critical=excepted),
        blocking_count=blocking,
        blocked_by=blocked_by,
        sha_source=sha_source,
        run_ids=run_ids,
        # As the evaluation: an SCA result read a scan unless there was none.
        scan_id=scan_id if check_type == "sca" and state not in ("no_run", "processing") else None,
    )


# ---------------------------------------------------------------------------
# The worst of several refs
# ---------------------------------------------------------------------------


def worst(*results: list[CheckResult]) -> int:
    """Which of the results is the verdict's."""
    refs = [f"refs/heads/{at}" for at in range(len(results))]
    evaluations = [
        gate_checks.ChecksEvaluation(uuid.uuid4(), SHA, None, datetime.now(tz=UTC), tuple(one))
        for one in results
    ]
    states = [plan_status(one).target_state for one in results]
    ref, checks = posting._worst(refs, evaluations, states)
    assert checks == evaluations[refs.index(ref)].checks
    return refs.index(ref)


@pytest.mark.parametrize(
    "ranked",
    [
        [gate(state="violation")],
        [gate(state="processing", missing="pending")],
        [gate(state="violation", mode="warn")],
        [gate(state="processing", mode="warn"), gate("sast", mode="block")],
        [gate()],
    ],
)
def test_nothing_is_worse_than_itself(ranked: list[CheckResult]) -> None:
    assert worst(ranked, ranked) == 0


def test_the_worst_result_is_the_verdicts() -> None:
    from_worst = [
        [gate(state="violation"), gate("sast", run_ids=RUN)],
        [gate(state="processing", missing="pending"), gate("sast", run_ids=RUN)],
        [gate(state="violation", mode="warn"), gate("sast", run_ids=RUN)],
        [gate(state="processing", mode="warn"), gate("sast", run_ids=RUN)],
        [gate(), gate("sast", run_ids=RUN)],
    ]
    for at, bad in enumerate(from_worst):
        for good in from_worst[at + 1 :]:
            assert worst(bad, good) == 0
            assert worst(good, bad) == 1
            assert worst(good, good, bad, good) == 2


def test_a_result_of_several_refs_names_the_exceptions_of_each() -> None:
    ids = [uuid.uuid4() for _ in range(3)]
    evaluations = [
        gate_checks.ChecksEvaluation(
            uuid.uuid4(),
            SHA,
            None,
            datetime.now(tz=UTC),
            (replace(gate(), exception_ids=(own, ids[2])), gate("sast", run_ids=RUN)),
        )
        for own in ids[:2]
    ]
    assert posting._exceptions_of(evaluations) == sorted(ids, key=str)


def test_the_states_ranked_are_all_there_are() -> None:
    assert set(posting._WORST_STATE) == set(GATE_VERDICT_TARGET_STATES)


# ---------------------------------------------------------------------------
# plan_status
# ---------------------------------------------------------------------------


def test_every_gate_passing_is_success() -> None:
    assert plan_status([gate(), gate("sast", "not_applicable")]) == StatusPlan("success", "Passed")


@pytest.mark.parametrize("mode", ["observe", "warn"])
@pytest.mark.parametrize("state", ["no_run", "processing"])
@pytest.mark.parametrize("language", ["en", "ko"])
def test_nothing_judged_waits_and_says_what_ends_it(mode: str, state: str, language: str) -> None:
    checks = [gate(state=state, mode=mode), gate("sast", "no_run", mode="observe")]
    plan = plan_status(checks, [413, 422], GITHUB_DESCRIPTION_MAX, language)
    assert plan.target_state == "pending"
    assert enforced_overall(checks) == "pending"
    needed = f"{TEXT[language]['waiting']}: {TEXT[language]['no_evidence']}"
    assert plan.description.startswith(needed)
    assert len(plan.description) <= GITHUB_DESCRIPTION_MAX
    assert plan.description.endswith("413, 422")
    assert described_language(plan.description) == language
    assert carried_rejection_codes(plan.description) == [413, 422]


def test_one_scan_or_one_run_is_enough_and_no_applicable_gate_needs_none() -> None:
    waiting = gate("sast", "no_run", mode="observe")
    for checks in (
        [gate(mode="observe"), waiting],
        [gate(state="no_run", mode="observe"), gate("sast", run_ids=RUN)],
        [gate(state="not_applicable", scan_id=None), gate("sast", "not_applicable")],
    ):
        assert plan_status(checks).target_state == "success", checks
        assert enforced_overall(checks) == "pass"
    one_applies = [gate(state="not_applicable", scan_id=None), waiting]
    assert plan_status(one_applies).target_state == "pending"
    assert plan_status([]).target_state == "pending"


def test_a_missing_run_in_block_mode_still_fails() -> None:
    checks = [gate(state="no_run"), gate("sast", "no_run", mode="observe")]
    assert plan_status(checks).target_state == "failure"
    assert enforced_overall(checks) == "fail"


def test_a_blocking_violation_fails_and_names_the_count() -> None:
    plan = plan_status([gate(state="violation", blocking=3)])
    assert plan == StatusPlan("failure", "Blocked: sca 3 at or above critical")
    assert plan.host_state == "failed"


def test_a_violation_by_another_blocker_names_it() -> None:
    plan = plan_status([gate(state="violation", blocked_by=("forbidden_license", "kev"))])
    assert plan.description == "Blocked: sca forbidden license, KEV"


def test_an_sca_violation_names_findings_blockers_and_releases_in_order() -> None:
    """Unit 4-22a: the findings still counted, the other blockers, then
    what an exception released."""
    plan = plan_status(
        [gate(state="violation", blocking=2, blocked_by=("forbidden_license",), excepted=1)]
    )
    assert plan.description == (
        "Blocked: sca 2 at or above critical, forbidden license, 1 released by exception"
    )


def test_an_exception_that_released_every_finding_leaves_the_other_blocker() -> None:
    """The flow check's case: two criticals released, a forbidden license
    left. The text says so instead of a finding count."""
    plan = plan_status([gate(state="violation", blocked_by=("forbidden_license",), excepted=2)])
    assert plan.description == "Blocked: sca forbidden license, 2 released by exception"
    assert "at or above" not in plan.description


@pytest.mark.parametrize(
    ("reason", "pending", "said"),
    [
        ("no_result", False, "source match not confirmed"),
        (None, False, "matched library hidden by a declared package"),
        (None, True, "source match evidence waiting to be released"),
        ("no_result", True, "source match evidence waiting to be released"),
    ],
)
def test_a_blocked_source_match_says_why(reason: str | None, pending: bool, said: str) -> None:
    result = SimpleNamespace(source_match=EvidenceVerdict(reason, release_pending=pending))
    check = replace(
        gate(state="violation", blocked_by=("source_match_unverified",)),
        gate_result=cast(Any, result),
    )
    assert plan_status([check]).description == f"Blocked: sca {said}"


@pytest.mark.parametrize(
    "code", [*sorted(set(get_args(GateBlocker)) - {"critical"}), gate_checks.REASON_TOO_MANY_REFS]
)
def test_every_blocker_code_has_words_in_both_languages(code: str) -> None:
    from services.host_text import TEXT

    assert all(f"blocker_{code}" in t for t in TEXT.values())


@pytest.mark.parametrize(
    ("language", "said"),
    [
        ("en", "Blocked: sca asked for as more refs than can be judged"),
        ("ko", "차단: sca 판정할 수 있는 것보다 많은 ref로 요청함"),
    ],
)
def test_a_commit_of_too_many_refs_says_so(language: str, said: str) -> None:
    """In place of the code, which has no meaning to a reader of the host."""
    check = gate(state="violation", blocked_by=(gate_checks.REASON_TOO_MANY_REFS,))
    assert plan_status([check], language=language).description == said


def test_the_flow_checks_verdict_keeps_its_reason_at_the_shortest_limit() -> None:
    """At 140 characters the observed gates' details were kept and the SCA
    reason dropped ("Blocked: sca. Observed, would block: 0 finding(s)").
    Now the observed details go first."""
    observed = [
        gate(name, "no_run", mode="observe")
        for name in ("secret_detection", "sast", "container", "iac", "dast")
    ]
    checks = [gate(state="violation", blocking=2, blocked_by=("forbidden_license",)), *observed]
    plan = plan_status(checks, limit=140)
    assert plan.description == (
        "Blocked: sca 2 at or above critical, forbidden license. "
        "Observe mode, not enforced: 5 gate(s) would block"
    )
    korean = plan_status(checks, limit=140, language="ko")
    assert korean.description == (
        "차단: sca critical 이상 2건, 금지 라이선스. 관찰 모드(적용 안 함): 차단 대상 게이트 5개"
    )


def test_each_shorter_form_drops_what_decides_nothing_first() -> None:
    """The observed gates' reasons, their count, the warned gates' reasons,
    the scope note, and only then the reasons of the blocked status."""
    checks = [
        gate(state="violation", blocking=1),
        gate("sast", "violation", mode="warn", blocking=3, blocked_by=("kev",)),
        gate("iac", "violation", mode="observe", blocking=5),
        replace(gate("container"), excluded_component_count=2),
    ]
    forms = [
        "Blocked: sca 1 at or above critical. Warning: sast 3 at or above critical, KEV. "
        "Observe mode, not enforced: 1 gate(s) would block; iac 5 at or above critical. "
        "Scope-excluded components left out: 2",
        "Blocked: sca 1 at or above critical. Warning: sast 3 at or above critical, KEV. "
        "Observe mode, not enforced: 1 gate(s) would block. "
        "Scope-excluded components left out: 2",
        "Blocked: sca 1 at or above critical. Warning: sast 3 at or above critical, KEV. "
        "Scope-excluded components left out: 2",
        "Blocked: sca 1 at or above critical. Warning: sast. "
        "Scope-excluded components left out: 2",
        "Blocked: sca 1 at or above critical. Warning: sast",
        "Blocked: sca. Warning: sast",
    ]
    for form in forms:
        assert plan_status(checks, limit=len(form)).description == form


@pytest.mark.parametrize(
    ("language", "expected"),
    [
        (
            "en",
            "Blocked: sca 2 at or above critical, forbidden license, 1 released by exception. "
            "Upload refused: HTTP 413",
        ),
        (
            "ko",
            "차단: sca critical 이상 2건, 금지 라이선스, 예외로 해제 1건. "
            "관찰 모드(적용 안 함): 차단 대상 게이트 5개. 업로드 거절: HTTP 413",
        ),
    ],
)
def test_the_reasons_outlast_the_observe_count_beside_an_upload_refusal(
    language: str, expected: str
) -> None:
    """PR #883 review: two criticals, a forbidden license, one release and a
    refused upload at 140 characters kept the observe sum and dropped why the
    commit is blocked. In Korean the count still fits."""
    checks = [
        gate(state="violation", blocking=2, blocked_by=("forbidden_license",), excepted=1),
        *(
            gate(name, "no_run", mode="observe")
            for name in ("secret_detection", "sast", "container", "iac", "dast")
        ),
    ]
    plan = plan_status(checks, [413], GITHUB_DESCRIPTION_MAX, language)
    assert plan.description == expected
    assert carried_rejection_codes(plan.description) == [413]


@pytest.mark.parametrize(
    ("state", "missing", "target", "words"),
    [
        ("no_run", "failed", "failure", "Blocked: sca no completed run"),
        ("no_run", "pending", "pending", "Waiting: sca no completed run"),
        ("processing", "failed", "pending", "Waiting: sca in progress"),
        (
            "baseline_sha_mismatch",
            "failed",
            "failure",
            "Blocked: sca scan does not record this commit",
        ),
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
        "Passed. Observe mode, not enforced: 2 gate(s) would block; "
        "sca 2 at or above critical; iac no completed run"
    )


def test_an_observed_gate_with_no_finding_to_count_still_counts_as_a_gate() -> None:
    """Failing only on a forbidden license read "would block 0 finding(s)"."""
    plan = plan_status([gate(state="violation", mode="observe", blocked_by=("forbidden_license",))])
    assert plan.description == (
        "Passed. Observe mode, not enforced: 1 gate(s) would block; sca forbidden license"
    )


def test_the_commit_status_cap_decides_not_the_enforcement_mode() -> None:
    """An upload gate set to block is capped at observe for the status."""
    plan = plan_status(
        [gate("sast", "violation", mode="block", status_mode="observe", blocking=4, run_ids=RUN)]
    )
    assert plan.target_state == "success"
    assert "Observe mode, not enforced: 1 gate(s) would block; sast 4" in plan.description


def test_a_failure_still_reports_warnings_and_observations() -> None:
    plan = plan_status(
        [
            gate(state="violation", blocking=1),
            gate("sast", "violation", mode="warn", blocking=1),
            gate("iac", "violation", mode="observe", blocking=5),
        ]
    )
    assert plan.description.startswith("Blocked: sca 1 at or above critical. Warning: sast")
    assert "1 gate(s) would block; iac 5" in plan.description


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


def publisher(host_kind: str = "gitlab") -> PublisherTarget:
    return PublisherTarget.fixed(
        ResolvedPublisher(
            credential=VcsCredential(
                host_kind=host_kind,  # type: ignore[arg-type]
                api_base_url="https://host.example/api",
                token="t0ken",
                token_user_id="9",
            ),
            repo_full_name="acme/app",
            project_id=uuid.uuid4(),
        )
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
        host_state="failed",
        description="Blocked",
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
            "target_url": None,
            "pipeline_id": 5,
        }
    ]
    assert seen["timeout"] == POST_TIMEOUT_SECONDS < HEAD_LOCK_TIMEOUT_SECONDS


@pytest.mark.parametrize(
    ("error", "reason", "attempted"),
    [
        (VcsUnauthorized("x", response_code=403), "host_unauthorized", True),
        (VcsNotFound("x", response_code=404), "host_not_found", True),
        (VcsBadGateway("x", response_code=500), "host_unavailable", True),
        (VcsBadGateway("ConnectError"), "host_unavailable", True),
        (VcsInputError("bad name"), "host_refused", False),
        (VcsRefused("x", response_code=400), "host_refused", True),
    ],
)
async def test_a_host_error_is_a_reason_code(
    error: Exception, reason: str, attempted: bool
) -> None:
    result, _, _ = await _deliver(error)
    assert (result.posted, result.reason, result.attempted) == (False, reason, attempted)
    assert result.state == "failed"
    assert result.response_code == getattr(error, "response_code", None)
    assert reason in DELIVERY_REASONS


async def test_no_publisher_and_a_gitlab_post_without_pipeline_send_nothing() -> None:
    result = await deliver(
        None,
        commit_sha=SHA,
        status_name="bomlens-portal/app",
        host_state="success",
        description="Passed",
        pipeline_id=None,
    )
    assert (result.posted, result.reason, result.attempted) == (False, "no_connection", False)
    assert result.state == "none"
    result, calls, _ = await _deliver(PostedStatus(status=None), pipeline_id=None)
    assert (result.reason, result.state, calls) == ("pipeline_id_required", "none", [])
    result, calls, _ = await _deliver(
        PostedStatus(status=None), pipeline_id=None, host_kind="github"
    )
    assert result.posted and calls[0]["pipeline_id"] is None


async def test_the_same_state_answer_is_posted() -> None:
    result, _, _ = await _deliver(PostedStatus(status=None, unchanged=True))
    assert (result.posted, result.unchanged, result.response_code) == (True, True, 400)


def _caused(cause: Exception) -> VcsBadGateway:
    try:
        raise VcsBadGateway(f"gitlab post-status failed: {type(cause).__name__}") from cause
    except VcsBadGateway as exc:
        return exc


@pytest.mark.parametrize(
    ("cause", "state", "reason"),
    [
        # Sent, no answer in time: the host may still apply it.
        (httpx.ReadTimeout("t"), "unknown", "host_timeout"),
        (httpx.WriteTimeout("t"), "unknown", "host_timeout"),
        # Sent, the connection broke: maybe applied.
        (httpx.ReadError("r"), "unknown", "host_unavailable"),
        (httpx.RemoteProtocolError("r"), "unknown", "host_unavailable"),
        # Never sent.
        (httpx.ConnectTimeout("c"), "failed", "host_unavailable"),
        (httpx.ConnectError("c"), "failed", "host_unavailable"),
    ],
)
async def test_a_post_that_may_have_been_sent_is_unknown_not_failed(
    cause: Exception, state: str, reason: str
) -> None:
    result, _, _ = await _deliver(_caused(cause))
    assert (result.state, result.reason, result.posted, result.attempted) == (
        state,
        reason,
        False,
        True,
    )
    assert result.maybe_sent is (state == "unknown")


@pytest.mark.parametrize(
    ("code", "state"), [(502, "unknown"), (503, "unknown"), (504, "unknown"), (500, "failed")]
)
async def test_a_gateway_answer_may_have_been_passed_on(code: int, state: str) -> None:
    """A proxy in front of the host answers 502, 503 or 504 after it may
    have passed the request on, so the host may still apply it."""
    result, _, _ = await _deliver(VcsBadGateway(f"gitlab returned {code}", response_code=code))
    assert (result.state, result.reason, result.response_code, result.attempted) == (
        state,
        "host_unavailable",
        code,
        True,
    )


class _SlowAdapter(_Adapter):
    """A host that trickles: each read arrives within the per-request
    timeout, so only an overall deadline stops it."""

    def __init__(self, enter_delay: float, post_delay: float) -> None:
        super().__init__(PostedStatus(status=None), [])
        self.enter_delay = enter_delay
        self.post_delay = post_delay

    async def __aenter__(self) -> _Adapter:
        await asyncio.sleep(self.enter_delay)
        return self

    async def post_commit_status(self, **values: Any) -> PostedStatus:
        await asyncio.sleep(self.post_delay)
        return await super().post_commit_status(**values)


@pytest.mark.parametrize(
    ("enter_delay", "post_delay", "expected"),
    [
        # The request went out: the host may still apply it.
        (0.0, 30.0, ("unknown", "host_timeout", False, True)),
        # Stuck before anything was sent: failed, tried again next time.
        (30.0, 0.0, ("failed", "host_timeout", False, False)),
    ],
)
async def test_the_whole_host_call_has_a_deadline(
    monkeypatch: pytest.MonkeyPatch,
    enter_delay: float,
    post_delay: float,
    expected: tuple[str, str, bool, bool],
) -> None:
    monkeypatch.setattr(posting, "POST_DEADLINE_SECONDS", 0.2)
    started = time.monotonic()
    result = await deliver(
        publisher(),
        commit_sha=SHA,
        status_name="bomlens-portal/app",
        host_state="failed",
        description="Blocked",
        pipeline_id=5,
        adapter_factory=lambda credential, **_: _SlowAdapter(enter_delay, post_delay),
    )
    assert time.monotonic() - started < 2
    assert (result.state, result.reason, result.posted, result.attempted) == expected


async def test_the_address_screen_is_inside_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real adapter resolves and screens the host in a worker thread;
    a resolver that hangs ends with the deadline, not with it."""
    import integrations.vcs.base as base

    def hanging_screen(host: str) -> str:
        time.sleep(3)
        return "203.0.113.7"

    monkeypatch.setattr(base, "screen_code_host", hanging_screen)
    monkeypatch.setattr(base, "environment_proxy_for", lambda url: None)
    monkeypatch.setattr(posting, "POST_DEADLINE_SECONDS", 0.2)
    started = time.monotonic()
    result = await deliver(
        PublisherTarget.fixed(
            ResolvedPublisher(
                credential=VcsCredential(
                    host_kind="github",
                    api_base_url="https://code.example/api/v3",
                    token="t0ken",
                    connection_id=uuid.uuid4(),
                ),
                repo_full_name="acme/app",
                project_id=uuid.uuid4(),
            )
        ),
        commit_sha=SHA,
        status_name="bomlens-portal/app",
        host_state="failed",
        description="Blocked",
        pipeline_id=None,
        adapter_factory=lambda credential, **kw: GitHubAdapter(credential, **kw),
    )
    assert time.monotonic() - started < 2
    # The adapter screens on its first request, inside the post call, so
    # this is counted, conservatively, as a request that may have gone out.
    assert (result.state, result.reason) == ("unknown", "host_timeout")


def _opening(opener: Any) -> PublisherTarget:
    return PublisherTarget(
        host_kind="github",
        repo_full_name="acme/app",
        project_id=uuid.uuid4(),
        source="app_installation",
        opener=opener,
        app_credential_id=uuid.uuid4(),
    )


async def test_a_slow_token_mint_ends_with_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """The installation token is minted inside the post's deadline: a token
    endpoint that hangs ends as a failed attempt, nothing posted."""
    monkeypatch.setattr(posting, "POST_DEADLINE_SECONDS", 0.2)
    calls: list[dict[str, Any]] = []

    async def hanging(_session: Any, _client: Any) -> ResolvedPublisher:
        await asyncio.sleep(30)
        raise AssertionError("unreachable")

    started = time.monotonic()
    result = await deliver(
        _opening(hanging),
        commit_sha=SHA,
        status_name="bomlens-portal/app",
        host_state="failed",
        description="Blocked",
        pipeline_id=None,
        adapter_factory=lambda credential, **_: _Adapter(PostedStatus(status=None), calls),
    )
    assert time.monotonic() - started < 2
    assert (result.state, result.reason, result.attempted, calls) == (
        "failed",
        "host_timeout",
        False,
        [],
    )


@pytest.mark.parametrize("reason", ["credential_unavailable", "host_refused"])
async def test_a_credential_that_fails_to_open_is_a_failed_attempt(reason: Any) -> None:
    calls: list[dict[str, Any]] = []

    async def refusing(_session: Any, _client: Any) -> ResolvedPublisher:
        raise PublisherUnavailable(reason)

    result = await deliver(
        _opening(refusing),
        commit_sha=SHA,
        status_name="bomlens-portal/app",
        host_state="failed",
        description="Blocked",
        pipeline_id=None,
        adapter_factory=lambda credential, **_: _Adapter(PostedStatus(status=None), calls),
    )
    assert (result.state, result.reason, result.attempted, calls) == ("failed", reason, False, [])
    assert reason in DELIVERY_REASONS


def test_the_deadline_is_shorter_than_the_head_lock_wait() -> None:
    assert POST_TIMEOUT_SECONDS <= POST_DEADLINE_SECONDS < HEAD_LOCK_TIMEOUT_SECONDS


# ---------------------------------------------------------------------------
# What reaches the log
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "named",
    [
        "https://ci:glpat-SECRET@gitlab.example/acme/app?private_token=SECRET",
        "https://gitlab.example/acme/app.git?access_token=SECRET#SECRET",
        "acme/app?token=SECRET",
        "acme/app#SECRET",
        "SECRET@gitlab.example:acme/app",
        "https://SECRET@gitlab.example:8443/acme/app",
        # mask_pii keeps what follows an @: a query or fragment holding one,
        # and userinfo with an unencoded @, must be cut before it.
        "acme/app?token=x@SECRET",
        "acme/app#me@SECRET",
        "user@SECRET@gitlab.example:acme/app",
    ],
)
def test_a_logged_repository_carries_no_userinfo_or_query(named: str) -> None:
    logged = loggable_repository(named)
    assert "SECRET" not in logged and "glpat" not in logged


def test_a_logged_repository_still_masks_the_rest() -> None:
    assert loggable_repository("acme/app") == "ac***"


# ---------------------------------------------------------------------------
# The stored overall
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        # A newer upload with only low results replaces one with a critical.
        ("violation", "pass"),
        # And the other way.
        ("pass", "violation"),
    ],
)
def test_a_replaced_upload_run_changes_neither_status_nor_stored_overall(
    older: str, newer: str
) -> None:
    """Under a block policy the upload gate is capped at observe for the
    status; the stored overall uses the same cap, so whichever run of the
    commit counts, neither moves. The uncapped build answer does move."""
    sca = gate("sca", "pass")
    before = [
        sca,
        gate(
            "sast", older, mode="block", status_mode="observe", blocking=int(older == "violation")
        ),
    ]
    after = [
        sca,
        gate(
            "sast", newer, mode="block", status_mode="observe", blocking=int(newer == "violation")
        ),
    ]
    from services.gate_checks import overall_verdict

    assert overall_verdict(before) != overall_verdict(after)
    assert enforced_overall(before) == enforced_overall(after) == "pass"
    assert plan_status(before).target_state == plan_status(after).target_state == "success"


def test_the_stored_overall_follows_the_blocking_gates() -> None:
    assert enforced_overall([gate("sca", "violation", blocking=1)]) == "fail"
    assert enforced_overall([gate("sca", "processing")]) == "pending"
    assert enforced_overall([gate("sca", "violation", mode="warn", blocking=1)]) == "pass"
    assert (
        enforced_overall([gate("sca", "pass"), gate("container", "no_run", status_mode="observe")])
        == "pass"
    )


def test_the_write_limits_have_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GATE_VERDICT_RATE_LIMIT", raising=False)
    monkeypatch.delenv("GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT", raising=False)
    assert gate_verdict_rate_limit() == "60/minute"
    assert gate_verdict_max_concurrent_per_project() == 4
    monkeypatch.setenv("GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT", "0")
    assert gate_verdict_max_concurrent_per_project() == 1


def test_the_delivery_reasons_match_the_response_schema() -> None:
    from typing import get_args

    from schemas.gate_verdict import DeliveryReason

    assert set(get_args(DeliveryReason)) == set(DELIVERY_REASONS)


def test_the_delivery_vocabularies_match_migration_0134() -> None:
    import importlib.util
    from typing import get_args

    from models.gate_verdict import GATE_VERDICT_DELIVERY_STATES
    from schemas.gate_verdict import DeliveryState

    path = (
        Path(__file__).resolve().parents[2] / "alembic/versions/0134_gate_verdict_delivery_state.py"
    )
    spec = importlib.util.spec_from_file_location("m0134", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module._VOCAB_CHECKS == {
        "ck_gate_verdicts_delivery_state": GATE_VERDICT_DELIVERY_STATES,
        "ck_gate_verdicts_delivery_reason": DELIVERY_REASONS,
    }
    assert set(get_args(DeliveryState)) == set(GATE_VERDICT_DELIVERY_STATES)


# ---------------------------------------------------------------------------
# The switch and its wiring
# ---------------------------------------------------------------------------


@pytest.fixture
def repost_scheduled(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.config import GATE_VERDICT_REPOST_TASK
    from tasks.celery_app import celery_app

    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )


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
@pytest.mark.usefixtures("repost_scheduled")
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


@pytest.mark.parametrize(
    ("name", "default"),
    [("GATE_VERDICT_RATE_LIMIT", "60/minute"), ("GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT", "4")],
)
def test_the_write_limits_are_wired_like_the_other_limits(name: str, default: str) -> None:
    compose = (ROOT / "docker-compose.yml").read_text()
    assert f"{name}: ${{{name}:-{default}}}" in compose
    assert re.search(
        rf"^# ?{name}={re.escape(default)}$", (ROOT / ".env.example").read_text(), re.M
    )
    for doc in (
        "docs-site/docs/reference/env-variables.md",
        "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/reference/env-variables.md",
    ):
        assert f"| `{name}` | `{default}` |" in (ROOT / doc).read_text(), doc


@pytest.mark.usefixtures("repost_scheduled")
def test_the_openapi_cache_is_keyed_on_the_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    from main import app

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    off = set(app.openapi()["paths"])
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    on = set(app.openapi()["paths"])
    assert on - off == {
        "/v1/projects/{project_id}/gate-verdicts",
        "/v1/projects/{project_id}/gate-verdicts/{verdict_id}",
        "/v1/projects/{project_id}/gate-verdicts/{verdict_id}/clear-refs",
    }
    operation = app.openapi()["paths"]["/v1/projects/{project_id}/gate-verdicts"]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["required"] == ["commit_sha"]
    assert schema["additionalProperties"] is False


def test_the_switch_stays_off_until_the_repost_task_is_scheduled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without the repost in the beat schedule (a deployment that leaves
    it out), an unknown or failed head would never be put right: the
    setting is treated as off, with one configuration error per process,
    and the route stays hidden. 4-13 schedules it; the entry is taken out
    here."""
    import structlog

    import core.config as config
    from main import app
    from tasks.celery_app import celery_app

    for key, entry in list(celery_app.conf.beat_schedule.items()):
        if entry.get("task") == config.GATE_VERDICT_REPOST_TASK:
            monkeypatch.delitem(celery_app.conf.beat_schedule, key)
    monkeypatch.setattr(config, "_gate_verdict_repost_missing_logged", False)
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    with structlog.testing.capture_logs() as logs:
        assert config.gate_verdicts_enabled() is False
        assert config.gate_verdicts_enabled() is False
        paths = app.openapi()["paths"]
    assert "/v1/projects/{project_id}/gate-verdicts" not in paths
    errors = [e for e in logs if e["event"] == "config.gate_verdicts_without_repost"]
    assert len(errors) == 1 and errors[0]["log_level"] == "error"
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": config.GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    assert config.gate_verdicts_enabled() is True


@pytest.mark.parametrize(("language", "note"), [("en", "left out: 2"), ("ko", "컴포넌트: 2개")])
def test_a_passing_sca_gate_says_what_the_scope_exclusion_left_out(
    language: str, note: str
) -> None:
    checks = [replace(gate(), excluded_component_count=2), gate("sast", "no_run")]
    plan = plan_status(checks, [413], language=language)
    assert note in plan.description
    # The refusal note stays last: a re-evaluation reads it back from the end.
    assert carried_rejection_codes(plan.description) == [413]


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_scope_note_gives_way_to_the_refusal_note_at_the_github_limit(
    language: str,
) -> None:
    checks = [
        replace(gate(), excluded_component_count=3),
        gate("sast", "no_run", missing="pending"),
        gate("secret_detection", "no_run", missing="pending"),
        gate("iac", "violation", mode="warn", blocking=1),
        gate("container", "violation", mode="observe", blocking=1),
        gate("dast", "violation", mode="observe", blocking=1),
    ]
    plan = plan_status(checks, [413, 422], GITHUB_DESCRIPTION_MAX, language)
    assert len(plan.description) <= GITHUB_DESCRIPTION_MAX
    assert carried_rejection_codes(plan.description) == [413, 422]


def test_a_failing_sca_gate_does_not_say_it_as_the_reason_to_pass() -> None:
    failing = replace(gate(state="violation", blocking=1), excluded_component_count=2)
    assert plan_status([failing]).description == "Blocked: sca 1 at or above critical"


@pytest.mark.parametrize("language", ["en", "ko"])
def test_every_reason_code_the_checks_give_has_a_label(language: str) -> None:
    """The codes of ``CheckResult.reason_codes`` and the verdict page's labels."""
    codes = {v for k, v in vars(gate_checks).items() if k.startswith("REASON_")}
    codes |= set(get_args(GateBlocker)) - {"critical"}
    path = ROOT / "apps/frontend/src/locales" / language / "devsecops.json"
    labels = json.loads(path.read_text(encoding="utf-8"))["verdicts"]["reason"]
    assert codes == set(labels)
    description = GateCheck.model_fields["reason_codes"].description or ""
    assert codes <= set(re.findall(r"`(\w+)`", description))
