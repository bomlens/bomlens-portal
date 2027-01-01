# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Write a gate verdict for a commit and post it as a commit status (stage
4, unit 4-11, G5-3). ``POST /v1/projects/{id}/gate-verdicts`` calls
:func:`submit_verdict` once the caller is authorised.

One database connection carries the whole write, held from start to end and
never alongside a second one, so concurrent writes cannot wait on each other
for the pool:

1. the request checks: a named scan is a succeeded scan of the project
   (:class:`VerdictScanNotFound`), it checked out the commit
   (:class:`VerdictCommitMismatch`, D4-1) and, in a request without a ref, it is
   the newest scan of that commit (:class:`VerdictScanNotSelectable`); the
   repository the caller
   names is the one the status would be posted to
   (:class:`VerdictRepositoryMismatch`); then an archived project (409) and
   a project with all its write slots taken (:class:`VerdictTooManyWrites`,
   429, ``GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT``);
2. the head lock at session level (``gate_verdict_service.hold_head_lock``):
   an advisory lock on ``(project, commit, status name)`` that outlives the
   transactions below. A second writer of the same key waits here until the
   first has posted (:class:`VerdictBusy` past the wait limit);
3. the per-gate checks (unit 4-08) in a REPEATABLE READ snapshot begun after
   the lock is held, so a later writer always reads a state at least as new
   as an earlier one;
4. the verdict row (unit 4-10), committed with its delivery state
   ``unknown`` before anything is sent, so a process that stops mid-post
   leaves a row that says so;
5. still under the lock, the post through the project's connection, bounded
   as a whole by :data:`POST_DEADLINE_SECONDS` (minting the installation
   token, address screening and the request), and its outcome on the row.
   The target is chosen from the database before the slot is taken; its
   credential is made only here, so a token endpoint that is slow holds
   neither a slot nor the lock past the deadline, and a credential that
   fails to open marks the attempt ``failed`` (``credential_unavailable``)
   and keeps the target for the next one.

So two writes for one commit post in the order their verdicts were written.
A post the portal gave up on (timeout, a gateway answer 502, 503 or 504, or
the connection broke after the request was written) is ``unknown``: the
host may still apply it after a newer post. Its time is kept on the row
(``delivery_maybe_sent_at``) through later posts of that row, and while any
such request of the key may still land (:data:`SETTLE_SECONDS`) an accepted
post stays ``unknown`` (reason ``earlier_post_unsettled``), the row's own
repost included. :func:`repost_head` posts the newest verdict again from
what the row kept once nothing can land after it.

The periodic task ``core.config.GATE_VERDICT_REPOST_TASK`` (unit 4-13,
``tasks.gate_verdict_repost``) calls :func:`repost_head` for heads whose post
is ``unknown`` or ``failed``, and :func:`reevaluate_head` computes a head's
result again when something it stands on changed (an exception, a policy, a
person's verdict, a rematch, a baseline source) and writes and posts a new
head only when the result differs. ``GATE_VERDICTS_ENABLED`` is treated as
off, with a configuration error in the log, while the beat schedule lacks
that task (``core.config.gate_verdicts_enabled``).

What the status says (:func:`plan_status`). The text is written in
``HOST_TEXT_LANGUAGE`` (English or Korean) and fits the host's limit (GitHub
140, GitLab 255 characters). The status links to the verdict's page when
``PORTAL_PUBLIC_URL`` is an https address (:mod:`services.portal_urls`). Each gate counts with its
``commit_status_enforcement_mode`` (unit 4-04: container, DAST and the upload
gates are capped at ``observe`` until a protected verdict key exists):

- ``block``: a failing gate makes the status ``failed``; a pending one
  (a scan in flight, or a missing run under ``missing_run_mode=pending``)
  makes it ``pending`` unless another gate failed;
- ``warn``: a failing gate leaves ``success`` and adds a note;
- ``observe``: a failing gate leaves ``success`` and the description counts
  the gates that would block.

What would be ``success`` without a scan or a run of the commit behind it is
``pending`` (``lacks_evidence``), unless every gate is ``not_applicable``: the
next verdict after a scan finished or results came in decides.

The stored ``overall`` is :func:`enforced_overall`: the build's answer with
the same cap, so a newer upload replacing an older one for the commit (the
newest usable run of a target counts) changes neither the status nor the
stored answer while upload gates cannot enforce.

A missing run follows D4-4: a gate with no completed run is ``no_run``, which
``missing_run_mode`` (``failed`` by default) turns into a failing verdict.
There is no "no scan means pass" here, unlike ``evaluate_gate``. When the
project has refused uploads in the current or the previous hour, the
description names their status codes, so "no run" can be told apart from
"the upload was refused".

A post that fails keeps the verdict: the answer carries ``posted: false`` and
a reason code (:data:`DELIVERY_REASONS`). No host response body, token or
exception text reaches the answer or the log; only the exception class and
the host's status code are logged, and a repository the caller named is
logged without user information or query.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog
from sqlalchemy import String, cast, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from core.audit import audit_context
from core.config import (
    gate_verdict_max_concurrent_per_project,
    gate_verdict_repost_window_days,
    host_text_language,
)
from core.logging import mask_pii
from integrations.vcs import (
    VcsAdapter,
    VcsCredential,
    VcsError,
    VcsInputError,
    VcsNotFound,
    VcsRefused,
    VcsUnauthorized,
    adapter_for,
)
from integrations.vcs.base import DESCRIPTION_MAX, clip_description, description_limit
from models import Project, Scan, SecurityCheckUploadRejection
from models.gate_verdict import (
    DELIVERY_DESCRIPTION_MAX_LENGTH,
    GATE_VERDICT_DELIVERY_REASONS,
    MAX_EXCEPTION_IDS,
    GateVerdict,
)
from services import vcs_connection_service
from services.gate_checks import (
    REASON_PRIORITY_PENDING,
    REASON_PRIORITY_UNAVAILABLE,
    REASON_RUNS_FAILED,
    REASON_SCOPE_EXCLUDED,
    AskedRef,
    CheckResult,
    ChecksEvaluation,
    ChecksScanNotFound,
    Overall,
    Violation,
    evaluate_refs_in_snapshot,
    newest_scan_of_commit,
    normalize_commit_sha,
    not_every_ref,
    top_violations,
)
from services.gate_verdict_refs import (
    cleared,
    ref_records,
    refs_left,
    refs_to_judge,
    same_states,
    with_results,
)
from services.gate_verdict_service import (
    AskedEntry,
    EvidenceMissing,
    StatusNameTaken,
    StatusNameUnavailable,
    asked_entries,
    asked_more,
    carry_delivery,
    carry_window,
    check_record,
    full_ref,
    head_verdict,
    hold_head_lock,
    lacks_evidence,
    lock_head,
    mark_sending,
    record_delivery,
    record_verdict,
    ref_key,
    release_session_locks,
    repository_key,
    status_name_for,
    try_hold_slot,
)
from services.host_text import TEXT, TOP_VIOLATIONS, words
from services.portal_urls import gate_verdict_url
from services.source_match_gate import SOURCE_MATCH_UNVERIFIED
from services.vcs_connection_service import PublisherTarget, PublisherUnavailable

log = structlog.get_logger("services.gate_verdict_posting")

#: Per-request host timeout of a post (seconds, httpx).
POST_TIMEOUT_SECONDS = 5.0
#: The whole host call of a post, address screening and a host that trickles
#: its answer included (seconds). Shorter than the head lock wait (10
#: seconds), so a second writer of the same commit normally gets its turn
#: instead of a 409.
POST_DEADLINE_SECONDS = 6.0
#: How long a post the portal gave up on may still land on the host
#: (seconds). A newer post accepted within this time stays ``unknown``.
SETTLE_SECONDS = 300

#: ``target_state`` (``gate_verdicts``) to the adapter's state word.
HOST_STATES: dict[str, str] = {
    "success": "success",
    "failure": "failed",
    "pending": "pending",
    "error": "canceled",
}

#: Why a verdict is not ``posted`` (``posted: false`` or ``delivery_state``
#: other than ``posted``), one of ``gate_verdicts.delivery_reason``:
#:
#: - ``no_connection``: no connection serves the project
#:   (VCS_CONNECTIONS_ENABLED is off, no git_url, or no binding or app
#:   installation covers it);
#: - ``pipeline_id_required``: a GitLab connection and no pipeline_id;
#: - ``host_unauthorized``: the host rejected the credential (401, 403);
#: - ``host_not_found``: 404 (repository, commit, or a pipeline of another
#:   commit);
#: - ``host_unavailable``: not reached, 5xx or another answer;
#: - ``host_refused``: the adapter refused before sending, or the host
#:   refused the transition (GitLab 400 to another state);
#: - ``host_timeout``: no answer in time; the host may still apply it
#:   (``unknown``);
#: - ``earlier_post_unsettled``: accepted, but an earlier post of the same
#:   commit that timed out may still land after it (``unknown``).
DELIVERY_REASONS: tuple[str, ...] = GATE_VERDICT_DELIVERY_REASONS

#: How long upload refusals are named in the description: the hour bucket
#: they are counted in, and the one before.
REJECTION_LOOKBACK = timedelta(hours=1)

_PENDING_STATES = frozenset({"processing", "no_run"})


# ---------------------------------------------------------------------------
# Refusals the route answers
# ---------------------------------------------------------------------------


class VerdictRequestError(Exception):
    """A refusal before anything is written. ``code`` names it."""

    code = "invalid"


class VerdictScanNotFound(VerdictRequestError):
    """The named scan is not a succeeded scan of the project (404)."""

    code = "scan_not_found"


class VerdictCommitMismatch(VerdictRequestError):
    """The named scan checked out another commit, or none recorded (422)."""

    code = "commit_mismatch"


class VerdictScanNotSelectable(VerdictRequestError):
    """A request without a ref names a scan that is not the newest of the commit (422)."""

    code = "scan_not_selectable"


class VerdictRepositoryMismatch(VerdictRequestError):
    """The repository the caller named is not where the status goes (422)."""

    code = "repository_mismatch"


class VerdictProjectArchived(VerdictRequestError):
    """The project is archived (409)."""

    code = "project_archived"


class VerdictTooManyWrites(VerdictRequestError):
    """Every write slot of the project is taken (429)."""

    code = "too_many_writes"


class VerdictBusy(VerdictRequestError):
    """Another write of the same commit held the head lock too long (409)."""

    code = "verdict_busy"


class VerdictNameUnavailable(VerdictRequestError):
    """No status name was free for the project on its repository (409)."""

    code = "status_name_unavailable"


class VerdictSuperseded(VerdictRequestError):
    """The verdict whose refs were to be cleared is not the one in force (409)."""

    code = "verdict_superseded"


class VerdictEvidenceChanged(VerdictRequestError):
    """The evidence of a passing verdict went between reading and writing
    it (409); asking again reads the state that is there now."""

    code = "evidence_changed"


# ---------------------------------------------------------------------------
# What to post
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StatusPlan:
    """The commit status for a set of gate results."""

    #: ``gate_verdicts.target_state``: success, failure or pending.
    target_state: str
    description: str

    @property
    def host_state(self) -> str:
        return HOST_STATES[self.target_state]


def _blocker_words(check: CheckResult, code: str, t: dict[str, str]) -> str:
    if code == SOURCE_MATCH_UNVERIFIED and check.source_match_state is not None:
        return t[f"source_match_{check.source_match_state}"]
    return t.get(f"blocker_{code}", code)


def _gate_detail(check: CheckResult, t: dict[str, str]) -> str:
    """Why one gate does not pass, in a few words: for a violation the
    findings still counted at or above the block severity, those below it
    that count by their stored priority (unit 4-23), the other blockers (a
    forbidden license, ...), then how many results an exception released
    (unit 4-22a), so a gate an exception brought to zero findings says what
    still blocks it."""
    if check.state == "violation":
        parts: list[str] = []
        by_severity = check.blocking_count - check.priority_blocking_count
        if by_severity:
            parts.append(
                t["at_or_above"].format(count=by_severity, severity=check.policy.block_severity)
            )
        if check.priority_blocking_count:
            parts.append(
                t["priority_at_or_above"].format(
                    count=check.priority_blocking_count, priority=check.policy.block_priority
                )
            )
        parts.extend(_blocker_words(check, code, t) for code in check.blocked_by)
        if check.excepted_count:
            parts.append(t["released"].format(count=check.excepted_count))
        return ", ".join(parts) if parts else t["violation"]
    if check.reason in (REASON_PRIORITY_PENDING, REASON_PRIORITY_UNAVAILABLE):
        # Unit 4-23: evidence is there, its priorities are not.
        return t[check.reason].format(count=check.priority_unjudged_count)
    if check.state == "no_run":
        return t["no_run"]
    if check.state == "processing":
        return t["processing"]
    if check.state == "baseline_sha_mismatch":
        return t["other_commit"]
    return check.state


def _listed(checks: Sequence[CheckResult], t: dict[str, str]) -> str:
    return "; ".join(f"{c.check_type} {_gate_detail(c, t)}" for c in checks)


#: Gates named per group in the shortest form of a description.
_SHORT_NAMES = 2


def _names(checks: Sequence[CheckResult], t: dict[str, str], limit: int | None = None) -> str:
    names = [c.check_type for c in checks]
    if limit is None or len(names) <= limit:
        return ", ".join(names)
    return ", ".join(names[:limit]) + t["more"].format(count=len(names) - limit)


@dataclass(frozen=True)
class _Form:
    """How much of a description is kept; each of :data:`_FORMS` keeps less."""

    observed_reasons: bool = True
    observed_count: bool = True
    warned_reasons: bool = True
    scope_note: bool = True
    deciding_reasons: bool = True
    every_name: bool = True


def _shorter_forms() -> tuple[_Form, ...]:
    forms = [_Form()]
    for dropped in (
        "observed_reasons",
        "observed_count",
        "warned_reasons",
        "scope_note",
        "deciding_reasons",
        "every_name",
    ):
        forms.append(replace(forms[-1], **{dropped: False}))
    return tuple(forms)


#: From the whole text to the shortest. What decides nothing goes first (the
#: observed gates, the warned gates' reasons, what the scope exclusion left
#: out); the reasons of a blocked status are the last detail dropped. The
#: refusal note is never dropped: a re-evaluation reads it back.
_FORMS = _shorter_forms()


def plan_status(
    checks: Sequence[CheckResult],
    rejection_codes: Sequence[int] = (),
    limit: int = DESCRIPTION_MAX,
    language: str = "en",
) -> StatusPlan:
    """The status and its description for ``checks`` (see the module text).

    The description is in ``language`` (``en`` or ``ko``; hosts count
    characters, so Korean fits the same limits) and at most ``limit``
    characters. It starts with the result word and the gates that decide it
    with their reasons, then the warned gates, then how many observed gates
    would block, labelled as not enforced (unit 4-22a): gates, not findings,
    because a gate can fail on a forbidden license or a missing run with no
    finding to count. To fit, parts go in the order of :data:`_FORMS`; then
    the text is cut. The result word is never dropped."""
    t = words(language)
    blocking: list[CheckResult] = []
    waiting: list[CheckResult] = []
    warned: list[CheckResult] = []
    observed: list[CheckResult] = []
    for check in checks:
        mode = check.policy.commit_status_enforcement_mode
        if check.verdict == "pass":
            continue
        if mode == "block":
            (blocking if check.verdict == "fail" else waiting).append(check)
        elif check.verdict == "fail":
            (warned if mode == "warn" else observed).append(check)
    if blocking:
        target, word, decisive = "failure", t["blocked"], blocking
    elif waiting:
        target, word, decisive = "pending", t["waiting"], waiting
    elif lacks_evidence(checks):
        # No deciding gate waits or fails, but nothing was judged either: not
        # a pass (the store refuses it), so it waits for a scan or a run.
        target, word, decisive = "pending", f"{t['waiting']}: {t['no_evidence']}", []
    else:
        target, word, decisive = "success", t["passed"], []
    codes = sorted({int(code) for code in rejection_codes})
    refused = (
        t["upload_refused"].format(codes=", ".join(str(code) for code in codes))
        if codes and any(c.state in _PENDING_STATES for c in checks)
        else None
    )
    # Why a passing SCA gate passed, when something was left out of it.
    left_out = sum(c.excluded_component_count or 0 for c in checks if c.verdict == "pass")

    def compose(form: _Form) -> str:
        def show(group: Sequence[CheckResult], explained: bool) -> str:
            if explained:
                return _listed(group, t)
            return _names(group, t, None if form.every_name else _SHORT_NAMES)

        parts = [f"{word}: {show(decisive, form.deciding_reasons)}" if decisive else word]
        if warned:
            parts.append(f"{t['warning']}: {show(warned, form.warned_reasons)}")
        if observed and form.observed_count:
            count = t["observed"].format(count=len(observed))
            parts.append(f"{count}; {_listed(observed, t)}" if form.observed_reasons else count)
        # Before the refusal note, which is read back from the end.
        if left_out and form.scope_note:
            parts.append(t["scope_excluded"].format(count=left_out))
        if refused:
            parts.append(refused)
        return ". ".join(parts)

    for form in _FORMS:
        description = compose(form)
        if len(description) <= limit:
            break
    return StatusPlan(target_state=target, description=clip_description(description, limit) or "")


def enforced_overall(checks: Sequence[CheckResult]) -> Overall:
    """The build's answer as the status can enforce it: only gates whose
    ``commit_status_enforcement_mode`` is ``block`` decide (one failing is
    ``fail``, else one pending is ``pending``, else ``pass``). Like
    ``gate_checks.overall_verdict`` with the commit status cap, so a gate
    capped at ``observe`` (an upload gate until a protected verdict key
    exists) changes neither the status nor the stored answer, whichever run
    of the commit counts. Without any scan or run (``lacks_evidence``) what
    would be a pass is ``pending``."""
    deciding = [c.verdict for c in checks if c.policy.commit_status_enforcement_mode == "block"]
    if "fail" in deciding:
        return "fail"
    if "pending" in deciding or lacks_evidence(checks):
        return "pending"
    return "pass"


#: From worst to best.
_WORST_STATE = ("failure", "error", "pending", "success")


def _worst(
    refs: Sequence[str | None], evaluations: Sequence[ChecksEvaluation], states: Sequence[str]
) -> tuple[str | None, tuple[CheckResult, ...]]:
    """The ref with the worst result, and that result: by the status posted, which the
    build's answer goes with, then by the gates that fail or wait without deciding it.
    The first of ``refs`` among equals."""

    def rank(at: int) -> tuple[int, ...]:
        checks = evaluations[at].checks
        verdicts = [check.verdict for check in checks]
        return (
            _WORST_STATE.index(states[at]),
            -verdicts.count("fail"),
            -verdicts.count("pending"),
        )

    at = min(range(len(refs)), key=rank)
    return refs[at], evaluations[at].checks


def _asked_keys(asked: Iterable[AskedEntry]) -> list[AskedRef]:
    return [AskedRef(*ref_key(one.ref), one.scan_id) for one in asked]


def _with_more(
    evaluations: Sequence[ChecksEvaluation], refs: Sequence[str | None], more: bool
) -> list[ChecksEvaluation]:
    """``evaluations`` of ``refs``, where the one without a ref stands for the refs
    that are not kept, when there are ``more``."""
    return [
        not_every_ref(found) if more and ref is None else found
        for ref, found in zip(refs, evaluations, strict=True)
    ]


def _scan_judged(evaluation: ChecksEvaluation) -> uuid.UUID | None:
    return evaluation.check("sca").scan_id


def verdict_sha_source(checks: Sequence[CheckResult]) -> str | None:
    """One ``sha_source`` for the verdict: ``caller`` when an upload run the
    CI reported is part of it (the weakest source), else the SCA scan's."""
    if any(c.sha_source == "caller" and c.run_ids for c in checks):
        return "caller"
    for check in checks:
        if check.check_type == "sca":
            return check.sha_source
    return None


async def recent_rejection_codes(
    session: AsyncSession, project_id: uuid.UUID, *, now: datetime | None = None
) -> list[int]:
    """Status codes of uploads to the project refused in the current or the
    previous hour bucket. Only refusals recorded with the project (the caller
    could see it) are here; a hidden 404 never is."""
    cutoff = (now or datetime.now(tz=UTC)) - REJECTION_LOOKBACK
    rows = (
        await session.execute(
            select(SecurityCheckUploadRejection.status_code)
            .where(
                SecurityCheckUploadRejection.project_id == project_id,
                SecurityCheckUploadRejection.last_rejected_at >= cutoff,
            )
            .distinct()
        )
    ).scalars()
    return sorted(int(code) for code in rows)


# ---------------------------------------------------------------------------
# Posting
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Delivery:
    """The outcome of one post."""

    #: ``gate_verdicts.delivery_state``: none, unknown, posted or failed.
    state: str
    #: The host accepted this request.
    posted: bool = False
    reason: str | None = None
    response_code: int | None = None
    #: Whether a request was sent to the host (counts in ``delivery_attempts``).
    attempted: bool = False
    #: The host refused the post as the state it already had (GitLab).
    unchanged: bool = False
    #: The host account the host says wrote the status (unit 4-14). An app
    #: installation posts as its bot, which no connection records.
    author_id: str | None = None

    @property
    def maybe_sent(self) -> bool:
        """This request may have reached the host without an answer."""
        return self.state == "unknown" and self.reason != "earlier_post_unsettled"


AdapterFactory = Callable[..., VcsAdapter]
PublisherResolver = Callable[..., Awaitable[PublisherTarget | None]]

#: Transport errors after which the request may have reached the host.
_MAYBE_SENT = (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError, httpx.ReadTimeout)
#: Gateway answers: a proxy or load balancer in front of the host may have
#: passed the request on before it gave up.
_GATEWAY_CODES = frozenset({502, 503, 504})


def _reason_for(exc: VcsError) -> str:
    if isinstance(exc, VcsUnauthorized):
        return "host_unauthorized"
    if isinstance(exc, VcsNotFound):
        return "host_not_found"
    if isinstance(exc, VcsInputError | VcsRefused):
        return "host_refused"
    return "host_unavailable"


def _failed_delivery(exc: VcsError, target: PublisherTarget) -> Delivery:
    cause = exc.__cause__
    maybe_sent = (
        isinstance(cause, _MAYBE_SENT)
        or isinstance(cause, httpx.WriteTimeout)
        or exc.response_code in _GATEWAY_CODES
    )
    timed_out = isinstance(cause, httpx.TimeoutException) and maybe_sent
    reason = "host_timeout" if timed_out else _reason_for(exc)
    log.warning(
        "gate_verdict.post_failed",
        reason=reason,
        error=type(exc).__name__,
        cause=type(cause).__name__ if cause is not None else None,
        response_code=exc.response_code,
        credential_source=target.source,
        connection_id=str(target.connection_id) if target.connection_id else None,
    )
    return Delivery(
        state="unknown" if maybe_sent else "failed",
        reason=reason,
        response_code=exc.response_code,
        attempted=maybe_sent or exc.response_code is not None or not isinstance(exc, VcsInputError),
    )


async def deliver(
    target: PublisherTarget | None,
    *,
    commit_sha: str,
    status_name: str,
    host_state: str,
    description: str,
    pipeline_id: int | None,
    target_url: str | None = None,
    session: AsyncSession | None = None,
    adapter_factory: AdapterFactory | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> Delivery:
    """Open ``target``'s credential and post the status; never raises for
    the host.

    The whole call, minting the token or screening the address through the
    answer, runs under :data:`POST_DEADLINE_SECONDS`. A credential that
    fails to open, or a deadline passed before the request went out, is
    ``failed`` (nothing reached the host); a deadline passed after it went
    out is ``unknown`` (``host_timeout``). ``session`` is the caller's,
    for an installation token mint."""
    if target is None:
        return Delivery(state="none", reason="no_connection")
    if target.host_kind == "gitlab" and pipeline_id is None:
        return Delivery(state="none", reason="pipeline_id_required")
    factory = adapter_factory or adapter_for
    sending = False
    try:
        async with asyncio.timeout(POST_DEADLINE_SECONDS):
            try:
                publisher = await target.open(session, http_client=http_client)
            except PublisherUnavailable as exc:
                return Delivery(state="failed", reason=exc.reason)
            credential: VcsCredential = publisher.credential
            async with factory(
                credential,
                http_client=http_client,
                agent="gate-verdict",
                timeout=POST_TIMEOUT_SECONDS,
            ) as adapter:
                sending = True
                posted = await adapter.post_commit_status(
                    repo_full_name=publisher.repo_full_name,
                    sha=commit_sha,
                    state=host_state,
                    name=status_name,
                    description=description,
                    target_url=target_url,
                    pipeline_id=pipeline_id,
                )
    except TimeoutError:
        log.warning(
            "gate_verdict.post_failed",
            reason="host_timeout",
            error="TimeoutError",
            sent=sending,
            credential_source=target.source,
            connection_id=str(target.connection_id) if target.connection_id else None,
        )
        if not sending:
            return Delivery(state="failed", reason="host_timeout")
        return Delivery(state="unknown", reason="host_timeout", attempted=True)
    except VcsError as exc:
        return _failed_delivery(exc, target)
    if posted.unchanged:
        return Delivery(
            state="posted", posted=True, response_code=400, attempted=True, unchanged=True
        )
    author_id = posted.status.author.id if posted.status is not None else None
    return Delivery(
        state="posted", posted=True, response_code=201, attempted=True, author_id=author_id
    )


# ---------------------------------------------------------------------------
# The whole write
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubmittedVerdict:
    verdict: GateVerdict
    checks: tuple[CheckResult, ...]
    plan: StatusPlan
    delivery: Delivery
    repository: str | None = None
    host_kind: str | None = None
    #: For the job log summary: the worst findings, how many more, and the
    #: language the text is written in.
    violations: tuple[Violation, ...] = ()
    remaining: int = 0
    language: str = "en"


def _expected_repository(project: Project, target: PublisherTarget | None) -> str | None:
    """Where a status for the project goes: the connection's repository, or
    without one the path of the project's ``git_url``; None when neither."""
    if target is not None:
        return target.repo_full_name
    key = repository_key(project.git_url)
    return key.split("/", 1)[1] if key else None


def loggable_repository(value: str) -> str:
    """A repository the caller named, fit for the log: user information,
    query and fragment taken out of a URL (``https://user:token@host/a?t=x``
    and ``user@host:a/b`` forms alike), then masked."""
    text_value = value.strip()
    if "://" in text_value:
        try:
            parts = urlsplit(text_value)
            host = parts.hostname or ""
            port = f":{parts.port}" if parts.port else ""
            text_value = f"{parts.scheme}://{host}{port}{parts.path}"
        except ValueError:
            text_value = text_value.split("://", 1)[0] + "://"
    else:
        text_value = text_value.split("?", 1)[0].split("#", 1)[0]
        if "@" in text_value:
            text_value = text_value.rsplit("@", 1)[1]
    return mask_pii(text_value)


async def _check_scan(
    session: AsyncSession,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    commit_sha: str,
    ref: str | None,
) -> None:
    row = (
        await session.execute(
            select(Scan.id, Scan.scanned_sha).where(
                Scan.id == scan_id,
                Scan.project_id == project_id,
                cast(Scan.status, String) == "succeeded",
            )
        )
    ).one_or_none()
    if row is None:
        raise VerdictScanNotFound()
    if row.scanned_sha != commit_sha:
        raise VerdictCommitMismatch()
    if ref is None and await newest_scan_of_commit(session, project_id, commit_sha) != scan_id:
        raise VerdictScanNotSelectable()


def _is_lock_timeout(exc: DBAPIError) -> bool:
    code = getattr(getattr(exc, "orig", None), "sqlstate", None) or getattr(
        getattr(exc, "orig", None), "pgcode", None
    )
    return code == "55P03"


@asynccontextmanager
async def _busy_on_lock_timeout() -> AsyncIterator[None]:
    """A lock wait past ``lock_timeout`` (SQLSTATE 55P03), whichever lock it
    was (the head, a status name, evidence a retention sweep holds), is
    :class:`VerdictBusy`: asking again later is the answer."""
    try:
        yield
    except DBAPIError as exc:
        if _is_lock_timeout(exc):
            raise VerdictBusy() from exc
        raise


@asynccontextmanager
async def _snapshot(session: AsyncSession) -> AsyncIterator[None]:
    """One REPEATABLE READ, READ ONLY transaction on the pinned connection,
    begun now (its snapshot is taken at its first read) and rolled back.
    Set with ``SET TRANSACTION`` rather than connection options, which on a
    pinned connection would outlive the transaction."""
    assert not session.in_transaction(), "the snapshot needs a fresh transaction"
    await session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
    try:
        yield
    finally:
        await session.rollback()


@asynccontextmanager
async def _pinned_session(engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    """A session on one connection held until the end, whose session-level
    advisory locks are given back on the way out. When that fails (or the
    exit is interrupted) the connection is closed instead of returned to
    the pool, which releases them on the server."""
    async with engine.connect() as connection:
        session = AsyncSession(bind=connection, expire_on_commit=False)
        try:
            yield session
        finally:
            try:
                await release_session_locks(session)
            except BaseException:
                await connection.invalidate()
                raise
            finally:
                await session.close()


async def _unsettled_since(
    session: AsyncSession, verdict: GateVerdict, *, now: datetime, own: datetime | None
) -> bool:
    """Whether a request of the key, ``verdict``'s own earlier ones
    included, may have reached the host without an answer within
    :data:`SETTLE_SECONDS` and so may still land. Read from
    ``delivery_maybe_sent_at``, which a later success of a row does not
    clear. ``own`` is the verdict's value before the attempt being judged
    (whose own mark is not an earlier request)."""
    cutoff = now - timedelta(seconds=SETTLE_SECONDS)
    if own is not None and own >= cutoff:
        return True
    found = await session.scalar(
        select(GateVerdict.id)
        .where(
            GateVerdict.project_id == verdict.project_id,
            GateVerdict.commit_sha == verdict.commit_sha,
            GateVerdict.status_name == verdict.status_name,
            GateVerdict.id != verdict.id,
            GateVerdict.delivery_maybe_sent_at >= cutoff,
        )
        .limit(1)
    )
    return found is not None


async def _post_and_record(
    session: AsyncSession,
    verdict: GateVerdict,
    target: PublisherTarget | None,
    *,
    adapter_factory: AdapterFactory | None,
    http_client: httpx.AsyncClient | None,
) -> Delivery:
    """Post ``verdict`` as stored and write the outcome. Runs under the head
    lock held at session level, with no transaction open on entry; commits
    before sending (state ``unknown``) and after."""
    will_send = target is not None and not (
        target.host_kind == "gitlab" and verdict.delivery_pipeline_id is None
    )
    previous = verdict.delivery_maybe_sent_at
    if will_send:
        previous = await mark_sending(session, verdict)
        await session.commit()
    delivery = await deliver(
        target,
        commit_sha=verdict.commit_sha,
        status_name=verdict.status_name,
        host_state=HOST_STATES[verdict.target_state],
        description=verdict.delivery_description or "",
        pipeline_id=verdict.delivery_pipeline_id,
        target_url=gate_verdict_url(verdict.project_id, verdict.id),
        session=session,
        adapter_factory=adapter_factory,
        http_client=http_client,
    )
    # A token mint read in a transaction of its own; end it (commit keeps
    # the loaded rows, a rollback would expire them) so now() is after the post.
    await session.commit()
    now = await session.scalar(select(text("now()")))
    if delivery.state == "posted" and await _unsettled_since(
        session, verdict, now=now, own=previous
    ):
        delivery = Delivery(
            state="unknown",
            posted=True,
            reason="earlier_post_unsettled",
            response_code=delivery.response_code,
            attempted=True,
            unchanged=delivery.unchanged,
            author_id=delivery.author_id,
        )
    await record_delivery(
        session,
        verdict,
        state=delivery.state,
        reason=delivery.reason,
        posted=delivery.posted,
        attempted=delivery.attempted,
        response_code=delivery.response_code,
        poster_user_id=(target.token_user_id or delivery.author_id) if target else None,
        maybe_sent=delivery.maybe_sent,
        previous_maybe_sent_at=previous,
    )
    await session.commit()
    return delivery


async def submit_verdict(
    engine: AsyncEngine,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    scan_id: uuid.UUID | None = None,
    pipeline_id: int | None = None,
    repository: str | None = None,
    ref: str | None = None,
    created_by_user_id: uuid.UUID | None = None,
    created_by_api_key_id: uuid.UUID | None = None,
    resolver: PublisherResolver | None = None,
    adapter_factory: AdapterFactory | None = None,
    http_client: httpx.AsyncClient | None = None,
    after_lock: Callable[[], Awaitable[None]] | None = None,
    clear_refs_of: uuid.UUID | None = None,
) -> SubmittedVerdict:
    """Write and post one verdict (see the module text) on one connection of
    ``engine``. The caller must not hold a connection of the same pool
    while it waits. On a :class:`VerdictRequestError` nothing is written.

    A commit has one status, and what was approved for one ref does not count for
    another. So the commit is judged for every ref it was asked for so far, ``ref``
    included (a request without a full name, :func:`full_ref`, counts as one for
    which nothing approved counts), and the worst result is the verdict's. The verdict
    says whose result it is, and the audit log which ref asked when that is another.
    Asked for as more refs than are kept, the commit does not pass. Which refs are
    taken over from the verdict before is in :mod:`services.gate_verdict_refs`; the
    audit log has those that were deleted.

    ``clear_refs_of`` is the verdict in force whose refs are forgotten
    (:class:`VerdictSuperseded` when it is another one by now), for a request without
    a ref. The status then goes to the pipeline of that verdict.

    Each ref is judged on the commit's scan for it now, which the portal chooses.
    ``scan_id`` has to be a scan of the commit, and without a ref the newest; it does
    not choose.

    ``resolver``, ``adapter_factory`` and ``http_client`` are the code host
    seams; ``after_lock`` runs once the head lock is held, for tests that
    interleave two writers."""
    sha = normalize_commit_sha(commit_sha)
    if sha is None:  # pragma: no cover - the route always passes one
        raise ValueError("commit_sha is required")
    ref = requested_ref = full_ref(ref)
    async with _pinned_session(engine) as session:
        project = await session.get(Project, project_id)
        if project is None:  # pragma: no cover - the route authorised it
            raise VerdictScanNotFound()
        if scan_id is not None:
            await _check_scan(session, project_id, scan_id, sha, ref)

        # The target only (database reads): its credential is made inside
        # the post's deadline, after the slot and the lock.
        resolve = resolver or vcs_connection_service.resolve_status_target
        target = await resolve(session, project_id)
        if repository is not None:
            expected = _expected_repository(project, target)
            if expected is not None and expected.casefold() != repository.strip().casefold():
                log.warning(
                    "gate_verdict.repository_mismatch",
                    project_id=str(project_id),
                    named=loggable_repository(repository),
                )
                raise VerdictRepositoryMismatch()

        if project.archived_at is not None:
            raise VerdictProjectArchived()
        if (
            await try_hold_slot(session, project_id, gate_verdict_max_concurrent_per_project())
            is None
        ):
            raise VerdictTooManyWrites()
        async with _busy_on_lock_timeout():
            try:
                status_name = await status_name_for(session, project)
            except StatusNameUnavailable as exc:
                raise VerdictNameUnavailable() from exc
            await hold_head_lock(session, project_id, sha, status_name)
        # The status name reservation commits; the session-level locks stay.
        await session.commit()
        if after_lock is not None:
            await after_lock()
        previous = await head_verdict(session, project_id, sha, status_name)
        if clear_refs_of is not None:
            if previous is None or previous.id != clear_refs_of:
                raise VerdictSuperseded()
            pipeline_id = previous.delivery_pipeline_id
        before = [] if previous is None else asked_entries(previous)
        had_more = previous is not None and asked_more(previous)
        await session.commit()

        # The snapshot begins only now, after the lock: a later writer of
        # this commit reads a state at least as new as this one.
        async with _snapshot(session):
            if (
                scan_id is not None
                and requested_ref is None
                and await newest_scan_of_commit(session, project_id, sha) != scan_id
            ):
                raise VerdictScanNotSelectable()
            if clear_refs_of is not None:
                judge = cleared()
            else:
                records = await ref_records(
                    session, project_id, sha, [*before, AskedEntry(ref)]
                )
                # The time the database says, as that of a deletion.
                now = await session.scalar(select(func.now()))
                judge = refs_to_judge(before, had_more, ref, records, now)
            # The one that asks comes first: its result is told among equals.
            asked = sorted(judge.entries, key=lambda one: one.ref != judge.ref)
            first = [one.ref for one in asked]
            evaluations = await evaluate_refs_in_snapshot(
                session, project_id, commit_sha=sha, asked=_asked_keys(asked)
            )
            evaluations = _with_more(evaluations, first, judge.more)
            rejection_codes = await recent_rejection_codes(session, project_id)
            limit = description_limit(target.host_kind if target else None)
            language = host_text_language()
            plans = [plan_status(e.checks, rejection_codes, limit, language) for e in evaluations]
            ref, checks = _worst(first, evaluations, [plan.target_state for plan in plans])
            plan = plans[first.index(ref)]
            violations, remaining = await top_violations(
                session, project_id, checks, limit=TOP_VIOLATIONS
            )
        extras: dict[str, Any] = {}
        if requested_ref != ref:
            extras["requested_ref"] = requested_ref
        if judge.deleted:
            extras["deleted_refs"] = list(judge.deleted)
        if clear_refs_of is not None:
            extras["cleared_refs"] = [one.ref for one in before]
            extras["cleared_more_refs"] = had_more
            extras["previous_verdict_id"] = str(clear_refs_of)

        async with _busy_on_lock_timeout():
            try:
                verdict = await record_verdict(
                    session,
                    project_id=project_id,
                    commit_sha=sha,
                    ref=ref,
                    asked=with_results(
                        judge.entries,
                        {one: p.target_state for one, p in zip(first, plans, strict=True)},
                        {
                            one: _scan_judged(found)
                            for one, found in zip(first, evaluations, strict=True)
                        },
                    ),
                    more_asked=judge.more,
                    status_name=status_name,
                    checks=list(checks),
                    overall=enforced_overall(checks),
                    target_state=plan.target_state,
                    sha_source=verdict_sha_source(checks),
                    created_by_user_id=created_by_user_id,
                    created_by_api_key_id=created_by_api_key_id,
                    delivery_connection_id=target.connection_id if target else None,
                    delivery_app_credential_id=target.app_credential_id if target else None,
                    delivery_pipeline_id=pipeline_id,
                    delivery_description=plan.description,
                    exception_ids=_exceptions_of(evaluations),
                    audit_extras=extras or None,
                )
            except EvidenceMissing as exc:
                raise VerdictEvidenceChanged() from exc
        no_send_reason = (
            "no_connection"
            if target is None
            else "pipeline_id_required"
            if target.host_kind == "gitlab" and pipeline_id is None
            else None
        )
        if no_send_reason is not None:
            verdict.delivery_reason = no_send_reason
        await session.commit()

        # Still under the head lock: the post lands before any later verdict's.
        delivery = await _post_and_record(
            session,
            verdict,
            target,
            adapter_factory=adapter_factory,
            http_client=http_client,
        )
    log.info(
        "gate_verdict.submitted",
        project_id=str(project_id),
        verdict_id=str(verdict.id),
        target_state=plan.target_state,
        delivery_state=delivery.state,
        reason=delivery.reason,
    )
    return SubmittedVerdict(
        verdict=verdict,
        checks=checks,
        plan=plan,
        delivery=delivery,
        repository=target.repo_full_name if target else None,
        host_kind=target.host_kind if target else None,
        violations=violations,
        remaining=remaining,
        language=language,
    )


#: States of the newest verdict that :func:`repost_head` posts again.
REPOST_STATES = frozenset({"unknown", "failed"})


async def repost_head(
    engine: AsyncEngine,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    resolver: PublisherResolver | None = None,
    adapter_factory: AdapterFactory | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> Delivery | None:
    """Post the newest verdict of the key again, unchanged, when its post is
    ``unknown`` or ``failed`` (the repost of 4-13 and a recovery after a
    post that may have landed late). Under the same session-level head lock
    as a write, so it cannot overtake one. Returns None when there is
    nothing to do: no head, the head is ``posted`` or ``none``, or a
    request of the key (the head's own earlier ones included) may still
    land (it would only stay ``unknown``). Raises :class:`VerdictBusy` when
    no write slot of the project is free or the lock is not free in time."""
    sha = normalize_commit_sha(commit_sha)
    assert sha is not None
    async with _pinned_session(engine) as session:
        # A write slot first, as a CI write takes: background reposts count
        # against GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT and never crowd CI
        # writes out. Refused: VerdictBusy, and the next run tries again.
        if (
            await try_hold_slot(session, project_id, gate_verdict_max_concurrent_per_project())
            is None
        ):
            raise VerdictBusy()
        async with _busy_on_lock_timeout():
            await hold_head_lock(session, project_id, sha, status_name)
        await session.commit()
        head = await lock_head(session, project_id, sha, status_name)
        if head is None or head.delivery_state not in REPOST_STATES:
            return None
        now = await session.scalar(select(text("now()")))
        if await _unsettled_since(session, head, now=now, own=head.delivery_maybe_sent_at):
            return None
        await session.commit()
        resolve = resolver or vcs_connection_service.resolve_status_target
        target = await resolve(session, project_id)
        await session.commit()
        delivery = await _post_and_record(
            session, head, target, adapter_factory=adapter_factory, http_client=http_client
        )
    log.info(
        "gate_verdict.reposted",
        project_id=str(project_id),
        verdict_id=str(head.id),
        delivery_state=delivery.state,
        reason=delivery.reason,
    )
    return delivery


# ---------------------------------------------------------------------------
# Re-evaluation (unit 4-13, G5-4)
# ---------------------------------------------------------------------------

#: The note :func:`plan_status` adds for refused uploads, read back from a
#: stored description so a re-evaluation keeps it (the refusal it names is
#: no longer in the lookback an hour later, and the post it was part of
#: has not changed for that).
#: The note is read in either language: the setting may have changed since.
_REFUSED_NOTE = re.compile(
    "(?:{})([0-9, ]+)$".format(
        "|".join(re.escape(t["upload_refused"].split("{")[0]) for t in TEXT.values())
    )
)


def described_language(description: str | None) -> str:
    """The language a stored description is written in, from its first word."""
    korean = tuple(TEXT["ko"][key] for key in ("blocked", "waiting", "passed"))
    return "ko" if (description or "").startswith(korean) else "en"


def carried_rejection_codes(description: str | None) -> list[int]:
    """The upload refusal codes a stored description names, if any."""
    found = _REFUSED_NOTE.search(description or "")
    if found is None:
        return []
    return sorted({int(code) for code in found.group(1).replace(" ", "").split(",") if code})


def pinned_scan_id(verdict: GateVerdict) -> uuid.UUID | None:
    """The SCA scan the verdict was evaluated on, read from its stored
    checks (the evidence column goes NULL when the scan is removed; the
    check keeps the id)."""
    for check in verdict.checks or []:
        if check.get("check_type") == "sca" and check.get("scan_id"):
            return uuid.UUID(str(check["scan_id"]))
    return None


@dataclass(frozen=True)
class Reevaluation:
    """What :func:`reevaluate_head` did with one head."""

    #: ``unchanged`` (nothing written or posted), ``changed`` (a new head
    #: written, and posted unless ``reason`` is ``details_only``) or
    #: ``skipped`` (see ``reason``).
    outcome: str
    reason: str | None = None
    verdict_id: uuid.UUID | None = None
    delivery: Delivery | None = None


def _threshold_of(record: dict[str, Any]) -> str | None:
    value: str | None = (record.get("policy") or {}).get("block_priority")
    return value


def _priority_part(record: dict[str, Any]) -> tuple[Any, ...]:
    """What the findings' stored priorities decide in a gate's stored result:
    the findings that count by them, those they could not judge, and the
    excluded components, which the threshold counts too."""
    return (
        record.get("priority_blocking_count") or 0,
        record.get("priority_unjudged_count") or 0,
        record.get("excluded_component_count") or 0,
    )


def _without_priority(record: dict[str, Any], *, moved: bool) -> dict[str, Any]:
    """A stored gate result without :func:`_priority_part`, and, when that
    ``moved``, without what follows from it: the state, the verdict and the
    reasons a violation hides."""
    rest = dict(record)
    by_priority, _unjudged, _excluded = _priority_part(record)
    for name in (
        "priority_blocking_count",
        "priority_unjudged_count",
        "excluded_component_count",
    ):
        rest.pop(name, None)
    rest["blocking_count"] = record.get("blocking_count", 0) - by_priority
    derived = {REASON_PRIORITY_PENDING, REASON_PRIORITY_UNAVAILABLE, REASON_SCOPE_EXCLUDED}
    if moved:
        rest.pop("state", None)
        rest.pop("verdict", None)
        derived.add(REASON_RUNS_FAILED)
    rest["reason_codes"] = sorted(set(record.get("reason_codes") or ()) - derived)
    return rest


def moved_by_priority_only(
    before: Sequence[dict[str, Any]], after: Sequence[dict[str, Any]]
) -> bool:
    """Whether two stored results of one commit differ in nothing but what
    finding priorities decide, on gates with a priority threshold (unit
    4-23). Read from the results, not from the cause of the re-evaluation:
    triggers of one minute are merged, and the safety net has no cause.
    False when no gate has a threshold, so without one a re-evaluation
    compares what it always did."""
    if len(before) != len(after) or not any(_threshold_of(r) for r in after):
        return False
    for old, new in zip(before, after, strict=True):
        moved = _threshold_of(new) is not None and _priority_part(old) != _priority_part(new)
        if _without_priority(old, moved=moved) != _without_priority(new, moved=moved):
            return False
    return True


def _reason_kinds(record: dict[str, Any]) -> tuple[Any, ...]:
    """The kinds of reason a stored gate result has, without how many: its
    state, whether findings count by severity and by priority, and the
    reason codes the status text can show."""
    by_priority = record.get("priority_blocking_count") or 0
    return (
        record.get("state"),
        (record.get("blocking_count") or 0) > by_priority,
        by_priority > 0,
        sorted(set(record.get("reason_codes") or ()) - {REASON_SCOPE_EXCLUDED}),
    )


def same_reason_kinds(before: Sequence[dict[str, Any]], after: Sequence[dict[str, Any]]) -> bool:
    """Whether a text written for ``before`` still names the right reasons for
    ``after``, gate by gate; its counts may be old."""
    return [_reason_kinds(r) for r in before] == [_reason_kinds(r) for r in after]


def verdict_exception_ids(checks: Sequence[CheckResult]) -> list[uuid.UUID]:
    """The exceptions a verdict records (unit 4-13): those that released a
    result of any gate, sorted, at most ``MAX_EXCEPTION_IDS`` (the column's
    cap; the per-gate counts stay whole)."""
    ids = {i for check in checks for i in check.exception_ids}
    return sorted(ids, key=str)[:MAX_EXCEPTION_IDS]


def _exceptions_of(evaluations: Iterable[ChecksEvaluation]) -> list[uuid.UUID]:
    """Those of every ref: a pass stands on the exceptions of each."""
    return verdict_exception_ids([check for one in evaluations for check in one.checks])


def _result_of(
    target_state: str, overall: str, description: str | None, exception_ids: Iterable[uuid.UUID]
) -> tuple[str, str, str, tuple[uuid.UUID, ...]]:
    """What a re-evaluation compares: the status, the stored answer, the
    description as stored (clipped like the column) and the exceptions
    recorded, so a verdict never keeps naming one that no longer releases
    anything."""
    return (
        target_state,
        overall,
        (description or "")[:DELIVERY_DESCRIPTION_MAX_LENGTH],
        tuple(sorted(exception_ids, key=str)),
    )


#: The fields of a stored check that say what a gate counted and why: what
#: the verdict's page shows. The runs are left out (a newer upload with the
#: same result is the same result).
_DETAIL_FIELDS = (
    "check_type",
    "state",
    "verdict",
    "counts",
    "excepted_counts",
    "blocking_count",
    "priority_blocking_count",
    "priority_unjudged_count",
    "reason_codes",
    "excluded_component_count",
)
#: The policy fields the page shows beside them.
_DETAIL_POLICY_FIELDS = (
    "block_severity",
    "block_priority",
    "enforcement_mode",
    "commit_status_enforcement_mode",
)


def _details_of(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The counts and reasons a re-evaluation compares besides the text: a
    shortened description can be the same for two criticals and three."""
    return [
        {
            **{name: record.get(name) for name in _DETAIL_FIELDS},
            **{name: (record.get("policy") or {}).get(name) for name in _DETAIL_POLICY_FIELDS},
        }
        for record in records
    ]


#: ``request_id`` of the audit rows a re-evaluation writes: no person or
#: key, and no request, asked for them (the cause is in the row's diff).
REEVALUATION_REQUEST_ID = "gate_verdict_reevaluation"
#: The status a head gets when the scan or runs it was judged on are gone:
#: it can no longer be checked, so it no longer passes.
#: The English form; :func:`_evidence_removed` writes the configured language.
EVIDENCE_REMOVED_DESCRIPTION = TEXT["en"]["evidence_removed"]


def _evidence_removed_text(language: str, limit: int) -> str:
    return clip_description(words(language)["evidence_removed"], limit) or ""


@dataclass(frozen=True)
class _Head:
    """What a re-evaluation reads of the head before its snapshot (whose
    rollback expires loaded rows)."""

    id: uuid.UUID
    target_state: str
    description: str | None
    result: tuple[str, str, str, tuple[uuid.UUID, ...]]
    pipeline_id: int | None
    #: The full name of the ref the result is of, and every ref asked for with the
    #: scan it was judged on.
    ref: str | None
    asked: list[AskedEntry]
    more_asked: bool
    pinned: uuid.UUID | None
    carried: list[int]
    checks: list[dict[str, Any]]
    sha_source: str | None


async def reevaluate_head(
    engine: AsyncEngine,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    resolver: PublisherResolver | None = None,
    adapter_factory: AdapterFactory | None = None,
    http_client: httpx.AsyncClient | None = None,
    cause: str = "unspecified",
) -> Reevaluation:
    """Compute the head verdict of the key again and post it only when the
    result differs (unit 4-13).

    Takes one of the project's write slots
    (``GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT``) as a CI write does, then
    the same session-level head lock, so a re-evaluation and a CI write of
    the commit take turns and background work never crowds CI writes out.
    The snapshot begins after the lock as in :func:`submit_verdict`. The
    evaluation is pinned to the SCA scan the head was evaluated on, for each ref
    the commit was asked for, and the worst result is the head's. A ref that was
    deleted since is left out while another is left. The
    upload gates read the commit's runs as a new write would.

    Skipped, with nothing written: no head, an archived or missing project,
    a head outside the repost window (``closed``), a head evaluated without
    an SCA scan while the commit now has one (``scan_appeared``: the CI's
    next write decides, not a re-evaluation), and a project now posting
    under another status name (``status_name_moved``), and a head that does
    not pass whose pinned scan no longer records the commit
    (``scan_commit_changed``, unit 4-22a). The last three stamp the head's
    ``evaluated_at`` and record the reason in ``reevaluation_note``, so the
    safety net moves on to other heads and the verdict page says why the
    result was not judged again. A passing head whose pinned scan lost the
    commit is not skipped: it is judged on that scan like any other, where
    the SCA gate reads ``baseline_sha_mismatch`` and fails, so a pass that
    can no longer be checked does not outlive a revoked exception or a
    stricter policy.

    When a pinned scan, or the evidence of a passing result, is gone, the
    head can no longer be checked: a ``failure`` with
    :data:`EVIDENCE_REMOVED_DESCRIPTION` is written and posted (once;
    ``evidence_gone``).

    The result is the status, its description, the stored ``overall``, the
    exceptions recorded, each gate's counts and reasons
    (:func:`_details_of`), and the refs with the status of each. When only what
    the host does not see differs (counts or exceptions a shortened text does not
    show, or the status of another ref), a new head is
    written with the old one's description and delivery and nothing is posted
    (``details_only``); when the four results before the counts are the
    same, the new head also keeps the old one's repost window
    (:func:`~services.gate_verdict_service.carry_window`). The description is
    compared in the language the head was written in, so changing
    ``HOST_TEXT_LANGUAGE`` alone writes
    nothing; a new head is written in the current language. When they are
    the same nothing is written or posted; only the head's ``evaluated_at``
    is stamped (a Core UPDATE: a check ran, nothing was decided).

    Finding priorities move often (EPSS and KEV daily), so a gate that
    blocks by them (unit 4-23) is posted for them only when the status or
    ``overall`` changes. When they moved and nothing else did
    (:func:`moved_by_priority_only`) and both stay, that is ``details_only``
    too, whatever the text would say now: the description stays the one
    posted, and the window goes on. Otherwise
    a new head is written (created by neither a person nor a key; its audit
    row carries ``cause``) with the old head's pipeline id, and posted
    through the project's connection while the lock is held. A post that
    cannot settle yet stays ``unknown`` and the repost picks it up.

    Raises :class:`VerdictBusy` when no slot is free or the lock is not
    free in time; the head is left to the next trigger or the safety net."""
    token = audit_context.set({"request_id": REEVALUATION_REQUEST_ID})
    try:
        return await _reevaluate_head(
            engine,
            project_id=project_id,
            commit_sha=commit_sha,
            status_name=status_name,
            resolver=resolver,
            adapter_factory=adapter_factory,
            http_client=http_client,
            cause=cause,
        )
    finally:
        audit_context.reset(token)


async def _stamp(session: AsyncSession, head_id: uuid.UUID, note: str | None = None) -> None:
    """Stamp ``evaluated_at`` and say why the head was not judged again
    (``note``, NULL when it was)."""
    await session.execute(
        update(GateVerdict)
        .where(GateVerdict.id == head_id)
        .values(evaluated_at=func.now(), reevaluation_note=note)
        .execution_options(synchronize_session=False)
    )
    await session.commit()


async def _reevaluate_head(
    engine: AsyncEngine,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    resolver: PublisherResolver | None,
    adapter_factory: AdapterFactory | None,
    http_client: httpx.AsyncClient | None,
    cause: str,
) -> Reevaluation:
    sha = normalize_commit_sha(commit_sha)
    assert sha is not None
    async with _pinned_session(engine) as session:
        if (
            await try_hold_slot(session, project_id, gate_verdict_max_concurrent_per_project())
            is None
        ):
            raise VerdictBusy()
        async with _busy_on_lock_timeout():
            await hold_head_lock(session, project_id, sha, status_name)
        await session.commit()
        row = await head_verdict(session, project_id, sha, status_name)
        if row is None:
            return Reevaluation("skipped", "no_head")
        project = await session.get(Project, project_id)
        if project is None or project.archived_at is not None:
            return Reevaluation("skipped", "archived", row.id)
        now = await session.scalar(select(func.now()))
        assert isinstance(now, datetime)
        if row.window_start < now - timedelta(days=gate_verdict_repost_window_days()):
            return Reevaluation("skipped", "closed", row.id)
        head = _Head(
            id=row.id,
            target_state=row.target_state,
            description=row.delivery_description,
            result=_result_of(
                row.target_state, row.overall, row.delivery_description, row.exception_ids
            ),
            pipeline_id=row.delivery_pipeline_id,
            pinned=pinned_scan_id(row),
            carried=carried_rejection_codes(row.delivery_description),
            checks=[dict(c) for c in row.checks],
            sha_source=row.sha_source,
            ref=row.ref,
            asked=asked_entries(row),
            more_asked=asked_more(row),
        )
        await session.commit()
        extras: dict[str, Any] = {
            "reevaluation_cause": cause[:200],
            "previous_verdict_id": str(head.id),
        }
        seams = (resolver, adapter_factory, http_client)

        try:
            async with _snapshot(session):
                left, more, deleted = refs_left(
                    head.asked,
                    head.more_asked,
                    await ref_records(session, project_id, sha, head.asked),
                )
                # The head's own comes first: it stays among equals.
                first = sorted(left, key=lambda one: one.ref != head.ref)
                refs = [one.ref for one in first]
                appeared = (
                    head.pinned is None
                    and await newest_scan_of_commit(session, project_id, sha) is not None
                )
                evaluations = (
                    []
                    if appeared
                    else await evaluate_refs_in_snapshot(
                        session, project_id, commit_sha=sha, asked=_asked_keys(first)
                    )
                )
        except ChecksScanNotFound:
            return await _evidence_removed(
                session, project_id, sha, status_name, head, extras, seams
            )
        if not evaluations:
            await _stamp(session, head.id, "scan_appeared")
            return Reevaluation("skipped", "scan_appeared", head.id)
        evaluations = _with_more(evaluations, refs, more)
        # The host the new post would go to decides the length it is cut to.
        target = await (resolver or vcs_connection_service.resolve_status_target)(
            session, project_id
        )
        limit = description_limit(target.host_kind if target else None)
        described = described_language(head.description)
        plans = [plan_status(e.checks, head.carried, limit, described) for e in evaluations]
        ref, checks = _worst(refs, evaluations, [plan.target_state for plan in plans])
        if (
            head.pinned is not None
            and head.target_state != "success"
            and any(c.check_type == "sca" and c.state == "baseline_sha_mismatch" for c in checks)
        ):
            # The scan the head was judged on no longer records its commit.
            # The portal does not do this to a finished scan (only a queued or
            # running one is started again and cleared); the row was changed
            # outside it. The head already does not pass, so it keeps its
            # result and says why; the CI's next write decides. A passing head
            # goes on and fails below: its pass cannot be checked any more.
            await _stamp(session, head.id, "scan_commit_changed")
            log.warning(
                "gate_verdict.reevaluation_scan_commit_changed",
                project_id=str(project_id),
                verdict_id=str(head.id),
            )
            return Reevaluation("skipped", "scan_commit_changed", head.id)
        overall = enforced_overall(checks)
        exception_ids = _exceptions_of(evaluations)
        same = plans[refs.index(ref)]
        asked = with_results(
            left, {one: p.target_state for one, p in zip(refs, plans, strict=True)}
        )
        result = _result_of(same.target_state, overall, same.description, exception_ids)
        records = [check_record(check) for check in checks]
        # Priorities moved nothing the host has to hear of: the status,
        # ``overall``, the exceptions and the kinds of reason stay. The
        # counts in the text may differ.
        quiet = (
            result[:2] == head.result[:2]
            and result[3] == head.result[3]
            and moved_by_priority_only(head.checks, records)
            and same_reason_kinds(head.checks, records)
        )
        if (
            ref == head.ref
            and (result == head.result or quiet)
            and _details_of(records) == _details_of(head.checks)
            and not deleted
            and same_states(head.asked, asked)
        ):
            await _stamp(session, head.id)
            return Reevaluation("unchanged", None, head.id)

        # The host already shows this state and text: nothing to post.
        shown = quiet or (result[0], result[2]) == (head.result[0], head.result[2])
        plan = same if shown else plan_status(checks, head.carried, limit, host_text_language())
        if quiet:
            plan = replace(plan, description=head.description or plan.description)
        async with _busy_on_lock_timeout():
            try:
                verdict = await record_verdict(
                    session,
                    project_id=project_id,
                    commit_sha=sha,
                    ref=ref,
                    asked=asked,
                    more_asked=more,
                    status_name=status_name,
                    checks=list(checks),
                    overall=overall,
                    target_state=plan.target_state,
                    sha_source=verdict_sha_source(checks),
                    delivery_connection_id=target.connection_id if target else None,
                    delivery_app_credential_id=target.app_credential_id if target else None,
                    delivery_pipeline_id=head.pipeline_id,
                    delivery_description=plan.description,
                    exception_ids=exception_ids,
                    audit_extras=extras | ({"deleted_refs": list(deleted)} if deleted else {}),
                )
            except EvidenceMissing:
                await session.rollback()
                return await _evidence_removed(
                    session, project_id, sha, status_name, head, extras, seams
                )
            except StatusNameTaken:
                await session.rollback()
                await _stamp(session, head.id, "status_name_moved")
                return Reevaluation("skipped", "status_name_moved", head.id)
        if shown:
            await carry_delivery(session, head.id, verdict)
            if result == head.result or quiet:
                # Counts or reasons only: the commit's window goes on. A new
                # ``overall`` or exception list starts it again.
                await carry_window(session, head.id, verdict)
            await session.commit()
            log.info(
                "gate_verdict.reevaluated_details",
                project_id=str(project_id),
                verdict_id=str(verdict.id),
                previous_verdict_id=str(head.id),
                target_state=plan.target_state,
                cause=cause,
            )
            return Reevaluation("changed", "details_only", verdict.id)
        delivery = await _record_and_post(
            session, verdict, target, head.pipeline_id, adapter_factory, http_client
        )
    log.info(
        "gate_verdict.reevaluated",
        project_id=str(project_id),
        verdict_id=str(verdict.id),
        previous_state=head.target_state,
        target_state=plan.target_state,
        delivery_state=delivery.state,
        reason=delivery.reason,
        cause=cause,
    )
    return Reevaluation("changed", None, verdict.id, delivery)


async def _record_and_post(
    session: AsyncSession,
    verdict: GateVerdict,
    target: PublisherTarget | None,
    pipeline_id: int | None,
    adapter_factory: AdapterFactory | None,
    http_client: httpx.AsyncClient | None,
) -> Delivery:
    if target is None:
        verdict.delivery_reason = "no_connection"
    elif target.host_kind == "gitlab" and pipeline_id is None:
        verdict.delivery_reason = "pipeline_id_required"
    await session.commit()
    return await _post_and_record(
        session, verdict, target, adapter_factory=adapter_factory, http_client=http_client
    )


async def _evidence_removed(
    session: AsyncSession,
    project_id: uuid.UUID,
    sha: str,
    status_name: str,
    head: _Head,
    extras: dict[str, Any],
    seams: tuple[PublisherResolver | None, AdapterFactory | None, httpx.AsyncClient | None],
) -> Reevaluation:
    """The head's evidence is gone: write and post a ``failure`` saying so,
    unless the head already is that failure. It is of the head's refs; the next verdict
    leaves out the deleted ones."""
    resolver, adapter_factory, http_client = seams
    target = await (resolver or vcs_connection_service.resolve_status_target)(session, project_id)
    limit = description_limit(target.host_kind if target else None)
    written = {_evidence_removed_text(language, limit) for language in TEXT}
    if head.target_state == "failure" and head.description in written:
        await _stamp(session, head.id)
        return Reevaluation("skipped", "evidence_gone", head.id)
    async with _busy_on_lock_timeout():
        verdict = await record_verdict(
            session,
            project_id=project_id,
            commit_sha=sha,
            ref=head.ref,
            asked=with_results(head.asked, {one.ref: "failure" for one in head.asked}),
            more_asked=head.more_asked,
            status_name=status_name,
            # As stored: the scan and runs it names are dropped from the
            # evidence where they are gone.
            checks=head.checks,
            overall="fail",
            target_state="failure",
            sha_source=head.sha_source,
            delivery_connection_id=target.connection_id if target else None,
            delivery_app_credential_id=target.app_credential_id if target else None,
            delivery_pipeline_id=head.pipeline_id,
            delivery_description=_evidence_removed_text(host_text_language(), limit),
            audit_extras={**extras, "evidence_removed": True},
        )
    delivery = await _record_and_post(
        session, verdict, target, head.pipeline_id, adapter_factory, http_client
    )
    log.warning(
        "gate_verdict.evidence_removed",
        project_id=str(project_id),
        verdict_id=str(verdict.id),
        previous_state=head.target_state,
        delivery_state=delivery.state,
    )
    return Reevaluation("changed", "evidence_gone", verdict.id, delivery)


__all__ = [
    "DELIVERY_REASONS",
    "HOST_STATES",
    "POST_DEADLINE_SECONDS",
    "POST_TIMEOUT_SECONDS",
    "REPOST_STATES",
    "Reevaluation",
    "SETTLE_SECONDS",
    "Delivery",
    "StatusPlan",
    "SubmittedVerdict",
    "VerdictBusy",
    "VerdictCommitMismatch",
    "VerdictEvidenceChanged",
    "VerdictNameUnavailable",
    "VerdictProjectArchived",
    "VerdictRepositoryMismatch",
    "VerdictRequestError",
    "VerdictScanNotFound",
    "VerdictScanNotSelectable",
    "VerdictSuperseded",
    "VerdictTooManyWrites",
    "carried_rejection_codes",
    "deliver",
    "described_language",
    "enforced_overall",
    "loggable_repository",
    "pinned_scan_id",
    "plan_status",
    "recent_rejection_codes",
    "reevaluate_head",
    "repost_head",
    "submit_verdict",
    "verdict_exception_ids",
    "verdict_sha_source",
]
