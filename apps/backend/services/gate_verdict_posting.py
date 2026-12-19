# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Write a gate verdict for a commit and post it as a commit status (stage
4, unit 4-11, G5-3). ``POST /v1/projects/{id}/gate-verdicts`` calls
:func:`submit_verdict` once the caller is authorised.

Order of the work, all in the caller's session except the snapshot:

1. the request checks: a named scan is a succeeded scan of the project
   (:class:`VerdictScanNotFound`), it checked out the commit
   (:class:`VerdictCommitMismatch`, D4-1) and it is the newest scan of that
   commit (:class:`VerdictScanNotSelectable`); the repository the caller
   names is the one the status would be posted to
   (:class:`VerdictRepositoryMismatch`); then the states that are 409: an
   archived project, no free status name;
2. the head lock (``gate_verdict_service.lock_head``): an advisory lock on
   ``(project, commit, status name)`` and the head row ``FOR UPDATE``. A
   second writer of the same key waits here until the first has committed,
   which is after its post (:class:`VerdictBusy` past the wait limit);
3. the per-gate checks (unit 4-08) in a REPEATABLE READ snapshot on a second
   session, begun after the lock is held, so a later writer always reads a
   state at least as new as an earlier one;
4. the verdict row (unit 4-10) and, still under the lock, the post through
   the project's connection (``vcs_connection_service``); the delivery
   result is written to the row and the transaction commits.

So two writes for one commit post in the order their verdicts were written,
and an older verdict never lands on the host after a newer one. A host call
that the portal gave up on (timeout) but the host applied late is the one
order the lock cannot see; the next write or the repost (4-13) corrects it.

What the status says (:func:`plan_status`). Each gate counts with its
``commit_status_enforcement_mode`` (unit 4-04: container, DAST and the upload
gates are capped at ``observe`` until a protected verdict key exists):

- ``block``: a failing gate makes the status ``failed``; a pending one
  (a scan in flight, or a missing run under ``missing_run_mode=pending``)
  makes it ``pending`` unless another gate failed;
- ``warn``: a failing gate leaves ``success`` and adds a note;
- ``observe``: a failing gate leaves ``success`` and the description counts
  what would block.

A missing run follows D4-4: a gate with no completed run is ``no_run``, which
``missing_run_mode`` (``failed`` by default) turns into a failing verdict.
There is no "no scan means pass" here, unlike ``evaluate_gate``. When the
project has refused uploads in the current or the previous hour, the
description names their status codes, so "no run" can be told apart from
"the upload was refused".

A post that fails keeps the verdict: the answer carries ``posted: false`` and
a reason code (:data:`DELIVERY_REASONS`). No host response body, token or
exception text reaches the answer or the log; only the exception class and
the host's status code are logged.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
import structlog
from sqlalchemy import String, cast, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.logging import mask_pii
from integrations.vcs import (
    VcsAdapter,
    VcsBadGateway,
    VcsCredential,
    VcsError,
    VcsInputError,
    VcsNotFound,
    VcsUnauthorized,
    adapter_for,
)
from models import Project, Scan, SecurityCheckUploadRejection
from models.gate_verdict import GateVerdict
from services import vcs_connection_service
from services.gate_checks import (
    CheckResult,
    checks_snapshot,
    evaluate_checks_in_snapshot,
    newest_scan_of_commit,
    normalize_commit_sha,
    overall_verdict,
)
from services.gate_verdict_service import (
    EvidenceMissing,
    StatusNameUnavailable,
    lock_head,
    record_delivery,
    record_verdict,
    repository_key,
    status_name_for,
)
from services.vcs_connection_service import ResolvedPublisher

log = structlog.get_logger("services.gate_verdict_posting")

#: Host call timeout for a post (seconds). Shorter than the head lock wait
#: (10 seconds), so a second writer of the same commit normally gets its turn
#: instead of a 409.
POST_TIMEOUT_SECONDS = 5.0

#: ``target_state`` (``gate_verdicts``) to the adapter's state word.
HOST_STATES: dict[str, str] = {
    "success": "success",
    "failure": "failed",
    "pending": "pending",
    "error": "canceled",
}

#: Why a verdict was not posted (``posted: false``).
DELIVERY_REASONS: tuple[str, ...] = (
    # No connection serves the project: VCS_CONNECTIONS_ENABLED is off, the
    # project has no git_url, or no binding or app installation covers it.
    "no_connection",
    # The connection is a GitLab one and the request had no pipeline_id.
    "pipeline_id_required",
    # The host rejected the credential (401 or 403).
    "host_unauthorized",
    # The host answered 404: the repository or the commit is not there, or
    # (GitLab) the pipeline belongs to another commit.
    "host_not_found",
    # The host was not reached, timed out, or answered 5xx or something else.
    "host_unavailable",
    # The adapter refused the request before sending it.
    "host_refused",
)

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
    """The named scan is not the newest scan of the commit (422)."""

    code = "scan_not_selectable"


class VerdictRepositoryMismatch(VerdictRequestError):
    """The repository the caller named is not where the status goes (422)."""

    code = "repository_mismatch"


class VerdictProjectArchived(VerdictRequestError):
    """The project is archived (409)."""

    code = "project_archived"


class VerdictBusy(VerdictRequestError):
    """Another write of the same commit held the head lock too long (409)."""

    code = "verdict_busy"


class VerdictNameUnavailable(VerdictRequestError):
    """No status name was free for the project on its repository (409)."""

    code = "status_name_unavailable"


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


def _gate_detail(check: CheckResult) -> str:
    """Why one gate does not pass, in a few words."""
    if check.state == "violation":
        if check.blocking_count:
            return f"{check.blocking_count} at or above {check.policy.block_severity}"
        if check.blocked_by:
            return ", ".join(check.blocked_by)
        return "violation"
    if check.state == "no_run":
        return "no completed run"
    if check.state == "processing":
        return "in progress"
    if check.state == "baseline_sha_mismatch":
        return "scan of another commit"
    return check.state


def _listed(checks: Sequence[CheckResult]) -> str:
    return "; ".join(f"{c.check_type} {_gate_detail(c)}" for c in checks)


def plan_status(checks: Sequence[CheckResult], rejection_codes: Sequence[int] = ()) -> StatusPlan:
    """The status and its description for ``checks`` (see the module text).

    The description is plain ASCII; the adapter clips it to the host's
    limit (255 characters)."""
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
        target, head = "failure", f"Blocked: {_listed(blocking)}"
    elif waiting:
        target, head = "pending", f"Waiting: {_listed(waiting)}"
    else:
        target, head = "success", "Passed"
    parts = [head]
    if warned:
        parts.append(f"Warning: {_listed(warned)}")
    if observed:
        would_block = sum(c.blocking_count for c in observed)
        parts.append(f"Observed, would block: {would_block} finding(s); {_listed(observed)}")
    codes = sorted({int(code) for code in rejection_codes})
    if codes and any(c.state in _PENDING_STATES for c in checks):
        parts.append("Upload refused: HTTP " + ", ".join(str(code) for code in codes))
    return StatusPlan(target_state=target, description=". ".join(parts))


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
    posted: bool
    reason: str | None = None
    response_code: int | None = None
    #: Whether a request was sent to the host (counts in ``delivery_attempts``).
    attempted: bool = False
    #: The host refused the post as the state it already had (GitLab).
    unchanged: bool = False


AdapterFactory = Callable[..., VcsAdapter]
PublisherResolver = Callable[..., Awaitable[ResolvedPublisher | None]]


def _reason_for(exc: VcsError) -> str:
    if isinstance(exc, VcsUnauthorized):
        return "host_unauthorized"
    if isinstance(exc, VcsNotFound):
        return "host_not_found"
    if isinstance(exc, VcsInputError):
        return "host_refused"
    if isinstance(exc, VcsBadGateway):
        return "host_unavailable"
    return "host_unavailable"


async def deliver(
    publisher: ResolvedPublisher | None,
    *,
    commit_sha: str,
    status_name: str,
    plan: StatusPlan,
    pipeline_id: int | None,
    adapter_factory: AdapterFactory | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> Delivery:
    """Post the status through ``publisher``; never raises for the host."""
    if publisher is None:
        return Delivery(posted=False, reason="no_connection")
    credential: VcsCredential = publisher.credential
    if credential.host_kind == "gitlab" and pipeline_id is None:
        return Delivery(posted=False, reason="pipeline_id_required")
    factory = adapter_factory or adapter_for
    try:
        async with factory(
            credential, http_client=http_client, agent="gate-verdict", timeout=POST_TIMEOUT_SECONDS
        ) as adapter:
            posted = await adapter.post_commit_status(
                repo_full_name=publisher.repo_full_name,
                sha=commit_sha,
                state=plan.host_state,
                name=status_name,
                description=plan.description,
                pipeline_id=pipeline_id,
            )
    except VcsError as exc:
        reason = _reason_for(exc)
        log.warning(
            "gate_verdict.post_failed",
            reason=reason,
            error=type(exc).__name__,
            response_code=exc.response_code,
            credential_source=credential.source,
            connection_id=str(credential.connection_id) if credential.connection_id else None,
        )
        return Delivery(
            posted=False,
            reason=reason,
            response_code=exc.response_code,
            attempted=exc.response_code is not None or not isinstance(exc, VcsInputError),
        )
    if posted.unchanged:
        return Delivery(posted=True, response_code=400, attempted=True, unchanged=True)
    return Delivery(posted=True, response_code=201, attempted=True)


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


def _expected_repository(project: Project, publisher: ResolvedPublisher | None) -> str | None:
    """Where a status for the project goes: the connection's repository, or
    without one the path of the project's ``git_url``; None when neither."""
    if publisher is not None:
        return publisher.repo_full_name
    key = repository_key(project.git_url)
    return key.split("/", 1)[1] if key else None


async def _check_scan(
    session: AsyncSession, project_id: uuid.UUID, scan_id: uuid.UUID, commit_sha: str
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
    if await newest_scan_of_commit(session, project_id, commit_sha) != scan_id:
        raise VerdictScanNotSelectable()


def _is_lock_timeout(exc: DBAPIError) -> bool:
    code = getattr(getattr(exc, "orig", None), "sqlstate", None) or getattr(
        getattr(exc, "orig", None), "pgcode", None
    )
    return code == "55P03"


async def submit_verdict(
    session: AsyncSession,
    *,
    project: Project,
    commit_sha: str,
    scan_id: uuid.UUID | None = None,
    pipeline_id: int | None = None,
    repository: str | None = None,
    created_by_user_id: uuid.UUID | None = None,
    created_by_api_key_id: uuid.UUID | None = None,
    resolver: PublisherResolver | None = None,
    adapter_factory: AdapterFactory | None = None,
    http_client: httpx.AsyncClient | None = None,
    snapshot_session: Callable[[], AsyncSession] | None = None,
    after_lock: Callable[[], Awaitable[None]] | None = None,
) -> SubmittedVerdict:
    """Write and post one verdict (see the module text). Commits on success;
    on a :class:`VerdictRequestError` nothing is written and the caller rolls
    back. ``commit_sha`` must already be normalised.

    ``resolver``, ``adapter_factory`` and ``http_client`` are the code host
    seams; ``after_lock`` runs once the head lock is held, for tests that
    interleave two writers."""
    sha = normalize_commit_sha(commit_sha)
    if sha is None:  # pragma: no cover - the route always passes one
        raise ValueError("commit_sha is required")
    project_id = project.id
    if scan_id is not None:
        await _check_scan(session, project_id, scan_id, sha)

    resolve = resolver or vcs_connection_service.resolve_status_publisher
    publisher = await resolve(session, project_id, http_client=http_client)
    if repository is not None:
        expected = _expected_repository(project, publisher)
        if expected is not None and expected.casefold() != repository.strip().casefold():
            log.warning(
                "gate_verdict.repository_mismatch",
                project_id=str(project_id),
                named=mask_pii(repository),
            )
            raise VerdictRepositoryMismatch()

    if project.archived_at is not None:
        raise VerdictProjectArchived()
    try:
        status_name = await status_name_for(session, project)
    except StatusNameUnavailable as exc:
        raise VerdictNameUnavailable() from exc
    except DBAPIError as exc:
        if _is_lock_timeout(exc):
            raise VerdictBusy() from exc
        raise
    try:
        await lock_head(session, project_id, sha, status_name)
    except DBAPIError as exc:
        if _is_lock_timeout(exc):
            raise VerdictBusy() from exc
        raise
    if after_lock is not None:
        await after_lock()

    # The snapshot begins only now, after the lock: a later writer of this
    # commit reads a state at least as new as this one.
    open_snapshot = snapshot_session or (lambda: AsyncSession(session.bind, expire_on_commit=False))
    async with open_snapshot() as reader:
        async with checks_snapshot(reader):
            if (
                scan_id is not None
                and await newest_scan_of_commit(reader, project_id, sha) != scan_id
            ):
                raise VerdictScanNotSelectable()
            evaluation = await evaluate_checks_in_snapshot(
                reader, project_id, commit_sha=sha, scan_id=scan_id
            )
            rejection_codes = await recent_rejection_codes(reader, project_id)
    checks = evaluation.checks
    plan = plan_status(checks, rejection_codes)

    try:
        verdict = await record_verdict(
            session,
            project_id=project_id,
            commit_sha=sha,
            status_name=status_name,
            checks=list(checks),
            overall=overall_verdict(checks),
            target_state=plan.target_state,
            sha_source=verdict_sha_source(checks),
            created_by_user_id=created_by_user_id,
            created_by_api_key_id=created_by_api_key_id,
            delivery_connection_id=publisher.credential.connection_id if publisher else None,
            delivery_app_credential_id=publisher.app_credential_id if publisher else None,
        )
    except EvidenceMissing as exc:
        raise VerdictEvidenceChanged() from exc

    # Still under the head lock: the post lands before any later verdict's.
    delivery = await deliver(
        publisher,
        commit_sha=sha,
        status_name=status_name,
        plan=plan,
        pipeline_id=pipeline_id,
        adapter_factory=adapter_factory,
        http_client=http_client,
    )
    await record_delivery(
        session,
        verdict,
        posted=delivery.posted,
        attempted=delivery.attempted,
        response_code=delivery.response_code,
        poster_user_id=publisher.credential.token_user_id if publisher else None,
    )
    await session.commit()
    log.info(
        "gate_verdict.submitted",
        project_id=str(project_id),
        verdict_id=str(verdict.id),
        target_state=plan.target_state,
        posted=delivery.posted,
        reason=delivery.reason,
    )
    return SubmittedVerdict(
        verdict=verdict,
        checks=checks,
        plan=plan,
        delivery=delivery,
        repository=publisher.repo_full_name if publisher else None,
        host_kind=publisher.credential.host_kind if publisher else None,
    )


__all__ = [
    "DELIVERY_REASONS",
    "HOST_STATES",
    "POST_TIMEOUT_SECONDS",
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
    "deliver",
    "plan_status",
    "recent_rejection_codes",
    "submit_verdict",
    "verdict_sha_source",
]
