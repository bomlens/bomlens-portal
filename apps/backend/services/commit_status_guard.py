# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Pending statuses and forgery detection (stage 4, unit 4-14, G5-5).

Two gaps the verdict post of 4-11 leaves open:

* A host merges when every status it shows passed. Our status shows only
  once the CI job asks for a verdict; a pipeline whose job was removed (or
  skipped by its rules) never asks, and the change merges. So when a
  pipeline (token host, Pipeline Hook) or a pull request (app installation)
  starts, a ``pending`` status goes on its commit under the project's name.
  Only a verdict replaces it; a pipeline that never asks keeps it, and the
  change waits (the intended signal).
* A developer may post a status under our name (the hosts let anyone who
  can push post statuses). The guard beat reads who wrote the status under
  our name and, when another account did, posts ours again, writes an audit
  row and tells the project's team admins. The window between the forged
  post and the next run of the beat stays; no host offers a way to close it.

Pending (``COMMIT_STATUS_PENDING_ENABLED``)
------------------------------------------
:func:`pending_status_name` decides whether a project gets one: not archived,
it already posts verdicts under a reserved name on its current repository
(a project whose CI does not ask for verdicts is never held), at least one
gate's commit status mode is ``block`` (an observe-only project is not held
by the portal), and the 4-07 resolution gives a target on the host the event
came from (for an app event, through the app credential that signed it).
:func:`record_pending` writes one row per ``(project, commit, name,
pipeline)``; a second event of the same pipeline writes nothing.

:func:`post_pending` posts the row under the same write slot and head lock
as a verdict (``gate_verdict_posting``), so a verdict and a pending of one
commit take turns and a pending never lands over a verdict being posted:

* a head verdict of ours for the commit and name exists: nothing is posted
  (``verdict_exists``), whatever its state;
* the host already shows a ``pending`` (or ``running``) under our name on
  the pipeline: nothing is posted (``status_on_host``, one pending per head;
  also what keeps our own post from looping through the hook it causes,
  4-00 c);
* anything else under our name with no verdict of ours is not ours: the
  pending is posted over it and the forgery is reported.

Forgery detection (``COMMIT_STATUS_FORGERY_CHECK_ENABLED``)
-----------------------------------------------------------
:func:`check_head` reads the statuses of an open head verdict that was
posted. The account the status must come from is the one the portal posted
it as (``delivery_poster_user_id``: the connection's token account, or for
an app installation the bot the host named in its answer), else the
connection's account. A status under our name from another account is
replaced by the head as stored (state, description, pipeline). When the
account is not known (an app head posted before 4-14 recorded it), a status
whose state differs from ours is replaced the same way; a matching one
cannot be told apart and is left.

:func:`check_pending` does the same for a posted pending of a commit that
still has no verdict of ours: any status but ``pending`` under our name is
someone else's.

Both write the audit row (``commit_status.forged``) and the notifications
(kind ``commit_status_forged``) in the worker, after the repost.

What is never logged: tokens, host response bodies, exception text. The
host account id and name of a forged status go to the audit row and to the
team admins' notification, not to the log.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, TypeVar

import structlog
from sqlalchemy import exists, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from core.config import (
    commit_status_forgery_check_enabled,
    commit_status_pending_enabled,
    gate_verdict_max_concurrent_per_project,
    gate_verdict_repost_window_days,
)
from integrations.vcs import (
    CommitStatus,
    GitHubAdapter,
    GitLabAdapter,
    VcsAdapter,
    VcsError,
    VcsUnauthorized,
    adapter_for,
)
from models import (
    AuditLog,
    CommitStatusPending,
    GateVerdict,
    GitHubAppCredential,
    NotificationPreferences,
    Project,
)
from models.commit_status_pending import PENDING_RETRY_STATES
from services import vcs_connection_service
from services.commit_status_guard_problems import note_check_runs
from services.gate_verdict_posting import (
    HOST_STATES,
    POST_TIMEOUT_SECONDS,
    VerdictBusy,
    _busy_on_lock_timeout,
    _pinned_session,
    _post_and_record,
    _reason_for,
)
from services.gate_verdict_reevaluation import HeadKey, Seams, retry_wait_seconds
from services.gate_verdict_service import (
    head_verdict,
    hold_head_lock,
    lock_head,
    reserved_status_name,
    try_hold_slot,
)
from services.security_check_policy import resolve_check_policies
from services.vcs_connection_service import PublisherTarget, PublisherUnavailable

log = structlog.get_logger("services.commit_status_guard")

#: The text of every pending the portal posts (at most 255 characters).
PENDING_DESCRIPTION = "Waiting for the gate verdict of this pipeline."
#: A list and a post through one credential: twice a verdict post's bound.
GUARD_DEADLINE_SECONDS = 12.0
#: Rows the beat posts again per run, and heads and pendings it reads.
RETRY_BATCH = 100
AUTHORSHIP_BATCH = 50
#: Each part of a beat run has its own budget (seconds).
RETRY_SECONDS = 80.0
AUTHORSHIP_SECONDS = 80.0
#: ``request_id`` of the audit rows the guard writes.
AUDIT_REQUEST_ID = "commit_status_guard"
AUDIT_ACTION = "commit_status.forged"
NOTIFICATION_KIND = "commit_status_forged"
#: States of a listed status that leave a pending in place.
_WAITING_STATES = frozenset({"pending", "running"})
#: A forgery of the same row by the same account is written to the audit
#: log and told once in this window; the status is reposted every time.
REPORT_WINDOW = timedelta(hours=1)
#: Why :func:`pending_status_name` refused, as the pending row's reason.
_INELIGIBLE_REASONS = {
    "archived": "not_enabled",
    "no_status_name": "name_changed",
    "observe_only": "observe_only",
    "no_connection": "no_connection",
    "other_host": "other_target",
    "other_credential": "other_target",
    "other_repository": "other_target",
}

T = TypeVar("T")


# ---------------------------------------------------------------------------
# Which projects get a pending
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PendingEligibility:
    """The status name a pending goes under, or why there is none."""

    status_name: str | None
    reason: str | None = None


async def pending_status_name(
    session: AsyncSession,
    project: Project,
    *,
    host_kind: str,
    app_credential_ids: Sequence[uuid.UUID] = (),
    repo_full_name: str | None = None,
    resolver: Callable[..., Awaitable[PublisherTarget | None]] | None = None,
) -> PendingEligibility:
    """Whether ``project`` gets a pending for an event from ``host_kind``.

    ``app_credential_ids``: for an app event, the credentials whose secret
    verified it; the project's target must be one of them. ``repo_full_name``:
    the repository the event names, which must be the target's."""
    if project.archived_at is not None:
        return PendingEligibility(None, "archived")
    name = await reserved_status_name(session, project)
    if name is None:
        return PendingEligibility(None, "no_status_name")
    policies = await resolve_check_policies(session, project.id)
    if not any(p.commit_status_enforcement_mode == "block" for p in policies.values()):
        return PendingEligibility(None, "observe_only")
    resolve = resolver or vcs_connection_service.resolve_status_target
    target = await resolve(session, project.id)
    if target is None:
        return PendingEligibility(None, "no_connection")
    if target.host_kind != host_kind:
        return PendingEligibility(None, "other_host")
    if host_kind == "github" and target.app_credential_id not in set(app_credential_ids):
        return PendingEligibility(None, "other_credential")
    if repo_full_name is not None and target.repo_full_name.casefold() != repo_full_name.casefold():
        return PendingEligibility(None, "other_repository")
    return PendingEligibility(name)


async def record_pending(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    pipeline_id: int | None,
    source: str,
) -> uuid.UUID | None:
    """Write the row owed for the pipeline; None when it is already there
    (one pending per head). The caller commits."""
    statement = (
        pg_insert(CommitStatusPending)
        .values(
            project_id=project_id,
            commit_sha=commit_sha,
            status_name=status_name,
            pipeline_id=pipeline_id,
            source=source,
        )
        .on_conflict_do_nothing()
        .returning(CommitStatusPending.id)
    )
    found: uuid.UUID | None = await session.scalar(statement)
    return found


# ---------------------------------------------------------------------------
# Host calls
# ---------------------------------------------------------------------------


class HostFailure(Exception):
    """A host call that did not go through: ``state`` ``failed`` (nothing
    reached the host) or ``unknown`` (it may have)."""

    def __init__(self, state: str, reason: str, attempted: bool) -> None:
        super().__init__(reason)
        self.state = state
        self.reason = reason
        self.attempted = attempted


async def _with_adapter(
    session: AsyncSession,
    target: PublisherTarget,
    seams: Seams,
    work: Callable[[VcsAdapter, str], Awaitable[T]],
) -> T:
    """Open ``target``'s credential and run ``work`` with an adapter, the
    whole of it under :data:`GUARD_DEADLINE_SECONDS`. Raises
    :class:`HostFailure`, never the host's error."""
    factory = seams.adapter_factory or adapter_for
    sending = False
    try:
        async with asyncio.timeout(GUARD_DEADLINE_SECONDS):
            try:
                publisher = await target.open(session, http_client=seams.http_client)
            except PublisherUnavailable as exc:
                raise HostFailure("failed", exc.reason, False) from exc
            async with factory(
                publisher.credential,
                http_client=seams.http_client,
                agent="commit-status-guard",
                timeout=POST_TIMEOUT_SECONDS,
            ) as adapter:
                sending = True
                return await work(adapter, publisher.repo_full_name)
    except TimeoutError as exc:
        raise HostFailure("unknown" if sending else "failed", "host_timeout", sending) from exc
    except VcsError as exc:
        log.warning(
            "commit_status_guard.host_failed",
            error=type(exc).__name__,
            response_code=exc.response_code,
            credential_source=target.source,
        )
        raise HostFailure("failed", _reason_for(exc), True) from exc


def newest_named(
    statuses: Sequence[CommitStatus], name: str, pipeline_id: int | None
) -> CommitStatus | None:
    """The status the host shows under ``name`` (on the pipeline, for
    GitLab): the newest one. GitHub lists newest first; GitLab lists the
    newest per name and ref, so the latest ``created_at`` decides."""
    matching = [
        s
        for s in statuses
        if s.name == name and (pipeline_id is None or s.pipeline_id in (None, pipeline_id))
    ]
    if not matching:
        return None
    dated = [s for s in matching if s.created_at]
    if dated:
        return max(dated, key=lambda s: s.created_at or "")
    return matching[0]


def same_state(listed: str, ours: str) -> bool:
    """Whether a listed state is the one we post (``ours`` in the adapter
    vocabulary). GitHub lists ``failure`` and ``error`` alike as
    ``failed``."""
    if listed == ours:
        return True
    return ours == "canceled" and listed == "failed"


@dataclass(frozen=True)
class Account:
    """The host account the portal posts as: its id when known (the
    connection's token account, or the id recorded from an earlier post),
    and for an app installation its bot login (``<slug>[bot]``)."""

    id: str | None
    login: str | None = None


async def our_account(
    session: AsyncSession, target: PublisherTarget, recorded: str | None
) -> Account:
    login = None
    if target.app_credential_id is not None:
        slug = await session.scalar(
            select(GitHubAppCredential.app_slug).where(
                GitHubAppCredential.id == target.app_credential_id
            )
        )
        if slug:
            login = f"{slug}[bot]"
    return Account(recorded or target.token_user_id, login)


def is_ours(status: CommitStatus, account: Account) -> bool | None:
    """Whether ``status`` was written by ``account``; None when neither the
    id nor the login can be compared."""
    if account.id and status.author.id:
        return status.author.id == account.id
    if account.login and status.author.username:
        return status.author.username.casefold() == account.login.casefold()
    return None


async def foreign_check_runs(
    adapter: VcsAdapter, repo: str, sha: str, name: str, project_id: uuid.UUID
) -> list[CommitStatus]:
    """Check runs named like our status (GitHub only). A required check
    matches by name across statuses and check runs, and the portal never
    writes a check run, so every one is someone else's. An app without the
    checks permission cannot read them: logged, noted for the admin health
    panel as a configuration problem, and treated as none."""
    if not isinstance(adapter, GitHubAdapter):
        return []
    try:
        runs = await adapter.list_check_runs(repo_full_name=repo, sha=sha, name=name)
    except VcsError as exc:
        log.warning(
            "commit_status_guard.check_runs_unreadable",
            error=type(exc).__name__,
            response_code=exc.response_code,
        )
        if isinstance(exc, VcsUnauthorized):
            await asyncio.to_thread(note_check_runs, project_id, refused=True)
        return []
    await asyncio.to_thread(note_check_runs, project_id, refused=False)
    return runs


# ---------------------------------------------------------------------------
# Forgery report
# ---------------------------------------------------------------------------


async def _reported_recently(
    session: AsyncSession, target_table: str, target_id: uuid.UUID, author: str
) -> bool:
    found = await session.scalar(
        select(AuditLog.id)
        .where(
            AuditLog.action == AUDIT_ACTION,
            AuditLog.target_table == target_table,
            AuditLog.target_id == str(target_id),
            AuditLog.created_at >= func.now() - REPORT_WINDOW,
            AuditLog.diff["forged_author_key"].astext == author,
        )
        .limit(1)
    )
    return found is not None


async def _report_forgery(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    target_table: str,
    target_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    pipeline_id: int | None,
    forged: CommitStatus,
    reposted_state: str,
    delivery_state: str,
    kind: str = "status",
) -> bool:
    """One audit row, and a notification to each team admin of the project
    who has in-app notifications on. Committed here; a failure is logged
    and never undoes the repost. The same account forging the same row
    again within :data:`REPORT_WINDOW` is not written or told again (the
    caller reposts anyway). Returns whether it was reported."""
    from services.notification_service import create_notification
    from services.security_check_alerts import _admins

    project = await session.get(Project, project_id)
    if project is None:  # pragma: no cover - deleted between the post and here
        return False
    author = forged.author.username or forged.author.id or "unknown"
    # Per commit, and per run for a check run: every workflow run of a shared
    # app (the Actions app) has the same author, and one forger must not
    # hide another behind that author's earlier report.
    who = forged.author.id or forged.author.username or "unknown"
    run = f":{forged.id}" if kind == "check_run" and forged.id else ""
    author_key = f"{kind}:{who}:{commit_sha}{run}"
    if await _reported_recently(session, target_table, target_id, author_key):
        await session.commit()
        log.info(
            "commit_status_guard.forgery_repeated",
            project_id=str(project_id),
            target_table=target_table,
            target_id=str(target_id),
        )
        return False
    session.add(
        AuditLog(
            action=AUDIT_ACTION,
            target_table=target_table,
            target_id=str(target_id),
            actor_user_id=None,
            team_id=project.group_id,
            request_id=AUDIT_REQUEST_ID,
            diff={
                "project_id": str(project_id),
                "commit_sha": commit_sha,
                "status_name": status_name,
                "pipeline_id": pipeline_id,
                "forged_state": forged.host_state or forged.state,
                "forged_author_id": forged.author.id,
                "forged_author_username": forged.author.username,
                "forged_author_key": author_key,
                "forged_kind": kind,
                "reposted_state": reposted_state,
                "delivery_state": delivery_state,
            },
        )
    )
    await session.commit()
    try:
        admins = await _admins(session, project.group_id)
        for user_id in admins:
            in_app = await session.scalar(
                select(NotificationPreferences.in_app_enabled).where(
                    NotificationPreferences.user_id == user_id
                )
            )
            if in_app is False:
                continue
            params = {
                "project_name": project.name,
                "author": author,
                "state": forged.host_state or forged.state,
                "status_name": status_name,
                "commit": commit_sha[:12],
            }
            await create_notification(
                session,
                user_id=user_id,
                kind=NOTIFICATION_KIND,
                title=f"Commit status overwritten in {project.name}",
                body=(
                    f"{author} wrote {params['state']} under {status_name} on commit "
                    f"{params['commit']}. The portal posted its own status again."
                ),
                link=f"/projects/{project_id}/devsecops",
                target_table=target_table,
                target_id=target_id,
                message_key=NOTIFICATION_KIND,
                params=params,
            )
        await session.commit()
    except Exception as exc:  # noqa: BLE001 - the audit row and the repost stand
        await session.rollback()
        log.warning("commit_status_guard.notify_failed", error_type=type(exc).__name__)
    log.warning(
        "commit_status_guard.forgery_detected",
        project_id=str(project_id),
        target_table=target_table,
        target_id=str(target_id),
        delivery_state=delivery_state,
        kind=kind,
    )
    return True


# ---------------------------------------------------------------------------
# Posting a pending
# ---------------------------------------------------------------------------


async def _mark(
    session: AsyncSession,
    pending_id: uuid.UUID,
    *,
    state: str,
    reason: str | None,
    attempted: bool,
    author_id: str | None = None,
) -> None:
    values: dict[str, Any] = {
        "delivery_state": state,
        "delivery_reason": reason,
        "updated_at": func.now(),
    }
    if attempted:
        values["delivery_attempts"] = CommitStatusPending.delivery_attempts + 1
        values["attempted_at"] = func.now()
    if state == "posted":
        values["posted_at"] = func.now()
        values["poster_user_id"] = author_id[:64] if author_id else None
    elif author_id:
        # Our own pending already on the host: whose it is, for the checks.
        values["poster_user_id"] = author_id[:64]
    await session.execute(
        update(CommitStatusPending).where(CommitStatusPending.id == pending_id).values(**values)
    )
    await session.commit()


async def _load_pending(session: AsyncSession, pending_id: uuid.UUID) -> CommitStatusPending | None:
    row: CommitStatusPending | None = await session.scalar(
        select(CommitStatusPending)
        .where(CommitStatusPending.id == pending_id)
        .execution_options(populate_existing=True)
    )
    return row


async def _hold(session: AsyncSession, project_id: uuid.UUID, sha: str, name: str) -> None:
    """A write slot of the project and the head lock, as a verdict write."""
    if await try_hold_slot(session, project_id, gate_verdict_max_concurrent_per_project()) is None:
        raise VerdictBusy()
    async with _busy_on_lock_timeout():
        await hold_head_lock(session, project_id, sha, name)
    await session.commit()


@dataclass(frozen=True)
class PendingResult:
    outcome: str
    reason: str | None = None
    forged: bool = False


async def _still_owed(
    session: AsyncSession, project: Project, target: PublisherTarget, name: str
) -> str | None:
    """Why the pending is no longer owed, as a row reason, or None. The
    receiver judged it when the event came; an admin may since have set
    every gate to observe, or the project's name or target moved, so a
    retry or a check judges it again before it posts."""

    async def fixed(*_: Any, **__: Any) -> PublisherTarget:
        return target

    eligibility = await pending_status_name(
        session,
        project,
        host_kind=target.host_kind,
        app_credential_ids=[target.app_credential_id] if target.app_credential_id else (),
        resolver=fixed,
    )
    if eligibility.status_name is None:
        return _INELIGIBLE_REASONS.get(eligibility.reason or "", "not_enabled")
    if eligibility.status_name != name:
        return "name_changed"
    return None


async def _carry_refused(
    session: AsyncSession,
    project_id: uuid.UUID,
    target: PublisherTarget,
    name: str,
    sha: str,
    pipeline_id: int,
    seams: Seams,
) -> tuple[str, str, bool] | None:
    """Why a verdict is not carried to the hook's pipeline, as the row's
    ``(state, reason, attempted)``, or None to carry it.

    The pipeline id comes from the hook body, which anyone holding the
    project's webhook token can write; the head keeps the highest id it was
    carried to, so a made-up id (2^62) would stop every later carry. The
    pipeline is read on the host first and must be this project's pipeline
    of this commit. The project must also still be owed statuses (not
    archived, a gate in block mode, the same name and target)."""
    project = await session.get(Project, project_id)
    if project is None or project.archived_at is not None:
        await session.commit()
        return "skipped", "not_enabled", False
    refused = await _still_owed(session, project, target, name)
    await session.commit()
    if refused is not None:
        return "skipped", refused, False

    async def read(adapter: VcsAdapter, repo: str) -> str | None:
        if not isinstance(adapter, GitLabAdapter):
            return None
        return await adapter.get_pipeline_sha(repo_full_name=repo, pipeline_id=pipeline_id)

    try:
        host_sha = await _with_adapter(session, target, seams, read)
    except HostFailure as failure:
        if failure.reason == "host_not_found":
            return "skipped", "pipeline_mismatch", True
        return failure.state, failure.reason, failure.attempted
    if host_sha is None or host_sha.lower() != sha.lower():
        log.warning("commit_status_guard.pipeline_mismatch", project_id=str(project_id))
        return "skipped", "pipeline_mismatch", True
    return None


def _carries(head: GateVerdict, target: PublisherTarget | None, pipeline_id: int | None) -> bool:
    """A newer GitLab pipeline of a commit that already has a verdict: the
    merge request reads the statuses of its newest pipeline only, and a
    verdict posted on an older one is not among them, so the verdict is
    posted on the newer pipeline too (question 9 of the 4-14 review)."""
    return (
        target is not None
        and target.host_kind == "gitlab"
        and pipeline_id is not None
        and head.delivery_pipeline_id is not None
        and pipeline_id > head.delivery_pipeline_id
    )


async def post_pending(
    engine: AsyncEngine, pending_id: uuid.UUID, *, seams: Seams | None = None
) -> PendingResult:
    """Post one owed pending (see the module text). Raises
    :class:`VerdictBusy` when no write slot or the head lock is free."""
    seams = seams or Seams()
    async with _pinned_session(engine) as session:
        row = await _load_pending(session, pending_id)
        if row is None or row.delivery_state not in PENDING_RETRY_STATES:
            return PendingResult("nothing")
        project_id, sha, name, pipeline_id = (
            row.project_id,
            row.commit_sha,
            row.status_name,
            row.pipeline_id,
        )
        recorded = row.poster_user_id
        await session.commit()
        await _hold(session, project_id, sha, name)
        row = await _load_pending(session, pending_id)
        if row is None or row.delivery_state not in PENDING_RETRY_STATES:
            return PendingResult("nothing")
        if await head_verdict(session, project_id, sha, name) is not None:
            resolve = seams.resolver or vcs_connection_service.resolve_status_target
            target = await resolve(session, project_id)
            await session.commit()
            head = await lock_head(session, project_id, sha, name)
            carry = head is not None and _carries(head, target, pipeline_id)
            await session.commit()
            if carry:
                assert target is not None and pipeline_id is not None
                blocked = await _carry_refused(
                    session, project_id, target, name, sha, pipeline_id, seams
                )
                if blocked is not None:
                    state, reason, attempted = blocked
                    await _mark(
                        session, pending_id, state=state, reason=reason, attempted=attempted
                    )
                    return PendingResult(state, reason)
                head = await lock_head(session, project_id, sha, name)
                carry = head is not None and _carries(head, target, pipeline_id)
            if carry:
                assert head is not None
                head.delivery_pipeline_id = pipeline_id
                await session.commit()
                delivery = await _post_and_record(
                    session,
                    head,
                    target,
                    adapter_factory=seams.adapter_factory,
                    http_client=seams.http_client,
                )
                await _mark(
                    session, pending_id, state="skipped", reason="verdict_carried", attempted=True
                )
                log.info(
                    "commit_status_guard.verdict_carried",
                    project_id=str(project_id),
                    delivery_state=delivery.state,
                )
                return PendingResult("skipped", "verdict_carried")
            await session.commit()
            await _mark(
                session, pending_id, state="skipped", reason="verdict_exists", attempted=False
            )
            return PendingResult("skipped", "verdict_exists")
        project = await session.get(Project, project_id)
        if project is None or project.archived_at is not None:
            await _mark(session, pending_id, state="skipped", reason="not_enabled", attempted=False)
            return PendingResult("skipped", "not_enabled")
        resolve = seams.resolver or vcs_connection_service.resolve_status_target
        target = await resolve(session, project_id)
        await session.commit()
        if target is None:
            await _mark(
                session, pending_id, state="skipped", reason="no_connection", attempted=False
            )
            return PendingResult("skipped", "no_connection")
        refused = await _still_owed(session, project, target, name)
        if refused is not None:
            await session.commit()
            await _mark(session, pending_id, state="skipped", reason=refused, attempted=False)
            return PendingResult("skipped", refused)
        account = await our_account(session, target, recorded)
        await session.commit()

        async def work(
            adapter: VcsAdapter, repo: str
        ) -> tuple[str, str | None, CommitStatus | None]:
            listed = await adapter.list_commit_statuses(
                repo_full_name=repo, sha=sha, pipeline_id=pipeline_id
            )
            shown = newest_named(listed, name, pipeline_id)
            if shown is not None:
                ours = is_ours(shown, account)
                waiting = shown.state in _WAITING_STATES
                if ours is True:
                    # Ours already: waiting (our own post looping through the
                    # hook, 4-00 c), or closed by the host with its pipeline
                    # (GitLab cancels the pending statuses of a cancelled
                    # pipeline): nothing to post, nothing to report.
                    return (
                        ("status_canceled" if shown.state == "canceled" else "status_on_host"),
                        shown.author.id,
                        None,
                    )
                if ours is None and waiting:
                    return "status_on_host", None, None
            posted = await adapter.post_commit_status(
                repo_full_name=repo,
                sha=sha,
                state="pending",
                name=name,
                description=PENDING_DESCRIPTION,
                pipeline_id=pipeline_id,
            )
            author = posted.status.author.id if posted.status is not None else None
            return "posted", author or account.id, shown

        try:
            outcome, author_id, forged = await _with_adapter(session, target, seams, work)
        except HostFailure as failure:
            await _mark(
                session,
                pending_id,
                state=failure.state,
                reason=failure.reason,
                attempted=failure.attempted,
            )
            return PendingResult(failure.state, failure.reason)
        if outcome != "posted":
            await _mark(
                session,
                pending_id,
                state="skipped",
                reason=outcome,
                attempted=True,
                author_id=author_id,
            )
            return PendingResult("skipped", outcome)
        await _mark(
            session, pending_id, state="posted", reason=None, attempted=True, author_id=author_id
        )
        if forged is not None:
            await _report_forgery(
                session,
                project_id=project_id,
                target_table="commit_status_pendings",
                target_id=pending_id,
                commit_sha=sha,
                status_name=name,
                pipeline_id=pipeline_id,
                forged=forged,
                reposted_state="pending",
                delivery_state="posted",
            )
    log.info(
        "commit_status_guard.pending_posted", project_id=str(project_id), forged=forged is not None
    )
    return PendingResult("posted", forged=forged is not None)


# ---------------------------------------------------------------------------
# Forgery detection
# ---------------------------------------------------------------------------


async def _stamp_head(session: AsyncSession, verdict_id: uuid.UUID) -> None:
    # A check ran, nothing was decided: a Core UPDATE, outside the audit log.
    await session.execute(
        update(GateVerdict)
        .where(GateVerdict.id == verdict_id)
        .values(authorship_checked_at=func.now())
        .execution_options(synchronize_session=False)
    )
    await session.commit()


async def _stamp_pending(session: AsyncSession, pending_id: uuid.UUID) -> None:
    await session.execute(
        update(CommitStatusPending)
        .where(CommitStatusPending.id == pending_id)
        .values(authorship_checked_at=func.now())
    )
    await session.commit()


async def _report_check_runs(
    session: AsyncSession,
    runs: Sequence[CommitStatus],
    *,
    project_id: uuid.UUID,
    target_table: str,
    target_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    reposted_state: str,
) -> bool:
    reported = False
    for run in runs:
        reported |= await _report_forgery(
            session,
            project_id=project_id,
            target_table=target_table,
            target_id=target_id,
            commit_sha=commit_sha,
            status_name=status_name,
            pipeline_id=None,
            forged=run,
            reposted_state=reposted_state,
            delivery_state="not_reposted",
            kind="check_run",
        )
    return reported


async def check_head(engine: AsyncEngine, key: HeadKey, *, seams: Seams | None = None) -> str:
    """Read who wrote the status of a posted head verdict and post ours
    again over another account's. Returns ``ours``, ``forged``,
    ``absent`` (nothing under our name), ``skipped`` (nothing to read) or
    ``host_failed``. Raises :class:`VerdictBusy`.

    On GitHub it also lists the check runs named like our status: a
    required check is met by either, and a check run is never ours. One
    cannot be replaced by a status; it is reported (``forged``)."""
    seams = seams or Seams()
    async with _pinned_session(engine) as session:
        await _hold(session, key.project_id, key.commit_sha, key.status_name)
        head = await lock_head(session, key.project_id, key.commit_sha, key.status_name)
        if head is None or head.delivery_state != "posted":
            await session.commit()
            return "skipped"
        await session.commit()
        await _stamp_head(session, head.id)
        resolve = seams.resolver or vcs_connection_service.resolve_status_target
        target = await resolve(session, key.project_id)
        await session.commit()
        if target is None or (target.host_kind == "gitlab" and head.delivery_pipeline_id is None):
            return "skipped"
        pipeline_id = head.delivery_pipeline_id
        ours_state = HOST_STATES[head.target_state]
        account = await our_account(session, target, head.delivery_poster_user_id)
        await session.commit()

        async def work(
            adapter: VcsAdapter, repo: str
        ) -> tuple[list[CommitStatus], list[CommitStatus]]:
            listed = await adapter.list_commit_statuses(
                repo_full_name=repo, sha=key.commit_sha, pipeline_id=pipeline_id
            )
            runs = await foreign_check_runs(
                adapter, repo, key.commit_sha, key.status_name, key.project_id
            )
            return listed, runs

        try:
            listed, runs = await _with_adapter(session, target, seams, work)
        except HostFailure:
            return "host_failed"
        await _report_check_runs(
            session,
            runs,
            project_id=key.project_id,
            target_table="gate_verdicts",
            target_id=head.id,
            commit_sha=key.commit_sha,
            status_name=key.status_name,
            reposted_state=head.target_state,
        )
        shown = newest_named(listed, key.status_name, pipeline_id)
        if shown is None:
            return "forged" if runs else "absent"
        ours = is_ours(shown, account)
        foreign = not same_state(shown.state, ours_state) if ours is None else not ours
        if not foreign:
            return "forged" if runs else "ours"
        delivery = await _post_and_record(
            session,
            head,
            target,
            adapter_factory=seams.adapter_factory,
            http_client=seams.http_client,
        )
        await _report_forgery(
            session,
            project_id=key.project_id,
            target_table="gate_verdicts",
            target_id=head.id,
            commit_sha=key.commit_sha,
            status_name=key.status_name,
            pipeline_id=pipeline_id,
            forged=shown,
            reposted_state=head.target_state,
            delivery_state=delivery.state,
        )
    return "forged"


#: Pending rows the forgery check reads: posted, or skipped because our own
#: waiting status was already on the host.
_CHECKED_PENDING = (CommitStatusPending.delivery_state == "posted") | (
    (CommitStatusPending.delivery_state == "skipped")
    & (CommitStatusPending.delivery_reason == "status_on_host")
)


def _checked(row: CommitStatusPending) -> bool:
    return row.delivery_state == "posted" or (
        row.delivery_state == "skipped" and row.delivery_reason == "status_on_host"
    )


async def check_pending(
    engine: AsyncEngine, pending_id: uuid.UUID, *, seams: Seams | None = None
) -> str:
    """Read the status of a pending whose commit has no verdict of ours
    (posted, or our own already on the host). Another account's status
    under our name, waiting or not, is replaced by our pending and
    reported; our own pending closed by the host (GitLab cancels it with a
    cancelled pipeline) is left and the row closed (``canceled``); when the
    author cannot be compared, anything but a waiting status is someone
    else's. A pending no longer owed (every gate set to observe, the name
    or target moved) is left alone (``skipped``). On GitHub, check runs
    named like our status are reported. Returns as :func:`check_head`, or
    ``verdict_exists`` or ``canceled``."""
    seams = seams or Seams()
    async with _pinned_session(engine) as session:
        row = await _load_pending(session, pending_id)
        if row is None or not _checked(row):
            return "skipped"
        project_id, sha, name, pipeline_id = (
            row.project_id,
            row.commit_sha,
            row.status_name,
            row.pipeline_id,
        )
        recorded = row.poster_user_id
        await session.commit()
        await _hold(session, project_id, sha, name)
        await _stamp_pending(session, pending_id)
        if await head_verdict(session, project_id, sha, name) is not None:
            await session.commit()
            return "verdict_exists"
        project = await session.get(Project, project_id)
        resolve = seams.resolver or vcs_connection_service.resolve_status_target
        target = await resolve(session, project_id)
        await session.commit()
        if target is None or project is None:
            return "skipped"
        refused = await _still_owed(session, project, target, name)
        if refused is not None:
            await session.commit()
            # Not owed any more: the row is closed, so the beat stops reading it.
            await _mark(session, pending_id, state="skipped", reason=refused, attempted=False)
            return "skipped"
        account = await our_account(session, target, recorded)
        await session.commit()

        async def work(
            adapter: VcsAdapter, repo: str
        ) -> tuple[CommitStatus | None, str, str | None, list[CommitStatus]]:
            listed = await adapter.list_commit_statuses(
                repo_full_name=repo, sha=sha, pipeline_id=pipeline_id
            )
            runs = await foreign_check_runs(adapter, repo, sha, name, project_id)
            shown = newest_named(listed, name, pipeline_id)
            if shown is None:
                return None, "absent", None, runs
            ours = is_ours(shown, account)
            waiting = shown.state in _WAITING_STATES
            if ours is True:
                return shown, ("canceled" if shown.state == "canceled" else "ours"), None, runs
            if ours is None and waiting:
                return shown, "ours", None, runs
            posted = await adapter.post_commit_status(
                repo_full_name=repo,
                sha=sha,
                state="pending",
                name=name,
                description=PENDING_DESCRIPTION,
                pipeline_id=pipeline_id,
            )
            author = posted.status.author.id if posted.status is not None else None
            return shown, "forged", author or account.id, runs

        try:
            shown, verdict, author_id, runs = await _with_adapter(session, target, seams, work)
        except HostFailure as failure:
            if failure.attempted and failure.state == "unknown":
                await _mark(
                    session, pending_id, state="unknown", reason=failure.reason, attempted=True
                )
            return "host_failed"
        await _report_check_runs(
            session,
            runs,
            project_id=project_id,
            target_table="commit_status_pendings",
            target_id=pending_id,
            commit_sha=sha,
            status_name=name,
            reposted_state="pending",
        )
        if verdict == "canceled":
            await _mark(
                session, pending_id, state="skipped", reason="status_canceled", attempted=False
            )
            return "canceled"
        if verdict != "forged":
            return "forged" if runs else verdict
        assert shown is not None
        await _mark(
            session, pending_id, state="posted", reason=None, attempted=True, author_id=author_id
        )
        await _report_forgery(
            session,
            project_id=project_id,
            target_table="commit_status_pendings",
            target_id=pending_id,
            commit_sha=sha,
            status_name=name,
            pipeline_id=pipeline_id,
            forged=shown,
            reposted_state="pending",
            delivery_state="posted",
        )
    return "forged"


# ---------------------------------------------------------------------------
# The beat run
# ---------------------------------------------------------------------------


@dataclass
class GuardSummary:
    pendings_posted: int = 0
    pendings_skipped: int = 0
    pendings_failed: int = 0
    checked: int = 0
    forged: int = 0
    busy: int = 0
    errors: int = 0

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


async def _now(engine: AsyncEngine) -> datetime:
    async with engine.connect() as connection:
        value = await connection.scalar(select(func.now()))
    assert isinstance(value, datetime)
    return value


async def pendings_due(
    session: AsyncSession, *, now: datetime, limit: int = RETRY_BATCH
) -> list[uuid.UUID]:
    """Owed pendings to try again: ``queued``, ``failed`` or ``unknown``,
    inside the repost window, of a project not archived, whose last try
    is longer ago than the growing wait of its attempts."""
    cutoff = now - timedelta(days=gate_verdict_repost_window_days())
    rows = (
        await session.execute(
            select(
                CommitStatusPending.id,
                CommitStatusPending.attempted_at,
                CommitStatusPending.delivery_attempts,
            )
            .join(Project, Project.id == CommitStatusPending.project_id)
            .where(
                CommitStatusPending.delivery_state.in_(PENDING_RETRY_STATES),
                CommitStatusPending.created_at >= cutoff,
                Project.archived_at.is_(None),
            )
            .order_by(CommitStatusPending.attempted_at.asc().nullsfirst(), CommitStatusPending.id)
            .limit(limit * 4)
        )
    ).all()
    due = [
        r.id
        for r in rows
        if r.attempted_at is None
        or r.attempted_at <= now - timedelta(seconds=retry_wait_seconds(r.delivery_attempts))
    ]
    return due[:limit]


async def heads_to_check(
    session: AsyncSession, *, now: datetime, limit: int = AUTHORSHIP_BATCH
) -> list[HeadKey]:
    """Posted open heads, the ones read longest ago (never first), newest
    commits first among equals."""
    cutoff = now - timedelta(days=gate_verdict_repost_window_days())
    rows = (
        await session.execute(
            select(GateVerdict.project_id, GateVerdict.commit_sha, GateVerdict.status_name)
            .join(Project, Project.id == GateVerdict.project_id)
            .where(
                GateVerdict.is_head.is_(True),
                GateVerdict.created_at >= cutoff,
                GateVerdict.delivery_state == "posted",
                Project.archived_at.is_(None),
            )
            .order_by(
                GateVerdict.authorship_checked_at.asc().nullsfirst(),
                GateVerdict.created_at.desc(),
                GateVerdict.id,
            )
            .limit(limit)
        )
    ).all()
    return [HeadKey(r.project_id, r.commit_sha, r.status_name) for r in rows]


async def pendings_to_check(
    session: AsyncSession, *, now: datetime, limit: int = AUTHORSHIP_BATCH
) -> list[uuid.UUID]:
    """Pendings of commits with no verdict of ours, posted or found ours on
    the host (a waiting status another account had put there first is
    replaced, so the row is posted), read longest ago first."""
    cutoff = now - timedelta(days=gate_verdict_repost_window_days())
    has_verdict = exists().where(
        GateVerdict.project_id == CommitStatusPending.project_id,
        GateVerdict.commit_sha == CommitStatusPending.commit_sha,
        GateVerdict.status_name == CommitStatusPending.status_name,
        GateVerdict.is_head.is_(True),
    )
    rows = await session.scalars(
        select(CommitStatusPending.id)
        .join(Project, Project.id == CommitStatusPending.project_id)
        .where(
            _CHECKED_PENDING,
            CommitStatusPending.created_at >= cutoff,
            Project.archived_at.is_(None),
            ~has_verdict,
        )
        .order_by(
            CommitStatusPending.authorship_checked_at.asc().nullsfirst(),
            CommitStatusPending.created_at.desc(),
            CommitStatusPending.id,
        )
        .limit(limit)
    )
    return list(rows)


async def _each(items: Sequence[Any], deadline: float, summary: GuardSummary, work: Any) -> None:
    for index, item in enumerate(items):
        if index > 0 and time.monotonic() >= deadline:
            return
        try:
            await work(item)
        except VerdictBusy:
            summary.busy += 1
        except Exception as exc:  # noqa: BLE001 - one row must not stop the rest
            summary.errors += 1
            log.error("commit_status_guard.item_failed", error_type=type(exc).__name__)


async def run_guard(
    engine: AsyncEngine,
    *,
    seams: Seams | None = None,
    retry_seconds: float = RETRY_SECONDS,
    authorship_seconds: float = AUTHORSHIP_SECONDS,
) -> GuardSummary:
    """The beat run: owed pendings first (``COMMIT_STATUS_PENDING_ENABLED``),
    then authorship (``COMMIT_STATUS_FORGERY_CHECK_ENABLED``), each part in
    its own budget and only while its switch is on."""
    summary = GuardSummary()
    seams = seams or Seams()
    pending_on = commit_status_pending_enabled()
    forgery_on = commit_status_forgery_check_enabled()
    if not pending_on and not forgery_on:
        return summary
    now = await _now(engine)
    if pending_on:
        async with AsyncSession(engine) as session:
            due = await pendings_due(session, now=now)

        async def retry(pending_id: uuid.UUID) -> None:
            result = await post_pending(engine, pending_id, seams=seams)
            if result.outcome == "posted":
                summary.pendings_posted += 1
                summary.forged += int(result.forged)
            elif result.outcome in ("failed", "unknown"):
                summary.pendings_failed += 1
            else:
                summary.pendings_skipped += 1

        await _each(due, time.monotonic() + retry_seconds, summary, retry)
    if forgery_on:
        async with AsyncSession(engine) as session:
            heads = await heads_to_check(session, now=now)
            owed = await pendings_to_check(session, now=now)
        deadline = time.monotonic() + authorship_seconds

        async def head(key: HeadKey) -> None:
            outcome = await check_head(engine, key, seams=seams)
            summary.checked += 1
            summary.forged += int(outcome == "forged")

        async def pending(pending_id: uuid.UUID) -> None:
            outcome = await check_pending(engine, pending_id, seams=seams)
            summary.checked += 1
            summary.forged += int(outcome == "forged")

        await _each(heads, deadline, summary, head)
        await _each(owed, deadline, summary, pending)
    return summary


__all__ = [
    "AUDIT_ACTION",
    "AUDIT_REQUEST_ID",
    "NOTIFICATION_KIND",
    "PENDING_DESCRIPTION",
    "GuardSummary",
    "HostFailure",
    "PendingEligibility",
    "PendingResult",
    "check_head",
    "check_pending",
    "heads_to_check",
    "newest_named",
    "pending_status_name",
    "pendings_due",
    "pendings_to_check",
    "post_pending",
    "record_pending",
    "run_guard",
    "same_state",
]
