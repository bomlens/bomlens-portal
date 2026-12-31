# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Shared scan-pipeline orchestration helpers.

These are the self-contained terminal-state writers and the per-stage
progress writer that the source scan pipeline (:mod:`tasks.scan_source`)
uses to drive a :class:`models.Scan` row through ``running`` →
``succeeded`` / ``failed`` while fanning out WebSocket progress frames.

They were extracted verbatim from ``tasks.scan_source`` so a future
SBOM-ingest Celery task can reuse them through a clean public seam — no
``from tasks.scan_source import _private_name`` cross-module reach into a
sibling task module.

Behaviour is byte-identical to the original ``scan_source`` privates:

  - ``mark_failed``            (was ``_mark_failed``)
  - ``record_terminal_failure`` (was ``_record_terminal_failure``)
  - ``mark_succeeded``         (was ``_mark_succeeded``)
  - ``set_stage``              (was ``_set_stage``)

``set_stage`` is the one generalisation: the original ``_set_stage`` pulled
its percent from ``scan_source._STAGE_PROGRESS`` — a mapping that is specific
to the source pipeline and does not belong in a shared module. ``set_stage``
takes ``percent`` as an explicit argument instead. The caller passes
``_STAGE_PROGRESS.get(stage)`` so the original behaviour is preserved exactly:

  - a *known* stage → its mapped int percent (DB + log + publish);
  - an *unknown* stage → ``percent=None`` → the row keeps its prior
    ``progress_percent`` (matching the original ``.get(stage,
    scan.progress_percent)`` fallback), the log line carries the raw ``None``
    (matching the original ``_STAGE_PROGRESS.get(stage)`` log value), and the
    published frame carries the committed (prior) percent.

Import-cycle note: this module depends only on ``models``, ``core.db``,
``tasks._progress`` and ``tasks.scan_retention``. None of those import this
module or ``tasks.scan_source`` at module top, so importing this from
``scan_source`` does not create a cycle (verified at extraction time).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, TypeVar

import structlog
from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from core.config import deployment_priority_enabled
from core.db import limit_statements, sync_session_scope
from models import Membership, Project, Scan, User
from services import scan_outcome, source_match
from services.finding_priority_store import drop_facts_of_ended_scan
from services.sca_identity_link import ScanIdentityLinkBusy, acquire_pair_lock, link_after_commit
from services.sca_portal_judgment import judge_scan_safely, wants_judgment
from services.security_check_self_scan import record_self_scan_run
from tasks._progress import publish_log, publish_progress
from tasks.scan_retention import (
    supersede_prior_ref_scans,
    supersede_prior_release_scans,
)

log = structlog.get_logger("tasks.scan_pipeline")

#: N18 x N9 pairing: nobody is watching a scheduled scan run, unlike a scan a
#: person just triggered from the UI. Only THIS trigger source notifies on
#: completion; a manual/webhook/CI scan still reports through the surface
#: that started it (the UI polling, the Git host's check run), so extending
#: this to every scan would duplicate an answer nobody asked for here.
_SCHEDULE_TRIGGER = "schedule"


def _team_member_user_ids(session: Session, team_id: uuid.UUID) -> list[uuid.UUID]:
    """Every membership of the owning team. Service accounts have no inbox."""
    rows = session.execute(
        select(Membership.user_id)
        .join(User, User.id == Membership.user_id)
        .where(Membership.team_id == team_id, User.is_service_account.is_(False))
    ).all()
    return [r[0] for r in rows]


def _notify_schedule_completion(session: Session, scan: Scan, *, kind: str) -> None:
    """Tell the project's team a schedule-triggered scan finished (N18 x N9).

    Best-effort: never raises. A broker hiccup or a missing project must not
    turn a terminal scan-state write into a failed Celery task.
    """
    metadata = scan.scan_metadata or {}
    if metadata.get("trigger") != _SCHEDULE_TRIGGER:
        return
    try:
        project = session.get(Project, scan.project_id)
        if project is None:
            return
        member_ids = _team_member_user_ids(session, project.team_id)
        if not member_ids:
            return

        from tasks.notify import send_notification_task

        # ``message_key`` + ``params`` let the SPA render this in the
        # reader's language; ``title``/``body`` are the English fallback.
        params: dict[str, str] = {"project_name": project.name}
        if kind == "scan_completed":
            message_key = "scan_scheduled_completed"
            title = f"Scheduled scan completed: {project.name}"
            body = "The scheduled scan finished. Review the results when you have a moment."
        else:
            title = f"Scheduled scan failed: {project.name}"
            body = (scan.error_message or "The scheduled scan did not complete.")[:1000]
            if scan.error_message:
                # The error is the tool's own text and stays as written.
                message_key = "scan_scheduled_failed_detail"
                params["error"] = scan.error_message[:500]
            else:
                message_key = "scan_scheduled_failed"

        for user_id in member_ids:
            send_notification_task.delay(
                kind,
                {"project_id": str(project.id), "project_name": project.name},
                [],  # base channels: in-app only; N9 rules may still add outbound ones
                [],
                user_id=str(user_id),
                in_app_title=title,
                in_app_body=body,
                in_app_link=f"/projects/{project.id}",
                in_app_target_table="scans",
                in_app_target_id=str(scan.id),
                in_app_message_key=message_key,
                in_app_params=params,
            )
    except Exception as exc:  # noqa: BLE001 (delivery must not fail the pipeline)
        log.warning(
            "schedule_scan_notify_failed",
            scan_id=str(scan.id),
            kind=kind,
            error=str(exc)[:300],
        )


#: The states a failure may be recorded over. A scan that already ended
#: (cancelled, succeeded, failed) keeps its own ending: a task that notices a
#: problem after an operator cancelled the scan must not report the scan as
#: failed instead (security review on #522, N-L4).
_FAILABLE_STATUSES = ("queued", "running")


def mark_failed(session: Session, scan: Scan, message: str) -> bool:
    """Flip ``scan`` to ``failed``; ``False`` when it had already ended."""
    completed_at = datetime.now(UTC)
    closed = scan_outcome.close_stage_timings(scan.scan_metadata, now=completed_at)
    # Conditional UPDATE, not a read-then-write: the cancel commits from the
    # API process, so the row this session loaded may already be stale.
    changed = session.execute(
        update(Scan)
        .where(Scan.id == scan.id, Scan.status.in_(_FAILABLE_STATUSES))
        .values(
            status="failed",
            error_message=message,
            completed_at=completed_at,
            scan_metadata=closed,
        )
        .execution_options(synchronize_session=False)
    ).rowcount
    if changed:
        drop_facts_of_ended_scan(session, scan.id)
    session.commit()
    if not changed:
        log.info("scan_failure_not_recorded_over_terminal_state", scan_id=str(scan.id))
        return False
    session.refresh(scan)
    _notify_schedule_completion(session, scan, kind="scan_failed")
    # Snapshot the percent under the row (defaults to 0 when None — protects
    # against an early-failure path where progress was never initialised).
    last_percent = scan.progress_percent or 0
    publish_progress(scan.id, step="failed", percent=last_percent)
    return True


def publish_failure_log_line(scan: Scan, message: str) -> None:
    """Write the failure reason onto the scan log.

    A scan that fails before any tool runs (a refused or failed fetch, say)
    otherwise has an empty log: the log panel waits for output that never
    comes and the log download has nothing to serve. The line is tagged with
    the stage the scan was in and goes to stderr, like a tool's error output.
    A multi-line message (git's stderr, say) becomes one log line per line so
    the file keeps its one-entry-per-line format. The lines skip the per-scan
    line cap: a tool that used up the budget must not hide why the scan
    failed. They are still truncated and scrubbed.
    """
    stage = scan.current_step or "failed"
    for line in message.splitlines() or [message]:
        if line.strip():
            publish_log(scan.id, stage=stage, stream="stderr", line=line, bypass_budget=True)


def record_terminal_failure(scan_uuid: uuid.UUID, message: str) -> None:
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        if scan is None:
            return
        if mark_failed(session, scan, message):
            publish_failure_log_line(scan, message)


def claim_success(session: Session, scan: Scan) -> bool:
    """Flip ``scan`` from ``running`` to ``succeeded``; ``False`` when it was not running.

    A conditional UPDATE, not a read-then-write, for the same reason as
    :func:`mark_failed`: a cancel commits from the API process, and a scan
    cancelled after the pipeline's last status check must stay cancelled rather
    than be reported as succeeded. Nothing is written when the row is no longer
    ``running``; the session is left clean. On success the row is refreshed.

    A scan of a pair the portal judges (stage 2b-09a) is judged in the same
    transaction, under the pair's judgment lock taken before the scan row is
    written (lock, then rows). When the lock is not free within
    :data:`SUCCESS_JUDGMENT_LOCK_SECONDS` the success is recorded without the
    judgment and the link task judges the scan after the commit.
    """
    judgment_lock = _portal_judgment_lock(session, scan)
    completed_at = datetime.now(UTC)
    closed = scan_outcome.close_stage_timings(scan.scan_metadata, now=completed_at)
    changed = session.execute(
        update(Scan)
        .where(Scan.id == scan.id, Scan.status == "running")
        .values(
            status="succeeded",
            progress_percent=100,
            current_step="finalize",
            completed_at=completed_at,
            scan_metadata=closed,
        )
        .execution_options(synchronize_session=False)
    ).rowcount
    if not changed:
        session.rollback()
        log.info("scan_success_not_recorded_over_other_state", scan_id=str(scan.id))
        return False
    session.refresh(scan)
    _record_security_check_run(session, scan)
    # The gate reads what this writes, so it is not best-effort: when it fails,
    # the success is not recorded either.
    source_match.settle_on_success(
        session, scan, current=lambda: replaces_ref_result(session, scan)
    )
    if judgment_lock == "held":
        judge_scan_safely(session, scan.id, trigger="success")
    elif judgment_lock == "busy":
        link_after_commit(session, scan.id)
    return True


#: How long a scan's success waits for its pair's judgment lock. Short: past
#: it the link task judges the scan, with Celery's backoff doing the waiting.
SUCCESS_JUDGMENT_LOCK_SECONDS = 2


def _portal_judgment_lock(session: Session, scan: Scan) -> str | None:
    """``held`` or ``busy`` for a scan the portal judges, else ``None``.

    Read before the lock, so a scan of any other pair never waits for one;
    :func:`services.sca_portal_judgment.judge_scan` reads it again under it.
    """
    try:
        if not wants_judgment(session, scan):
            return None
        acquire_pair_lock(
            session,
            scan.id,
            defer_on_busy=False,
            timeout_seconds=SUCCESS_JUDGMENT_LOCK_SECONDS,
        )
    except ScanIdentityLinkBusy:
        log.warning("scan_success_judgment_lock_busy", scan_id=str(scan.id))
        return "busy"
    return "held"


#: Attempts of a save step whose pair's judgment lock was busy, and the waits
#: between them (plan 4.4, D2b-20). Short: about twenty seconds in all; past
#: them the scan task is retried later by Celery (:func:`retry_deferred_save`).
SAVE_STEP_ATTEMPTS = 3
SAVE_STEP_BACKOFF_SECONDS: tuple[float, ...] = (5.0, 15.0)
#: When the scan task runs again after its save step was deferred, and how
#: many times before the scan is recorded as failed (about two hours).
SAVE_RETRY_COUNTDOWN_SECONDS = 300
SAVE_RETRY_MAX_RETRIES = 24

_T = TypeVar("_T")


class ScanSaveDeferred(Exception):
    """A cut-over pair's judgment lock stayed busy through every attempt of
    the save step. The scan task catches it and has Celery run it again."""

    def __init__(self, scan_id: uuid.UUID) -> None:
        super().__init__(f"the judgment lock stayed busy while scan {scan_id} saved its findings")
        self.scan_id = scan_id

    def __reduce__(self) -> tuple[Any, ...]:
        return (type(self), (self.scan_id,))


def run_save_step(scan_uuid: uuid.UUID, step: Callable[[], _T]) -> _T:
    """Run a scan's save step, again from the start while the judgment lock
    of a cut-over pair is busy (:class:`ScanIdentityLinkBusy`).

    ``step`` opens, writes and commits its own transaction, so a refused
    attempt leaves nothing behind and the next one saves the whole report
    again (the reconciler makes that idempotent). After the last attempt
    :class:`ScanSaveDeferred` is raised: the scan does not fail, its task is
    retried later (:func:`retry_deferred_save`).
    """
    for attempt in range(1, SAVE_STEP_ATTEMPTS + 1):
        started = time.monotonic()
        try:
            return step()
        except ScanIdentityLinkBusy as exc:
            elapsed = round(time.monotonic() - started, 2)
            if attempt == SAVE_STEP_ATTEMPTS:
                log.warning(
                    "scan_save_step_deferred",
                    scan_id=str(scan_uuid),
                    attempt=attempt,
                    attempt_seconds=elapsed,
                )
                raise ScanSaveDeferred(scan_uuid) from exc
            wait = SAVE_STEP_BACKOFF_SECONDS[min(attempt, len(SAVE_STEP_BACKOFF_SECONDS)) - 1]
            log.warning(
                "scan_save_step_lock_busy_retry",
                scan_id=str(scan_uuid),
                attempt=attempt,
                attempt_seconds=elapsed,
                wait_seconds=wait,
            )
            time.sleep(wait)
    raise AssertionError("unreachable")  # pragma: no cover


def retry_deferred_save(task: Any, scan_uuid: uuid.UUID, exc: ScanSaveDeferred) -> None:
    """Have Celery run the scan task again later; the scan stays ``running``.

    A task that ran out of retries records the scan as failed instead. Called
    from the scan tasks' ``except ScanSaveDeferred``: ``task.retry`` raises,
    so the caller's ``finally`` still cleans the workspace and the next run
    starts over (a redelivered scan does the same).
    """
    retries = int(getattr(task.request, "retries", 0) or 0)
    if retries >= SAVE_RETRY_MAX_RETRIES:
        log.error("scan_save_step_gave_up", scan_id=str(scan_uuid), retries=retries)
        record_terminal_failure(
            scan_uuid, "the scan's findings could not be saved: the project stayed busy"
        )
        return
    log.warning(
        "scan_save_step_retry_later",
        scan_id=str(scan_uuid),
        retries=retries,
        countdown_seconds=SAVE_RETRY_COUNTDOWN_SECONDS,
    )
    raise task.retry(
        exc=exc, countdown=SAVE_RETRY_COUNTDOWN_SECONDS, max_retries=SAVE_RETRY_MAX_RETRIES
    )


def _record_security_check_run(session: Session, scan: Scan) -> None:
    """Add the scan's security check record to the success transaction.

    In a savepoint: the record is secondary, so a database refusal (a worker
    started ahead of the migration, say) must not undo the success. The upgrade
    script's one-off step records the latest scans again.
    """
    try:
        with session.begin_nested():
            record_self_scan_run(session, scan)
    except SQLAlchemyError:
        log.error("self_scan_run_not_recorded", scan_id=str(scan.id), exc_info=True)


def replaces_ref_result(session: Session, scan: Scan) -> bool:
    """Whether a succeeded scan becomes its ref's current result (unit 4-06).

    Evaluates :func:`models.scan.current_result_candidate` on the stored row,
    the same predicate every reader of the current result applies, so the
    write side and the read side cannot disagree. An unpinned scan does, as
    always; a pinned scan of an older commit of the ref (a re-run, a late CI
    job) is that commit's result only.
    """
    from models.scan import current_result_candidate

    return (
        session.execute(
            select(Scan.id).where(Scan.id == scan.id).where(current_result_candidate())
        ).first()
        is not None
    )


def _owe_priorities_if_deployed(session: Session, scan: Scan) -> None:
    """A production deployment record names this scan's release label: from
    now on the scan is one of those model p2 raises findings by (unit 3-14).
    Its save computed the priorities before it had succeeded."""
    from services.deployment_records import deployed_scan_ids
    from services.finding_priority_store import request_recompute_after_commit
    from services.priority_debt import deployment_inputs_changed

    session.flush()
    if scan.id not in deployed_scan_ids(session, scan.project_id):
        return
    deployment_inputs_changed(session, [scan.project_id])
    request_recompute_after_commit(session, project_ids=[scan.project_id], cause="deployed_scan")


def mark_succeeded(scan_uuid: uuid.UUID) -> None:
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        if scan is None:
            return
        if not claim_success(session, scan):
            return
        # scan-retention Layer 1: this scan is now the live snapshot for its
        # ref, so prior succeeded same-ref scans (without an explicit release
        # label) are superseded in the same transaction. No-op when the scan
        # carries no ref — those are reclaimed by the keep-last/max-age sweep.
        # Without a ref there is nothing to supersede, so the predicate is
        # only read for a scan that has one.
        if scan.ref is not None and replaces_ref_result(session, scan):
            supersede_prior_ref_scans(
                session,
                project_id=scan.project_id,
                winner_scan_id=scan.id,
                ref=scan.ref,
            )
        elif scan.ref is not None:
            log.info(
                "scan_supersede_skipped_older_commit",
                scan_id=str(scan.id),
                ref=scan.ref,
                scanned_sha=scan.scanned_sha,
                ref_tip_sha=scan.ref_tip_sha,
            )
        # Layer 1b: if this scan names a version, it becomes the snapshot that
        # version resolves to — prior succeeded scans carrying the SAME label
        # step aside. Rescanning a shipped version is routine (failed first
        # attempt, improved scanner, corrected typo), so the label moves rather
        # than the second scan being refused. The displaced snapshot is only
        # superseded, never reclaimed: labelled scans are exempt from every
        # sweep, so it stays readable by scan id.
        release_label = (scan.scan_metadata or {}).get("release")
        supersede_prior_release_scans(
            session,
            project_id=scan.project_id,
            winner_scan_id=scan.id,
            release=release_label if isinstance(release_label, str) else None,
        )
        if release_label and deployment_priority_enabled():
            _owe_priorities_if_deployed(session, scan)
        session.commit()
        _notify_schedule_completion(session, scan, kind="scan_completed")
    publish_progress(scan_uuid, step="succeeded", percent=100)


def set_stage(scan_uuid: uuid.UUID, stage: str, percent: int | None, *, timed: bool = True) -> None:
    """Advance a scan to ``stage`` and fan out the progress frame.

    ``percent`` is the stage's progress percent, supplied explicitly by the
    caller (the source pipeline derives it from ``_STAGE_PROGRESS.get(stage)``).
    When ``percent`` is ``None`` the row keeps its existing ``progress_percent``
    — this preserves the original ``_set_stage`` fallback for an unmapped
    stage. The log line carries the raw ``percent`` value (``None`` for an
    unmapped stage, mirroring the original ``_STAGE_PROGRESS.get(stage)`` log
    value). ``timed=False`` skips the timing record for a stage that did no
    work. The publish happens AFTER the DB commit so a subscriber that reads
    the row on receipt sees the same state as the published payload.
    """
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        if scan is None:
            return
        scan.current_step = stage
        scan.progress_percent = percent if percent is not None else scan.progress_percent
        # NF-1: one write path for every pipeline, so the timing record cannot
        # drift between source, container and ingest. ``timed=False`` announces a
        # stage that did no work (the reuse path's "prep") without timing it.
        scan.scan_metadata = scan_outcome.advance_stage_timings(
            scan.scan_metadata, stage=stage, now=datetime.now(UTC), timed=timed
        )
        session.commit()
        committed_percent = scan.progress_percent or 0
    log.info("scan_stage", stage=stage, percent=percent)
    # Publish AFTER the DB commit so a subscriber that reads the row on
    # receipt sees the same state as the published payload.
    publish_progress(scan_uuid, step=stage, percent=committed_percent)


def is_cancelled(scan_uuid: uuid.UUID, *, seconds: int | None = None) -> bool:
    """Whether the scan is no longer ``running`` (polled while a source scan
    waits for, or runs, a container). ``seconds`` limits the query."""
    with sync_session_scope() as session:
        if seconds is not None:
            limit_statements(session, seconds)
        scan = session.get(Scan, scan_uuid)
        return (scan.status if scan is not None else None) != "running"


def record_stage_outcome(scan_uuid: uuid.UUID, stage: str, reason: str = "failed") -> None:
    """Record that an optional ``stage`` finished degraded (U3-B).

    Its own transaction and best-effort: it is called from the ``except`` blocks
    that keep a scan alive, and a failure to write the note must not turn that
    survival into a failure.
    """
    try:
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            if scan is None:
                return
            scan.scan_metadata = scan_outcome.add_stage_outcome(
                scan.scan_metadata, stage=stage, reason=reason
            )
            session.commit()
    except Exception:  # noqa: BLE001 - best-effort, never fatal
        log.warning(
            "stage_outcome_persist_failed", scan_id=str(scan_uuid), stage=stage, exc_info=True
        )


__all__ = [
    "ScanSaveDeferred",
    "claim_success",
    "is_cancelled",
    "mark_failed",
    "record_stage_outcome",
    "mark_succeeded",
    "retry_deferred_save",
    "run_save_step",
    "record_terminal_failure",
    "set_stage",
]
