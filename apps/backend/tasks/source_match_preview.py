# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Compute the preview of source match decisions.

On the engine worker, from a private copy of the review's files: every file is
compared with the digest in the review's row, not with the manifest beside it.

1. Without a decision the scan's steps have to give the libraries the scan stored.
   Both steps are :mod:`tasks.source_match_compute`'s, as a scan does them.
2. For the decisions in force and for the new ones: the engine says which it
   carries (``carry``), Portal which hold (:mod:`services.source_match_premises`),
   and what is left out follows. The engine's ``apply`` has to leave out of its SBOM
   exactly what Portal expects of it.
3. The three lists are compared (:mod:`services.source_match_effect`).

Nothing but the bundle's own row is written.

A run holds a lock on a connection of its own, which ends with its process. So a
delivery that finds the bundle being computed can tell a run that goes on, which it
leaves alone, from one whose worker was lost, whose place it takes.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any, Final

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import and_, create_engine, event, func, or_, select, true, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.pool import NullPool

from core.config import database_url_sync
from core.db import _set_server_keepalives, build_engine, sync_session_scope
from core.db_errors import ENGINE_OPTIONS
from integrations.bomlens.contract import BomLensContractError
from integrations.bomlens.engine import BomLensEngineError
from integrations.bomlens.match_review import ReviewFolders
from models.scan import Scan
from models.source_match import (
    BUNDLE_COMPUTING,
    BUNDLE_FAILED,
    BUNDLE_QUEUED,
    BUNDLE_READY,
    BUNDLE_SUPERSEDED,
    SourceMatchBundle,
    SourceMatchResult,
    SourceMatchReview,
)
from services.source_match import carried_before_decisions
from services.source_match_effect import Effect, compare
from services.source_match_preview import (
    ENGINE_FAILED,
    INTERNAL_ERROR,
    LEASE,
    MAX_ATTEMPTS,
    READY_FOR,
    RESCAN_NEEDED,
    STOPPED,
    effective_bundle,
    fail_stale,
    waiting_too_long,
)
from services.source_match_switch import lock_project
from tasks.celery_app import celery_app
from tasks.source_match_compute import (
    ComputeFailed,
    Decisions,
    Inputs,
    apply,
    check_size,
    copy_files,
    inputs_of,
    undecided,
    workspace,
)
from tasks.source_match_rebuild import (
    read_files,
)
from tasks.source_match_trivy import ask

log = structlog.get_logger("source_match.preview")

PREVIEW_TASK: Final = "trustedoss.source_match_preview"
SWEEP_TASK: Final = "trustedoss.source_match_preview_sweep"


#: ``pg_try_advisory_lock`` class ("SMPV"), with the bundle's id.
_RUN_LOCK: Final = 0x534D5056
#: How long the server can take to notice that a killed worker's connection ended.
_LOST_WITHIN: Final = 5.0


@contextmanager
def _only_run(bundle_id: uuid.UUID) -> Iterator[bool]:
    """Whether no other run of the bundle goes on. The lock is held until the end.

    Not from the pool: a session gives its connection back at every commit. Closing
    this one ends the lock, whatever happened in between."""
    engine = create_engine(database_url_sync(), **ENGINE_OPTIONS, poolclass=NullPool)
    event.listen(engine, "connect", _set_server_keepalives)
    lock = select(func.pg_try_advisory_lock(_RUN_LOCK, func.hashtext(str(bundle_id))))
    with engine.connect() as raw:
        # So that no transaction stays open for as long as the run takes.
        connection = raw.execution_options(isolation_level="AUTOCOMMIT")
        until = time.monotonic() + _LOST_WITHIN
        while not (alone := bool(connection.scalar(lock))) and time.monotonic() < until:
            time.sleep(0.5)
        yield alone


def _start(bundle_id: uuid.UUID, *, alone: bool) -> int | None:
    """Take the bundle for one run, and return the number of the run.

    One that is being computed is taken only when nobody works on it any more: no
    other run goes on (``alone``), or it is past its lease and can no longer save.
    """
    row = SourceMatchBundle
    over = or_(row.lease_expires_at.is_(None), row.lease_expires_at <= func.now())
    given_up = and_(row.state == BUNDLE_COMPUTING, true() if alone else over)
    with sync_session_scope() as session:
        attempt = session.scalar(
            update(row)
            .where(
                row.id == bundle_id,
                or_(row.state == BUNDLE_QUEUED, given_up),
                row.attempt < MAX_ATTEMPTS,
            )
            .values(
                state=BUNDLE_COMPUTING,
                attempt=row.attempt + 1,
                started_at=func.now(),
                lease_expires_at=func.now() + LEASE,
            )
            .returning(row.attempt)
            .execution_options(synchronize_session=False)
        )
        if attempt is None:
            session.execute(
                update(row)
                .where(row.id == bundle_id, given_up)
                .values(state=BUNDLE_FAILED, failure_reason=STOPPED)
                .execution_options(synchronize_session=False)
            )
        session.commit()
    return attempt


def _end(
    bundle_id: uuid.UUID, attempt: int, values: dict[str, Any], computed: Inputs | None = None
) -> str | None:
    """Save the end of a run and return the bundle's state. ``None`` when another
    run has begun, the lease is over or the bundle has ended.

    What was ``computed`` compares with the bundle that was in force then. It says
    nothing about another one, so the project is held against a confirmation."""
    row = SourceMatchBundle
    with sync_session_scope() as session:
        if computed is not None:
            review = computed.review
            session.execute(lock_project(computed.project_id, exclusive=False))
            in_force = session.scalar(
                effective_bundle(
                    computed.project_id, review.ref, review.origin, computed.generation
                )
            )
            if in_force != computed.base_id:
                values = {"state": BUNDLE_SUPERSEDED}
        ended = session.scalar(
            update(row)
            .where(
                row.id == bundle_id,
                row.state == BUNDLE_COMPUTING,
                row.attempt == attempt,
                # The time of the statement: the transaction may have waited for the lock.
                row.lease_expires_at > func.clock_timestamp(),
            )
            .values(lease_expires_at=None, **values)
            .returning(row.state)
            .execution_options(synchronize_session=False)
        )
        session.commit()
    return ended


def _load(bundle_id: uuid.UUID) -> Inputs:
    with sync_session_scope() as session:
        row = SourceMatchBundle
        review_id, base_id = session.execute(
            select(row.review_id, row.base_bundle_id).where(row.id == bundle_id)
        ).one_or_none() or (None, None)
        review = session.get(SourceMatchReview, review_id) if review_id is not None else None
        if review is None or review.scan_id is None:
            raise ComputeFailed(RESCAN_NEEDED)
        check_size(session, review, (bundle_id, base_id))
        bundle = session.get(SourceMatchBundle, bundle_id)
        if bundle is None:
            raise ComputeFailed(RESCAN_NEEDED)
        if bundle.input_sha256 != {n: entry["sha256"] for n, entry in review.files.items()}:
            raise ComputeFailed(RESCAN_NEEDED)
        base = None
        if bundle.base_bundle_id is not None:
            base = session.get(SourceMatchBundle, bundle.base_bundle_id)
        result = session.get(SourceMatchResult, review.scan_id)
        scan = session.get(Scan, review.scan_id)
        if result is None or scan is None:
            raise ComputeFailed(RESCAN_NEEDED)
        # No key of the database says so.
        if {row.project_id for row in (review, scan, base) if row is not None} != {
            bundle.project_id
        }:
            raise ComputeFailed(RESCAN_NEEDED)
        inputs = inputs_of(
            session,
            review,
            generation=bundle.generation,
            carried=carried_before_decisions(result.evidence),
            base_id=bundle.base_bundle_id,
            base=Decisions.of(base),
            new=Decisions.of(bundle),
        )
        session.expunge_all()
    return inputs


async def _compare(inputs: Inputs, lists: Sequence[list[dict[str, Any]]]) -> Effect:
    before, base, after = lists
    engine = build_engine()
    try:
        async with AsyncSession(engine) as session:
            return await compare(
                session,
                project_id=inputs.project_id,
                scan_id=inputs.scan_id,
                before=before,
                base=base,
                after=after,
                now=datetime.now(UTC),
            )
    finally:
        await engine.dispose()


def _compute(inputs: Inputs) -> dict[str, Any]:
    with workspace() as folder:
        folders = ReviewFolders(work=folder, inputs=folder / "inputs")
        before = copy_files(inputs.review, folders.inputs)
        files = read_files(folders.inputs, before)
        without = undecided(inputs, files, before)
        base = apply(inputs, inputs.base, files, before, folders)
        after = apply(inputs, inputs.new, files, before, folders)
        found = ask(folder, without, (base.libraries, after.libraries))
    lists = [found.noted(x) for x in (without, base.libraries, after.libraries)]
    effect = asyncio.run(_compare(inputs, lists))
    return {
        "before_libraries": lists[0],
        "base_libraries": lists[1],
        "after_libraries": lists[2],
        "allowed": effect.allowed,
        "newly_blocking": effect.newly_blocking,
        "recheck": after.recheck,
    }


def run_preview(bundle_id: uuid.UUID) -> str:
    """Compute the bundle and return what became of the run."""
    with _only_run(bundle_id) as alone:
        attempt = _start(bundle_id, alone=alone)
        return "not_taken" if attempt is None else _run(bundle_id, attempt)


def _run(bundle_id: uuid.UUID, attempt: int) -> str:
    computed = None
    try:
        inputs = _load(bundle_id)
        values: dict[str, Any] = {
            **_compute(inputs),
            "state": BUNDLE_READY,
            "expires_at": func.now() + READY_FOR,
        }
        computed = inputs
    except ComputeFailed as exc:
        log.warning(
            "source_match_preview_not_computed",
            bundle_id=str(bundle_id),
            reason=str(exc),
            cause=exc.cause,
        )
        values = {"state": BUNDLE_FAILED, "failure_reason": str(exc)}
    except SoftTimeLimitExceeded:
        values = {"state": BUNDLE_FAILED, "failure_reason": STOPPED}
    except (BomLensEngineError, BomLensContractError) as exc:
        log.warning("source_match_preview_engine_failed", error=type(exc).__name__)
        values = {"state": BUNDLE_FAILED, "failure_reason": ENGINE_FAILED}
    except Exception as exc:  # noqa: BLE001 - the bundle says it failed; logged as an error
        # The message can quote file names and licences of the source.
        log.error("source_match_preview_failed", error=type(exc).__name__)
        values = {"state": BUNDLE_FAILED, "failure_reason": INTERNAL_ERROR}
    state = _end(bundle_id, attempt, values, computed)
    if state is None:
        return "too_late"
    return str(values["failure_reason"] if state == BUNDLE_FAILED else state)


@celery_app.task(name=PREVIEW_TASK)  # type: ignore[misc]
def source_match_preview_task(bundle_id: str) -> dict[str, Any]:
    outcome = run_preview(uuid.UUID(bundle_id))
    log.info("source_match_preview_done", bundle_id=bundle_id, outcome=outcome)
    return {"bundle_id": bundle_id, "outcome": outcome}


@celery_app.task(name=SWEEP_TASK)  # type: ignore[misc]
def source_match_preview_sweep_task() -> dict[str, int]:
    """Fail the previews whose run ended without a word and those nobody started,
    and put those that have waited for a while on the queue again."""
    row = SourceMatchBundle
    with sync_session_scope() as session:
        stopped, waiting = (
            len(session.scalars(statement.returning(row.id)).all()) for statement in fail_stale()
        )
        again = session.scalars(waiting_too_long()).all()
        session.commit()
    if stopped or waiting:
        log.warning("source_match_previews_failed", stopped=stopped, not_started=waiting)
    queued = 0
    for bundle_id in again:
        try:
            enqueue_preview(bundle_id)
        except Exception as exc:  # noqa: BLE001 - whatever the broker raises
            # A later sweep tries again.
            log.error("source_match_preview_not_queued", error=type(exc).__name__)
            break
        queued += 1
    return {"stopped": stopped, "not_started": waiting, "queued_again": queued}


def enqueue_preview(bundle_id: uuid.UUID) -> None:
    source_match_preview_task.apply_async(args=(str(bundle_id),))


__all__ = [
    "PREVIEW_TASK",
    "SWEEP_TASK",
    "enqueue_preview",
    "run_preview",
    "source_match_preview_sweep_task",
    "source_match_preview_task",
]
