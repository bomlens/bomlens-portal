# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Compute the preview of source match decisions.

On the engine worker, from a private copy of the review's files: every file is
compared with the digest in the review's row, not with the manifest beside it.

1. Without a decision the scan's steps have to give the libraries the scan stored.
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
import json
import shutil
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import and_, create_engine, event, func, or_, select, true, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.pool import NullPool

from core.config import database_url_sync, workspace_root
from core.db import _set_server_keepalives, build_engine, sync_session_scope
from core.db_errors import ENGINE_OPTIONS
from integrations.bomlens.contract import BomLensContractError
from integrations.bomlens.engine import BomLensEngineError
from integrations.bomlens.match_review import ReviewFolders, not_carried, reviewed_sbom
from models.scan import Scan
from models.source_match import (
    BUNDLE_COMPUTING,
    BUNDLE_FAILED,
    BUNDLE_QUEUED,
    BUNDLE_READY,
    BUNDLE_SUPERSEDED,
    SourceMatchBundle,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from services.source_match_decisions import scope_of
from services.source_match_effect import Effect, compare
from services.source_match_files import PORTAL_BEFORE_ROLE, read_kept
from services.source_match_items import digests_of, pins
from services.source_match_premises import (
    Item,
    Now,
    engine_left_out,
    left_out,
    to_recheck,
)
from services.source_match_preview import (
    ENGINE_DIFFERS,
    ENGINE_FAILED,
    INTERNAL_ERROR,
    LEASE,
    MAX_ATTEMPTS,
    READY_FOR,
    RESCAN_NEEDED,
    RESULT_DIFFERS,
    STOPPED,
    effective_bundle,
    fail_stale,
    waiting_too_long,
)
from services.source_match_switch import lock_project
from tasks.celery_app import celery_app
from tasks.source_match_before import Before, read_before
from tasks.source_match_rebuild import (
    MatchFiles,
    carried_without,
    engine_agrees,
    entries_of,
    libraries_without,
    read_files,
)

log = structlog.get_logger("source_match.preview")

PREVIEW_TASK: Final = "trustedoss.source_match_preview"
SWEEP_TASK: Final = "trustedoss.source_match_preview_sweep"


#: ``pg_try_advisory_lock`` class ("SMPV"), with the bundle's id.
_RUN_LOCK: Final = 0x534D5056
#: How long the server can take to notice that a killed worker's connection ended.
_LOST_WITHIN: Final = 5.0


class PreviewFailed(Exception):
    """With one of ``FAILURE_REASONS``."""


@dataclass(frozen=True)
class Decisions:
    """The pinned decisions of a bundle: what the engine reads, and beside each
    entry what it depends on."""

    document: Sequence[dict[str, Any]]
    decisions: Sequence[dict[str, Any]]

    @classmethod
    def of(cls, bundle: SourceMatchBundle | None) -> Decisions:
        if bundle is None:
            return cls((), ())
        return cls(bundle.document, bundle.premises["decisions"])


@dataclass(frozen=True)
class Inputs:
    project_id: uuid.UUID
    scan_id: uuid.UUID
    review: SourceMatchReview
    items: Mapping[str, Item]
    #: By library, as in the evidence (``services.source_match_items``).
    digests: Mapping[str, str]
    scope: dict[str, Any]
    carried: Sequence[dict[str, Any]]
    base_id: uuid.UUID | None
    base: Decisions
    new: Decisions
    generation: int


@dataclass(frozen=True)
class Applied:
    libraries: list[dict[str, Any]]
    recheck: list[dict[str, Any]]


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
        bundle = session.get(SourceMatchBundle, bundle_id)
        review = (
            session.get(SourceMatchReview, bundle.review_id)
            if bundle is not None and bundle.review_id is not None
            else None
        )
        if bundle is None or review is None or review.scan_id is None:
            raise PreviewFailed(RESCAN_NEEDED)
        if bundle.input_sha256 != {n: entry["sha256"] for n, entry in review.files.items()}:
            raise PreviewFailed(RESCAN_NEEDED)
        base = None
        if bundle.base_bundle_id is not None:
            base = session.get(SourceMatchBundle, bundle.base_bundle_id)
        result = session.get(SourceMatchResult, review.scan_id)
        scan = session.get(Scan, review.scan_id)
        if result is None or scan is None:
            raise PreviewFailed(RESCAN_NEEDED)
        # No key of the database says so.
        if {row.project_id for row in (review, scan, base) if row is not None} != {
            bundle.project_id
        }:
            raise PreviewFailed(RESCAN_NEEDED)
        rows = session.scalars(
            select(SourceMatchItem).where(SourceMatchItem.review_id == review.id)
        ).all()
        inputs = Inputs(
            project_id=bundle.project_id,
            scan_id=review.scan_id,
            review=review,
            items={
                row.item_number: Item(
                    row.item_number, row.kind, row.candidates, pins(row.files), row.blocked
                )
                for row in rows
            },
            digests=digests_of(rows),
            scope=scope_of(review, bundle.generation),
            carried=(result.evidence or {}).get("carried") or (),
            base_id=bundle.base_bundle_id,
            base=Decisions.of(base),
            new=Decisions.of(bundle),
            generation=bundle.generation,
        )
        session.expunge_all()
    return inputs


@contextmanager
def _workspace() -> Iterator[Path]:
    """A folder of this run alone. ``tasks.workspace_cleaner`` takes one that a
    killed worker left: its name is an id no scan has."""
    folder = Path(workspace_root()) / str(uuid.uuid4())
    folder.mkdir(parents=True, mode=0o700)
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _copy_files(review: SourceMatchReview, target: Path) -> Before:
    """The files as the row describes them, and Portal's own one read."""
    target.mkdir()
    before = None
    for name, entry in review.files.items():
        data = read_kept(review.project_id, review, entry["role"])
        if data is None:
            raise PreviewFailed(RESCAN_NEEDED)
        if entry["role"] == PORTAL_BEFORE_ROLE:
            before = data
        else:
            (target / name).write_bytes(data)
    if before is None:
        raise PreviewFailed(RESCAN_NEEDED)
    try:
        return read_before(before)
    except (KeyError, ValueError):
        # Written by a version that kept something else.
        raise PreviewFailed(RESCAN_NEEDED) from None


def _document(entries: Sequence[dict[str, Any]]) -> bytes:
    return json.dumps(entries, ensure_ascii=False, separators=(",", ":")).encode()


def _apply(
    inputs: Inputs, given: Decisions, files: MatchFiles, before: Before, folders: ReviewFolders
) -> Applied:
    """The libraries with those decisions that hold, and those that do not."""
    refused: dict[int, str] = {}
    if given.document:
        refused = not_carried(
            folders,
            _document(given.document),
            count=len(given.document),
            source_id=str(inputs.review.id),
        )
    now = Now(items=inputs.items, declared=before.declared, scope=inputs.scope)
    recheck = to_recheck(given.decisions, given.document, now, refused)
    valid = [place for place in range(len(given.document)) if place not in recheck]
    decided = {given.decisions[place]["item_number"] for place in valid}
    if valid:
        reviewed = reviewed_sbom(folders, _document([given.document[place] for place in valid]))
        expected = engine_left_out(inputs.items.values(), decided)
        if not engine_agrees(files.sbom, reviewed, expected):
            raise PreviewFailed(ENGINE_DIFFERS)
    gone = left_out(inputs.items.values(), decided)
    return Applied(
        entries_of(
            files,
            libraries_without(files, gone),
            carried_without(inputs.carried, gone, before.libraries, inputs.digests),
        ),
        [
            {
                "index": place,
                "item_number": given.decisions[place]["item_number"],
                "reason": reason,
            }
            for place, reason in recheck.items()
        ],
    )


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
    with _workspace() as folder:
        folders = ReviewFolders(work=folder, inputs=folder / "inputs")
        before = _copy_files(inputs.review, folders.inputs)
        files = read_files(folders.inputs, before)
        libraries = libraries_without(files, ())
        if libraries != before.libraries:
            raise PreviewFailed(RESULT_DIFFERS)
        without = entries_of(files, libraries, inputs.carried)
        base = _apply(inputs, inputs.base, files, before, folders)
        after = _apply(inputs, inputs.new, files, before, folders)
    effect = asyncio.run(_compare(inputs, (without, base.libraries, after.libraries)))
    return {
        "before_libraries": without,
        "base_libraries": base.libraries,
        "after_libraries": after.libraries,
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
    except PreviewFailed as exc:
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
