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
"""

from __future__ import annotations

import asyncio
import json
import shutil
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import workspace_root
from core.db import build_engine, sync_session_scope
from integrations.bomlens.contract import BomLensContractError
from integrations.bomlens.engine import BomLensEngineError
from integrations.bomlens.match_review import ReviewFolders, not_carried, reviewed_sbom
from models.source_match import (
    BUNDLE_COMPUTING,
    BUNDLE_FAILED,
    BUNDLE_QUEUED,
    BUNDLE_READY,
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
    fail_stale,
)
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
    base: Decisions
    new: Decisions


@dataclass(frozen=True)
class Applied:
    libraries: list[dict[str, Any]]
    recheck: list[dict[str, Any]]


def _start(bundle_id: uuid.UUID) -> int | None:
    """Take the bundle for one run, and return the number of the run.

    A delivery of a bundle that is being computed comes after its worker was lost:
    the run before it can no longer save.
    """
    row = SourceMatchBundle
    with sync_session_scope() as session:
        attempt = session.scalar(
            update(row)
            .where(
                row.id == bundle_id,
                row.state.in_((BUNDLE_QUEUED, BUNDLE_COMPUTING)),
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
                .where(row.id == bundle_id, row.state == BUNDLE_COMPUTING)
                .values(state=BUNDLE_FAILED, failure_reason=STOPPED)
                .execution_options(synchronize_session=False)
            )
        session.commit()
    return attempt


def _end(bundle_id: uuid.UUID, attempt: int, **values: Any) -> bool:
    """Save the end of a run, unless another has begun or the bundle has ended."""
    row = SourceMatchBundle
    with sync_session_scope() as session:
        ended = session.scalar(
            update(row)
            .where(row.id == bundle_id, row.state == BUNDLE_COMPUTING, row.attempt == attempt)
            .values(lease_expires_at=None, **values)
            .returning(row.id)
            .execution_options(synchronize_session=False)
        )
        session.commit()
    return ended is not None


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
        if result is None:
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
            base=Decisions.of(base),
            new=Decisions.of(bundle),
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


def _compute(bundle_id: uuid.UUID) -> dict[str, Any]:
    inputs = _load(bundle_id)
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
    attempt = _start(bundle_id)
    if attempt is None:
        return "not_taken"
    try:
        values: dict[str, Any] = {
            **_compute(bundle_id),
            "state": BUNDLE_READY,
            "expires_at": func.now() + READY_FOR,
        }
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
    if not _end(bundle_id, attempt, **values):
        return "too_late"
    return str(values.get("failure_reason") or values["state"])


@celery_app.task(name=PREVIEW_TASK)  # type: ignore[misc]
def source_match_preview_task(bundle_id: str) -> dict[str, Any]:
    outcome = run_preview(uuid.UUID(bundle_id))
    log.info("source_match_preview_done", bundle_id=bundle_id, outcome=outcome)
    return {"bundle_id": bundle_id, "outcome": outcome}


@celery_app.task(name=SWEEP_TASK)  # type: ignore[misc]
def source_match_preview_sweep_task() -> dict[str, int]:
    """Fail the previews whose run ended without a word and those nobody started."""
    row = SourceMatchBundle
    with sync_session_scope() as session:
        stopped, waiting = (
            len(session.scalars(statement.returning(row.id)).all()) for statement in fail_stale()
        )
        session.commit()
    if stopped or waiting:
        log.warning("source_match_previews_failed", stopped=stopped, not_started=waiting)
    return {"stopped": stopped, "not_started": waiting}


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
