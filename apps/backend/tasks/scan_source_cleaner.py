# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Preserved-scan-source retention sweeper — Celery Beat (6 hours). G3.1.

After a successful source scan, ``services.source_preservation_service`` writes a
gzip tarball of the scanned tree (+ the scancode result JSON) under
``{workspace_root()}/scan-sources/{project_id}/{scan_id}.tar.gz`` so a later UI
can render a file tree + per-line license matches.

Retention is **latest-succeeded-per-project**, plus the project's newest
default branch scan when that is another one. The re-match reads the stored SBOM
out of the archive, so without the second archive a scan of another branch, or
of an older commit, would end the matching of the default branch until its next
scan. The second one is kept only while both fit under
``SCAN_SOURCE_PROJECT_QUOTA_BYTES``: over it, no new archive could be written.

The preservation stage overwrites
the tarball atomically on re-run, but it does NOT delete a *previous* scan's
tarball — a new scan id produces a new file name. Without a sweep, every
succeeded scan would leave its own tarball forever, an unbounded disk leak. This
beat is the reclaimer.

Deletion policy (conservative — never races a non-terminal scan):
  A ``*.tar.gz`` is removed when EITHER
    (1) its owning project no longer exists, OR
    (2) it is NOT the project's ``latest_scan_id`` tarball, nor the newest
        default branch scan's (above), AND no scan in a non-terminal state
        (``queued`` / ``running``) carries its ``scan_id``.
  An empty ``scan-sources/{project_id}/`` directory left behind is removed too.

Edge case — ``latest_scan_id`` points at a scan with no tarball: ``latest_scan_id``
tracks the most recent scan *regardless of status* (models/scan.py), but a
tarball is only written for *succeeded* scans. If the latest scan failed / is
running, ``latest_scan_id`` matches no file on disk — naively that would sweep the
previously-preserved succeeded tarball and leave the project with nothing. To
avoid that data loss we KEEP the newest-mtime tarball as a fallback whenever the
``latest_scan_id`` tarball is absent, which never deletes the last good one.

The same task sweeps ``sbom-signatures/{project_id}/{scan_id}/``, the signed SBOM
and signature of a scan (``services.signature_preservation_service``). It keeps
the scan the signature endpoints serve and any queued or running scan.

It also sweeps ``sbom-ingest/{project_id}/{scan_id}.cdx.json``, the original of
an uploaded SBOM (``services.ingested_sbom_store``). An original goes when its
scan row is gone; how long a row stays is ``tasks.scan_retention``'s decision.

Last, it cleans up after source matches (:mod:`services.source_match_retention`),
whether or not the sweeps above succeeded.

CLAUDE.md compliance:
  - Core rule #3: runs in Celery, never on the request path.
  - Core rule #11: every limit / setting is read via ``os.getenv`` at call time.
  - §5: structlog JSON, one event per line; no tarball contents logged.
  - Mirrors ``tasks.source_archive_cleaner`` 1:1 (paged DB reads inside
    ``sync_session_scope``, filesystem-decision helpers isolated for unit tests).
"""

from __future__ import annotations

import shutil
import stat
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import (
    scan_source_project_quota_bytes,
    scan_source_retention,
    workspace_root,
)
from core.db import sync_session_scope
from models import Project, Scan
from services.baseline_scan import baseline_scan_condition
from services.ingested_sbom_store import ingested_sboms_root, scan_id_of
from services.sbom_signature import signed_scan_stmt
from services.signature_preservation_service import signatures_root
from services.source_match_retention import sweep as sweep_source_matches
from services.source_preservation_service import (
    _unlink_quietly,
    scan_sources_dir_for_project,
)
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.scan_source_cleaner")

# Scan states in which a tarball may still be in flux — never delete one whose
# scan_id is referenced by a scan in one of these states regardless of retention.
_ACTIVE_SCAN_STATES: frozenset[str] = frozenset({"queued", "running"})

#: An uploaded original younger than this is left alone: the upload writes the
#: file before it commits the scan row.
_UPLOAD_MIN_AGE_SECONDS = 24 * 3600


@celery_app.task(name="trustedoss.scan_source_cleaner")  # type: ignore[misc]
def scan_source_cleaner_task() -> dict[str, Any]:
    """Sweep superseded / orphaned preserved-source tarballs off the volume.

    Returns ``{"scanned": N, "deleted": M, "reclaimed_bytes": B}`` so the admin
    disk dashboard can surface the last sweep. Idempotent and safe to re-run.
    """
    try:
        summary = _sweep_preserved_files()
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        # The failure is the task's; the matches still get their turn.
        _sweep_source_matches()
        raise
    _sweep_source_matches()
    return summary


def _sweep_preserved_files() -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(task_name="scan_source_cleaner")
    sources_root = Path(workspace_root()) / "scan-sources"
    # Read once per sweep rather than per project: a change mid-sweep would
    # otherwise apply to some projects and not others, and the next run is
    # six hours away, so the inconsistency would be visible for that long.
    retention = scan_source_retention()
    quota = scan_source_project_quota_bytes()

    scanned = 0
    deleted = 0
    reclaimed_bytes = 0

    try:
        _sweep_signing_files()
        _sweep_uploaded_sboms()
        if not sources_root.is_dir():
            log.info("scan_source_cleaner_no_root", root=str(sources_root))
            return {"scanned": 0, "deleted": 0, "reclaimed_bytes": 0}

        for project_dir in _iter_project_dirs(sources_root):
            project_id = _parse_project_id(project_dir.name)
            if project_id is None:
                # A directory that is not a UUID is not one of ours — leave it.
                continue

            # Listed before the queries, and the active scans read first, as in
            # _sweep_project_signing_files: a scan that starts after them has no
            # archive in this list, and one that succeeds between two reads is
            # in the first set rather than in neither.
            archives = list(project_dir.glob("*.tar.gz"))
            with sync_session_scope() as session:
                active_scan_ids = _active_scan_ids(session, project_id)
                project_exists = _project_exists(session, project_id)
                latest_scan_id = (
                    None if not project_exists else _latest_scan_id(session, project_id)
                )
                default_branch_scan_id = (
                    None if not project_exists else _default_branch_scan_id(session, project_id)
                )

            keep = _ids_to_keep(
                project_dir,
                project_exists=project_exists,
                latest_scan_id=latest_scan_id,
                active_scan_ids=active_scan_ids,
                default_branch_scan_id=default_branch_scan_id,
                quota_bytes=quota,
                retention=retention,
            )

            for tar_path in archives:
                scanned += 1
                size, removed = _maybe_delete(tar_path, keep=keep)
                if removed:
                    deleted += 1
                    reclaimed_bytes += size

            _remove_dir_if_empty(project_dir)
    finally:
        structlog.contextvars.unbind_contextvars("task_name")

    log.info(
        "scan_source_cleaner_done",
        scanned=scanned,
        deleted=deleted,
        reclaimed_bytes=reclaimed_bytes,
    )
    return {"scanned": scanned, "deleted": deleted, "reclaimed_bytes": reclaimed_bytes}


def _sweep_source_matches() -> None:
    """Clean up after source matches. A failure is logged, never raised: the
    outcome of the task is that of the sweeps before it."""
    with structlog.contextvars.bound_contextvars(task_name="scan_source_cleaner"):
        try:
            sweep_source_matches(datetime.now(UTC))
        except SoftTimeLimitExceeded:
            raise
        except Exception:  # noqa: BLE001 - see above
            log.error("source_match_cleanup_failed", exc_info=True)


def _sweep_signing_files() -> None:
    """Remove every scan's signing files the download endpoints no longer serve.

    A failure stops neither the other projects nor the source sweep.
    """
    root = signatures_root()
    try:
        if root.is_symlink() or not root.is_dir():
            return
        project_dirs = _iter_project_dirs(root)
    except OSError as exc:
        log.warning("signing_files_sweep_failed", error=str(exc)[:300])
        return
    for project_dir in project_dirs:
        project_id = _parse_project_id(project_dir.name)
        if project_id is None:
            continue
        try:
            _sweep_project_signing_files(project_dir, project_id)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 - the next project still gets its sweep
            log.warning(
                "signing_files_sweep_failed", project_id=str(project_id), error=str(exc)[:300]
            )


def _sweep_uploaded_sboms() -> None:
    """Remove the originals of uploads whose scan row is gone.

    A failure stops neither the other projects nor the source sweep.
    """
    root = ingested_sboms_root()
    try:
        if root.is_symlink() or not root.is_dir():
            return
        project_dirs = _iter_project_dirs(root)
    except OSError as exc:
        log.warning("uploaded_sbom_sweep_failed", error=str(exc)[:300])
        return
    for project_dir in project_dirs:
        if _parse_project_id(project_dir.name) is None:
            continue
        try:
            _sweep_project_uploaded_sboms(project_dir)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 - the next project still gets its sweep
            log.warning(
                "uploaded_sbom_sweep_failed", project_id=project_dir.name, error=str(exc)[:300]
            )


def _sweep_project_uploaded_sboms(project_dir: Path) -> None:
    written_before = time.time() - _UPLOAD_MIN_AGE_SECONDS
    settled: dict[uuid.UUID, Path] = {}
    for path in project_dir.iterdir():
        scan_id = scan_id_of(path)
        if scan_id is None:
            continue
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            # Not something the portal wrote, and unlink would end the sweep of
            # this project here every time.
            log.warning("uploaded_sbom_is_a_directory", scan_id=str(scan_id))
        elif info.st_mtime < written_before:
            settled[scan_id] = path
    if settled:
        with sync_session_scope() as session:
            kept = set(session.scalars(select(Scan.id).where(Scan.id.in_(settled))))
        for scan_id, path in settled.items():
            if scan_id not in kept:
                path.unlink(missing_ok=True)
                log.info("uploaded_sbom_reclaimed", scan_id=str(scan_id))
    _remove_dir_if_empty(project_dir)


def _sweep_project_signing_files(project_dir: Path, project_id: uuid.UUID) -> None:
    # Listed before the queries: a scan that starts after them is not in
    # ``keep``, and its files must not be in this list either.
    entries = list(project_dir.iterdir())
    with sync_session_scope() as session:
        # Active scans first: one that succeeds between the two reads is
        # then in the first set rather than in neither. The rows of a scan
        # stay when its files go: what is stored is read from the disk.
        active = _active_scan_ids(session, project_id)
        served = session.scalars(signed_scan_stmt(project_id)).first()
    keep = active if served is None else active | {str(served.id)}
    for entry in entries:
        # ``{scan_id}.{token}.tmp`` is a copy in progress. It is a leftover once
        # its scan is not active, also when that scan is the served one.
        scan_id, _, unfinished = entry.name.partition(".")
        if _parse_project_id(scan_id) is None or scan_id in (active if unfinished else keep):
            continue
        if entry.is_symlink():
            # The portal makes no links here. Drop the link, not its target.
            entry.unlink()
        elif entry.is_dir():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            continue
        log.info("signing_files_reclaimed", scan_id=scan_id)
    _remove_dir_if_empty(project_dir)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _iter_project_dirs(sources_root: Path) -> list[Path]:
    """Return the per-project subdirectories, links left out."""
    return [
        child
        for child in sources_root.iterdir()
        if child.is_dir() and not child.is_symlink()
    ]


def _parse_project_id(name: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(name)
    except (ValueError, TypeError):
        return None


def _project_exists(session: Session, project_id: uuid.UUID) -> bool:
    return (
        session.execute(select(Project.id).where(Project.id == project_id)).first()
        is not None
    )


def _latest_scan_id(session: Session, project_id: uuid.UUID) -> str | None:
    """Return the project's denormalized ``latest_scan_id`` as a string, if set."""
    row = session.execute(
        select(Project.latest_scan_id).where(Project.id == project_id)
    ).scalar_one_or_none()
    return str(row) if row is not None else None


def _default_branch_scan_id(session: Session, project_id: uuid.UUID) -> str | None:
    """The newest succeeded source scan of what the default branch holds
    (:mod:`services.baseline_scan`), whose archive the re-match reads."""
    row = session.execute(
        select(Scan.id)
        .join(Project, Project.id == Scan.project_id)
        .where(
            Scan.project_id == project_id,
            Scan.kind == "source",
            Scan.status == "succeeded",
            baseline_scan_condition(
                kind=Scan.kind,
                metadata=Scan.scan_metadata,
                scan_ref=Scan.ref,
                default_branch=Project.default_branch,
                pins=Scan,
            ),
        )
        .order_by(
            Scan.created_at.desc(), Scan.completed_at.desc().nulls_last(), Scan.id.desc()
        )
        .limit(1)
    ).scalar_one_or_none()
    return str(row) if row is not None else None


def _active_scan_ids(session: Session, project_id: uuid.UUID) -> set[str]:
    """Return ``scan.id`` values for the project's non-terminal scans.

    A tarball whose stem is a queued/running scan id is protected from the sweep
    — its preservation stage may not have run yet, or a re-run is in flight.
    """
    rows = session.execute(
        select(Scan.id).where(
            Scan.project_id == project_id,
            Scan.status.in_(_ACTIVE_SCAN_STATES),
        )
    ).scalars().all()
    return {str(scan_id) for scan_id in rows}


def _ids_to_keep(
    project_dir: Path,
    *,
    project_exists: bool,
    latest_scan_id: str | None,
    active_scan_ids: set[str],
    default_branch_scan_id: str | None,
    quota_bytes: int,
    retention: str = "latest",
) -> set[str]:
    """Compute the set of scan-id stems whose tarball must be retained.

    An orphaned project keeps nothing (every tarball is reclaimed). Otherwise we
    keep ``latest_scan_id`` plus every non-terminal scan id. When the
    ``latest_scan_id`` tarball is absent on disk (latest scan failed / running /
    never preserved) we keep the newest-mtime tarball as a fallback so the last
    good preserved source is never the one we delete.

    Under ``retention="none"`` nothing new is written, so this sweep is what
    reclaims whatever an earlier policy left. Active scans are still protected:
    a queued or running scan whose preservation stage started under the old
    setting would otherwise have its temp-published tarball deleted from under
    it. They drain within one scan, and the next sweep takes them.

    ``default_branch_scan_id`` is kept too when the archives kept with it stay
    under ``quota_bytes``.

    ``sbom-only`` keeps the same archives as ``latest``, since only the contents
    of each tarball differ, so it is not named here.
    """
    if not project_exists:
        return set()

    if retention == "none":
        return set(active_scan_ids)

    keep: set[str] = set(active_scan_ids)

    on_disk = {p.name[: -len(".tar.gz")] for p in project_dir.glob("*.tar.gz")}

    if latest_scan_id is not None and latest_scan_id in on_disk:
        keep.add(latest_scan_id)
    else:
        newest = _newest_tarball_stem(project_dir)
        if newest is not None:
            keep.add(newest)

    if default_branch_scan_id in on_disk and default_branch_scan_id not in keep:
        with_it = {*keep, default_branch_scan_id}
        size = sum(_size_of(project_dir / f"{stem}.tar.gz") for stem in with_it & on_disk)
        if size < quota_bytes:
            keep = with_it
        else:
            log.warning(
                "scan_source_default_branch_archive_over_quota",
                scan_id=default_branch_scan_id,
                bytes=size,
                quota_bytes=quota_bytes,
            )

    return keep


def _size_of(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:  # pragma: no cover - vanished mid-walk
        return 0


def _newest_tarball_stem(project_dir: Path) -> str | None:
    """Return the stem of the most-recently-modified ``*.tar.gz``, or None."""
    newest_stem: str | None = None
    newest_mtime = -1.0
    for tar_path in project_dir.glob("*.tar.gz"):
        try:
            mtime = tar_path.stat().st_mtime
        except OSError:  # pragma: no cover — vanished mid-walk
            continue
        if mtime > newest_mtime:
            newest_mtime = mtime
            newest_stem = tar_path.name[: -len(".tar.gz")]
    return newest_stem


def _maybe_delete(tar_path: Path, *, keep: set[str]) -> tuple[int, bool]:
    """Decide + delete one tarball. Returns ``(size_bytes, deleted?)``."""
    try:
        stat = tar_path.stat()
    except OSError:  # pragma: no cover — vanished mid-walk
        return 0, False
    size = stat.st_size

    stem = tar_path.name[: -len(".tar.gz")]
    # Defence in depth: a file whose stem is not a UUID is not one of ours.
    if _parse_project_id(stem) is None:
        return size, False
    if stem in keep:
        return size, False

    _unlink_quietly(tar_path)
    log.info("scan_source_reclaimed", scan_id=stem, bytes=size)
    return size, True


def _remove_dir_if_empty(project_dir: Path) -> None:
    """Best-effort: drop an empty ``scan-sources/{project_id}/`` after a sweep."""
    try:
        if not any(project_dir.iterdir()):
            project_dir.rmdir()
    except OSError:  # pragma: no cover — concurrent write / non-empty race
        pass


__all__ = ["scan_source_cleaner_task", "scan_sources_dir_for_project"]
