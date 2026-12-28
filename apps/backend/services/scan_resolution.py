# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Scan resolution helpers — the single source of truth for "which scan does a
project's *current state* read from?".

The denormalized ``Project.latest_scan_id`` pointer is updated on EVERY scan
attempt (queued / running / succeeded / failed — see
``services.scan_service`` and ``services.webhook_service``). That makes it the
right anchor for "what was the last thing that happened" (history, scan-queue
list, the writer that owns it), but the WRONG anchor for "what is the project's
current SCA posture" — because a project whose most recent attempt FAILED still
has perfectly valid findings from its last SUCCEEDED scan.

Reading the project-detail / overview / vuln-list / license / obligation /
source-tree surfaces off ``latest_scan_id`` produced the verified bug where a
project with an older succeeded scan (74 findings, 10 critical) but two newer
FAILED attempts rendered "NO RISK / 0 components" on the Overview next to a
Build-gate card reading "blocked — 10 open critical CVE(s)". The build gate was
already correct because it resolved the latest *succeeded* scan; the display
readers were not.

:func:`latest_succeeded_scan_id` is that resolver, promoted here so every
current-state reader (and the build gate, which used to own a private copy)
shares ONE definition and the two can never drift. The dashboard
reads many projects at once through :func:`current_scans`, which chooses the
same scan; this is the single-project form the per-project detail endpoints need.

CLAUDE.md compliance:
  - Core rule #1/#2: pure async-SQLAlchemy read against PostgreSQL; no schema
    change (the supporting index ``ix_scans_project_created_at`` already exists).
  - This module is a pure DB read with NO auth check: callers (routers /
    services) enforce team access before invoking it, exactly as the build gate
    and the per-tab services already do.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from datetime import datetime

from sqlalchemy import ARRAY, String, and_, cast, exists, func, literal, or_, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql import Select
from sqlalchemy.sql.elements import ColumnElement

from models import Project, Scan, ScanArtifact
from models.scan import MERGED_RESULT_KEY, current_result_candidate


def _project_main_line_ref() -> ColumnElement[str]:
    """SQL for the ref a project's *current state* should be read from.

    ``projects.default_branch`` is the declared main line, but it is unset on
    most rows (the create form does not ask for it, and the source pipeline
    clones the remote's own HEAD rather than passing ``--branch``). Falling back
    to ``main`` makes the common repo work without configuration; a project
    whose main line is ``master`` or ``trunk`` simply matches nothing and keeps
    the old project-wide behaviour, so the guess can only help.
    """
    return func.coalesce(func.nullif(func.btrim(Project.default_branch), ""), "main")


def names_main_line() -> ColumnElement[bool]:
    """SQL predicate: the scan's request named the project's main line. The
    statement has to join ``Project``.

    ``IS NOT DISTINCT FROM`` rather than ``=`` because ``Scan.ref`` is NULL for
    ad-hoc scans, and ``NULL = 'main'`` is NULL, which sorts FIRST under
    ``ORDER BY ... DESC`` in Postgres and would make ref-less scans outrank the
    main line exactly when we are trying to prefer it.
    """
    return Scan.ref.is_not_distinct_from(_project_main_line_ref())


def received_main_line() -> ColumnElement[bool]:
    """SQL predicate: the request named no ref, and the branch git gave it is
    the project's main line (``Scan.fetched_branch``: the Scan button, scheduled
    scans, API calls without a ref). Never NULL; joins ``Project`` too."""
    return and_(
        Scan.ref.is_(None),
        Scan.fetched_branch.is_not_distinct_from(_project_main_line_ref()),
    )


def source_scan_named_main_line(*, before: datetime | None = None) -> ColumnElement[bool]:
    """SQL predicate: the project has a result of a source scan that named its
    main line (created before *before*, when given). Joins ``Project`` too."""
    named = aliased(Scan)
    return (
        exists()
        .where(
            named.project_id == Project.id,
            named.ref == _project_main_line_ref(),
            named.kind == "source",
            named.status == "succeeded",
            current_result_candidate(named),
            *([named.created_at < before] if before is not None else []),
        )
        .correlate(Project)
    )


def on_main_line(*, before: datetime | None = None) -> ColumnElement[bool]:
    """SQL predicate: this scan is one of the project's main line. The statement
    has to join ``Project``. Never NULL.

    A scan that named the main line always is. One that only received it is
    when a source scan has named it too (:func:`source_scan_named_main_line`).
    Without one, nothing says that the project follows the source of a branch:
    a single Scan button run must not take the place of the uploads and
    container scans it is judged on, nor hide the scans of other branches that
    come after it.
    """
    return or_(
        names_main_line(),
        and_(received_main_line(), source_scan_named_main_line(before=before)),
    )


class SnapshotScanNotFound(Exception):
    """Raised when an explicit ``scan_id`` snapshot anchor is not resolvable.

    "Not resolvable" deliberately conflates THREE distinct conditions into one
    existence-hiding signal (feature #28 Phase 1):

      - the scan id does not exist at all;
      - the scan id exists but belongs to a DIFFERENT project (an IDOR probe);
      - the scan id belongs to THIS project but is not ``status='succeeded'``
        (queued / running / failed / cancelled — no immutable snapshot to read).

    Routers translate this to a 404 RFC 7807 problem and MUST NOT reveal which
    of the three it was: a caller that pins another project's scan id must learn
    nothing about whether that id exists elsewhere. Keeping the discrimination
    server-side (the resolver knows; the caller does not) is what closes the
    cross-team enumeration path the IDOR test exercises.
    """


def _current_state_scan_stmt(
    project_id: uuid.UUID, *, prefer: Collection[uuid.UUID] = ()
) -> Select[tuple[Scan]]:
    """The project's current-state scan; see :func:`latest_succeeded_scan_id`."""
    return (
        select(Scan)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.project_id == project_id)
        .where(cast(Scan.status, String) == "succeeded")
        .where(current_result_candidate())
        .order_by(
            *([Scan.id.in_(prefer).desc()] if prefer else []),
            on_main_line().desc(),
            Scan.created_at.desc(),
            Scan.completed_at.desc(),
            Scan.id.desc(),
        )
        .limit(1)
    )


def current_scan_with_artifact_stmt(
    project_id: uuid.UUID, kind: str, *, prefer: Collection[uuid.UUID] = ()
) -> Select[tuple[Scan]]:
    """The current-state rule, among the scans that have a *kind* artifact.

    One of the scans in *prefer* comes before any other, whatever its branch.

    The SBOM signature surface and the sweep of its files both use this. Not
    every scan is signed (container scans and uploaded SBOMs never are), and
    one that is not must not hide the signature of an earlier scan. The scan
    can therefore differ from the one :func:`latest_succeeded_scan_id` returns.
    """
    return _current_state_scan_stmt(project_id, prefer=prefer).where(
        select(ScanArtifact.id)
        .where(ScanArtifact.scan_id == Scan.id, ScanArtifact.kind == kind)
        .exists()
    )


async def latest_succeeded_scan_id(
    session: AsyncSession,
    project_id: uuid.UUID,
    ref: str | None = None,
) -> uuid.UUID | None:
    """Return the ID of the project's current-state ``status='succeeded'`` scan.

    "Current state" prefers the project's MAIN LINE. Ordering by
    :func:`on_main_line` first and recency second means a project that scans
    several branches resolves to its main line's newest snapshot, while a
    project with no main-line scan falls through to the newest snapshot of any
    branch — the pre-existing behaviour, unchanged.

    Without that preference the anchor was purely "newest succeeded scan of this
    project", so a project wired to CI on both ``main`` and ``release/1.x``
    flipped its Overview, badges, and — because the build gate resolves through
    here too — its CI verdict, to whichever branch happened to finish last.
    ``main``'s pipeline could be blocked by a release branch's critical CVE.

    Pass *ref* to anchor on a specific branch instead. That is exact: a branch
    with no succeeded scan returns ``None`` (the caller's "empty 200" path)
    rather than silently falling back to another branch's findings, because a
    caller that named a branch wants that branch or nothing.

    We deliberately do NOT use ``Project.latest_scan_id`` here: that pointer
    reflects the last *attempted* scan, so a successful scan whose last attempt
    failed would otherwise be evaluated against a non-succeeded scan. Querying
    ``scans`` directly, ordered by ``created_at DESC, completed_at DESC,
    id DESC`` and clamped to ``status='succeeded'``, gives the contract every
    current-state reader wants. The compound index ``ix_scans_project_created_at``
    covers this access path.

    ``created_at`` defaults to Postgres ``now()`` (transaction time, not
    statement time), so two scans created in the same transaction (a batch
    seed, a bulk import) get the IDENTICAL value, not just a rare microsecond
    coincidence. The old final tie-break, ``id DESC``, is a random UUID: with no
    ``created_at`` gap to break the tie, which scan "wins" was a coin flip. Every
    row here already satisfies ``status='succeeded'``, and ``mark_succeeded``
    (the single place a scan reaches that status) always stamps
    ``completed_at = datetime.now(UTC)`` at that exact moment, in application
    code, per scan: a real wall-clock reading distinct scans essentially never
    share. It goes before ``id`` because it is evidence about creation order,
    while the id is not.

    Returns ``None`` when the project has never had a succeeded scan — callers
    map that to the same "empty 200" shapes they already return for a project
    with no scan at all (never a 404 / 500).
    """
    stmt = _current_state_scan_stmt(project_id).with_only_columns(Scan.id)
    if ref is not None:
        stmt = stmt.where(Scan.ref == ref)
    result = await session.execute(stmt)
    return result.scalar_one_or_none()


async def current_scans(
    session: AsyncSession, project_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, uuid.UUID]:
    """The current-state scan of each project that has one, as
    :func:`latest_succeeded_scan_id` chooses it, in one statement. The ids go
    as one array: a portfolio can hold more projects than a statement may
    have parameters."""
    if not project_ids:
        return {}
    wanted = literal(list(project_ids), ARRAY(PG_UUID(as_uuid=True)))
    stmt = (
        select(Scan.project_id, Scan.id)
        .distinct(Scan.project_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.project_id == func.any(wanted))
        .where(cast(Scan.status, String) == "succeeded")
        .where(current_result_candidate())
        .order_by(
            Scan.project_id,
            on_main_line().desc(),
            Scan.created_at.desc(),
            Scan.completed_at.desc(),
            Scan.id.desc(),
        )
    )
    return {project_id: scan_id for project_id, scan_id in await session.execute(stmt)}


async def gate_fallback_scan_id(
    session: AsyncSession, project_id: uuid.UUID, ref: str
) -> uuid.UUID | None:
    """The scan the build gate evaluates for *ref* when it has no current result.

    Every current-state reader skips a pinned scan of an older commit of the
    ref (``current_result_candidate``). The gate alone falls back to the
    newest such scan when the ref has nothing else: judging old code of the
    ref is more conservative than the pass a ref with no succeeded scan gets.
    Only for a named ref, and only succeeded pinned scans of it; ``None``
    when there is none, which keeps today's no-signal answer. A merged result
    of the ref's merge request (``metadata.merged_result_of``) holds another
    branch's code too, so it is read last. There the only other
    answer is that pass, which would let a build through with nothing judged.
    """
    stmt = (
        select(Scan.id)
        .where(Scan.project_id == project_id)
        .where(Scan.ref == ref)
        .where(cast(Scan.status, String) == "succeeded")
        .where(Scan.requested_sha.is_not(None))
        .order_by(
            Scan.scan_metadata.has_key(MERGED_RESULT_KEY),
            Scan.created_at.desc(),
            Scan.completed_at.desc(),
            Scan.id.desc(),
        )
        .limit(1)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


def latest_succeeded_scan_select(
    project_filter: ColumnElement[bool] | None = None,
) -> Select[tuple[uuid.UUID, uuid.UUID]]:
    """``SELECT project_id, scan_id`` — the current-state scan per project.

    The multi-project form of :func:`latest_succeeded_scan_id`, returned as a
    statement rather than executed so callers can either run it (the
    organization-wide inventory resolves the ids once and passes them on) or
    compose it into a larger query.

    Why it lives here rather than in the caller: the cross-project surfaces —
    the portfolio dashboard, the project list's risk badge, and the inventory —
    each need "the current-state scan for N projects at once", and each had
    started to grow its own copy. The rule has to be IDENTICAL to the
    single-project resolver above, or the inventory would list a component the
    owning project's Components tab does not show: same data, two answers.
    ``test_scan_resolution.py`` asserts the two agree for the same project.

    *project_filter* is applied to a joined ``Project``, so a caller can pass
    the team-scope predicate and get a set already narrowed to what the actor
    may read. Omit it to cover every project.

    ``superseded_at`` is deliberately NOT filtered — the single-project
    resolver does not filter it either, and matching the per-project detail
    surfaces is what keeps the cross-project ones honest.
    """
    stmt = (
        select(Scan.project_id.label("project_id"), Scan.id.label("scan_id"))
        .select_from(Scan)
        .join(Project, Project.id == Scan.project_id)
        .distinct(Scan.project_id)
        .where(cast(Scan.status, String) == "succeeded")
        .where(current_result_candidate())
        .order_by(
            Scan.project_id,
            # Same main-line preference as the single-project resolver — the
            # two must agree or the inventory would list a component the owning
            # project's Components tab does not show.
            on_main_line().desc(),
            Scan.created_at.desc(),
            # See the single-project resolver's docstring above for why
            # completed_at outranks id as the tie-break.
            Scan.completed_at.desc(),
            Scan.id.desc(),
        )
    )
    if project_filter is not None:
        stmt = stmt.where(project_filter)
    return stmt


async def resolve_snapshot_scan_id(
    session: AsyncSession,
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None,
    ref: str | None = None,
) -> uuid.UUID | None:
    """Resolve which scan a detail-read surface should anchor on (feature #28).

    This is the SINGLE place the optional ``?scan_id=`` snapshot anchor is
    interpreted, so every detail endpoint (overview / components / vulns /
    licenses / obligations / gate-result / SBOM / source-tree) applies the
    EXACT same rule and can never drift:

      - ``scan_id is None`` → return :func:`latest_succeeded_scan_id` (the
        UNCHANGED default: the project's most recent succeeded scan, or ``None``
        when it has never succeeded a scan → callers keep their "empty 200"
        behaviour).

      - ``scan_id`` provided → it is VALID only when it (a) belongs to THIS
        ``project_id`` AND (b) has ``status='succeeded'``. A valid id is
        returned verbatim so the caller's ``WHERE scan_id = <resolved>``
        aggregation runs against that immutable snapshot.

      - ``scan_id`` provided but INVALID (nonexistent / another project's scan /
        not succeeded) → raise :class:`SnapshotScanNotFound`. The router maps
        that to a 404 (existence-hide). This is what stops a caller pinning
        another project's scan id to read its findings through this project's
        surface (the IDOR guard).

    Both predicates (project ownership + succeeded status) are checked in ONE
    indexed query (``ix_scans_project_created_at`` / the PK cover it), so the
    override costs a single extra round-trip over the default path. No auth is
    performed here — the caller has already team-scoped ``project_id`` before
    invoking the resolver (same contract as :func:`latest_succeeded_scan_id`).
    """
    if scan_id is None:
        return await latest_succeeded_scan_id(session, project_id, ref=ref)

    # Validate ownership AND succeeded status in one statement. We deliberately
    # do NOT split "wrong project" from "not succeeded": both collapse to the
    # same existence-hiding 404 at the router so a cross-team probe learns
    # nothing (see SnapshotScanNotFound).
    stmt = (
        select(Scan.id)
        .where(Scan.id == scan_id)
        .where(Scan.project_id == project_id)
        .where(cast(Scan.status, String) == "succeeded")
        .limit(1)
    )
    result = await session.execute(stmt)
    resolved = result.scalar_one_or_none()
    if resolved is None:
        raise SnapshotScanNotFound(
            f"scan {scan_id} is not a succeeded snapshot of project {project_id}"
        )
    return resolved


__all__ = [
    "SnapshotScanNotFound",
    "current_scans",
    "current_scan_with_artifact_stmt",
    "gate_fallback_scan_id",
    "latest_succeeded_scan_id",
    "names_main_line",
    "on_main_line",
    "received_main_line",
    "source_scan_named_main_line",
    "resolve_snapshot_scan_id",
]
