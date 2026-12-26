# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Where each SCA and container pair's verdict stands (stage 2b-10a, 2b-17).

Until 0.31.0 this module moved a pair ``(project, package gate)``'s verdict
from the scans' finding rows to the finding layer (the cutover, 2b-10a to
2b-12b) or finalized a pair the cutover kept refusing (2b-16b). Migration
0117 dropped the scan rows' verdict columns once every pair with findings
was cut over or finalized, so the moves went with them (stage 2b-17), along
with the cutover beat and the reverse sync. A pair the installation sees for
the first time starts finalized at its first scan save
(:mod:`services.sca_verdict_new_pair`).

What stays is the pair state (:data:`PAIR_STATES`): every pair whose
``security_check_judgment_states.sca_verdict_cutover_at`` is set is
``cut_over``; a pair without one (a pair whose scans saved nothing yet) is
named by why the cutover would have refused it, which is also what keeps a
finalized pair's default branch from being judged live. The project API's
default branch hint, the admin status and the
``bomlens_portal_sca_verdict_pairs`` metric read it.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Final, Literal

from sqlalchemy import and_, case, exists, false, func, literal, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql import Select
from sqlalchemy.sql.elements import ColumnElement

from core.config import security_check_target_retire_days, security_finding_states_enabled
from models import (
    Project,
    Scan,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    VulnerabilityFinding,
)
from models.scan import current_result_candidate
from models.security_finding_vocab import SCA_VERDICT_CUTOVER_REFUSALS
from services.baseline_scan import baseline_scan_condition, uploaded_archive_condition
from services.sca_portal_judgment import TOOL_FAMILY
from services.sca_verdict import scan_gate
from services.security_check_self_scan import SELF_SCAN

VF = VulnerabilityFinding
J = SecurityCheckJudgmentState
R = SecurityCheckRun

#: What a pair is, as ``--check``, the metric and the admin status read it.
#: ``cut_over`` is done; every other value is a pair left and why (stage
#: 2b-12b added the last four):
#:
#: * ``upload_only``: a source pair whose succeeded scans are all uploaded
#:   archives, which are never baseline scans; setting the default branch
#:   does not help, so it is not in the default branch hints;
#: * ``stale_baseline_scan``: the pair has a baseline scan, but its latest
#:   succeeded scan is not one and its latest baseline scan finished more than
#:   ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` ago, so a first resolution would
#:   stand on a scan the default branch moved past;
#: * ``no_unit_target``: no baseline scan of the pair has a verdict unit
#:   target (an SBOM without a subject, an image without a readable
#:   reference), so the pair would have neither resolution nor SLA (plan M1);
#: * ``units_held``: the first resolution held every unit for a sudden drop.
#:
#: The last two are known only by trying the pair; the attempt records them
#: (:data:`models.security_finding_vocab.SCA_VERDICT_CUTOVER_REFUSALS`) and
#: they hold until a scan of the pair finishes or the project changes
#: (:func:`refusal_whens`).
PAIR_STATES: Final = (
    "cut_over",
    "pending",
    "unlinked_rows",
    "no_baseline_scan",
    "stale_baseline_scan",
    "upload_only",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
)
PairState = Literal[
    "cut_over",
    "pending",
    "unlinked_rows",
    "no_baseline_scan",
    "stale_baseline_scan",
    "upload_only",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
]
#: States that tell the project to check its default branch (the project
#: API's ``needs_default_branch`` and the admin status's list).
DEFAULT_BRANCH_STATES: Final = ("no_baseline_scan", "stale_baseline_scan")
#: States a finalize takes (stage 2b-16b): every state that keeps a pair from
#: the cutover for a reason a pass cannot end by itself. ``pending`` and
#: ``unlinked_rows`` are the cutover's own; the link backfill ends the second.
FINALIZABLE_STATES: Final = (
    "upload_only",
    "no_baseline_scan",
    "stale_baseline_scan",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
)



def _pair_scans(project_id: Any, check_type: Any, scan: Any = Scan) -> Any:
    return and_(scan.project_id == project_id, scan_gate(scan.kind) == check_type)


def _baseline(scan: Any, project: Any) -> ColumnElement[bool]:
    return baseline_scan_condition(
        kind=scan.kind,
        metadata=scan.scan_metadata,
        scan_ref=scan.ref,
        default_branch=project.default_branch,
        pins=scan,
    )


def baseline_whens(project_id: Any, check_type: Any) -> list[tuple[ColumnElement[bool], str]]:
    """The pair states that come from its scans alone (:data:`PAIR_STATES`),
    in the order they are told: ``upload_only``, ``no_baseline_scan``,
    ``stale_baseline_scan``. Over a pair's columns (the pair states) or one
    pair's values (the cutover's check under the lock), so both read one
    rule. ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` is read at each call."""
    retire = timedelta(days=security_check_target_retire_days())
    upload = aliased(Scan)
    uploaded = exists().where(
        _pair_scans(project_id, check_type, upload),
        upload.status == "succeeded",
        uploaded_archive_condition(kind=upload.kind, metadata=upload.scan_metadata),
    )
    other = aliased(Scan)
    not_uploaded = exists().where(
        _pair_scans(project_id, check_type, other),
        other.status == "succeeded",
        ~uploaded_archive_condition(kind=other.kind, metadata=other.scan_metadata),
    )
    any_scan, any_project = aliased(Scan), aliased(Project)
    has_baseline = exists().where(
        _pair_scans(project_id, check_type, any_scan),
        any_scan.status == "succeeded",
        any_project.id == any_scan.project_id,
        _baseline(any_scan, any_project),
    )
    recent_scan, recent_project = aliased(Scan), aliased(Project)
    recent_baseline = exists().where(
        _pair_scans(project_id, check_type, recent_scan),
        recent_scan.status == "succeeded",
        recent_project.id == recent_scan.project_id,
        _baseline(recent_scan, recent_project),
        func.coalesce(recent_scan.completed_at, recent_scan.created_at) >= func.now() - retire,
    )
    # The pair's latest succeeded scan, ordered as the current-state resolver
    # orders scans (services.scan_resolution), and whether it is a baseline scan.
    latest_scan, latest_project = aliased(Scan), aliased(Project)
    latest_is_baseline = (
        select(_baseline(latest_scan, latest_project))
        .where(
            _pair_scans(project_id, check_type, latest_scan),
            latest_scan.status == "succeeded",
            current_result_candidate(latest_scan),
            latest_project.id == latest_scan.project_id,
        )
        .order_by(
            latest_scan.created_at.desc(),
            latest_scan.completed_at.desc().nulls_last(),
            latest_scan.id.desc(),
        )
        .limit(1)
        .scalar_subquery()
    )
    return [
        (and_(uploaded, ~not_uploaded), "upload_only"),
        (~has_baseline, "no_baseline_scan"),
        (
            and_(~recent_baseline, ~func.coalesce(latest_is_baseline, false())),
            "stale_baseline_scan",
        ),
    ]


def refusal_basis(project_id: Any, check_type: Any) -> ColumnElement[Any]:
    """The latest finish time of the pair's succeeded scans or change of its
    project: what a recorded refusal saw, and what ends it once it moves.
    Both are written by the application, so the basis is compared with
    itself, never with the database's clock."""
    scan = aliased(Scan)
    finished = (
        select(func.max(func.coalesce(scan.completed_at, scan.created_at)))
        .where(_pair_scans(project_id, check_type, scan), scan.status == "succeeded")
        .scalar_subquery()
    )
    project = aliased(Project)
    changed = select(project.updated_at).where(project.id == project_id).scalar_subquery()
    return func.greatest(finished, changed)


def refusal_whens(project_id: Any, check_type: Any) -> list[tuple[ColumnElement[bool], str]]:
    """The recorded refusals (:data:`models.security_finding_vocab.
    SCA_VERDICT_CUTOVER_REFUSALS`) that still hold: no succeeded scan of the
    pair finished, and the project did not change, past the refusal's basis
    (:func:`refusal_basis`). Reads ``security_check_judgment_states`` as
    ``J`` joined to the pair."""
    holds = and_(
        J.sca_verdict_cutover_refusal_basis.is_not(None),
        func.coalesce(
            refusal_basis(project_id, check_type) <= J.sca_verdict_cutover_refusal_basis, false()
        ),
    )
    return [
        (and_(holds, J.sca_verdict_cutover_refusal == refusal), refusal)
        for refusal in SCA_VERDICT_CUTOVER_REFUSALS
    ]


def pair_states_select(
    *, states_enabled: bool, project_ids: Sequence[uuid.UUID] | None = None
) -> Select[Any]:
    """``(project_id, check_type, state)`` of every pair of a package gate
    (:data:`PAIR_STATES`). A pair exists once a scan of its kind succeeded
    or holds findings; an archived project's pairs are pairs too.

    One statement, for the sync and the async session alike (``--check``,
    the metric, the project API, the admin status)."""
    gate = scan_gate(Scan.kind)
    has_rows = exists().where(VF.scan_id == Scan.id)
    pairs = (
        select(Scan.project_id.label("project_id"), gate.label("check_type"))
        .where(gate.is_not(None), or_(Scan.status == "succeeded", has_rows))
        .distinct()
    )
    if project_ids is not None:
        pairs = pairs.where(Scan.project_id.in_(list(project_ids)))
    pair = pairs.subquery("package_pairs")

    unlinked_scan = aliased(Scan)
    unlinked_row = aliased(VF)
    has_unlinked = exists().where(
        _pair_scans(pair.c.project_id, pair.c.check_type, unlinked_scan),
        unlinked_row.scan_id == unlinked_scan.id,
        unlinked_row.security_finding_id.is_(None),
    )
    whens: list[tuple[Any, str]] = [(J.sca_verdict_cutover_at.is_not(None), "cut_over")]
    if not states_enabled:
        whens.append((true(), "states_disabled"))
    whens += [
        *baseline_whens(pair.c.project_id, pair.c.check_type),
        # A run already carries a portal unit: the first resolution cannot
        # know what the unit holds (2b-10c review, N6).
        (judged_run_condition(pair.c.project_id, pair.c.check_type), "unit_already_judged"),
        *refusal_whens(pair.c.project_id, pair.c.check_type),
        (has_unlinked, "unlinked_rows"),
    ]
    state = case(*whens, else_=literal("pending"))
    return (
        select(pair.c.project_id, pair.c.check_type, state.label("state"))
        .select_from(pair)
        .outerjoin(J, and_(J.project_id == pair.c.project_id, J.check_type == pair.c.check_type))
        .order_by(pair.c.project_id, pair.c.check_type)
    )


def pair_states(
    session: Session, project_ids: Sequence[uuid.UUID] | None = None
) -> list[tuple[uuid.UUID, str, str]]:
    rows = session.execute(
        pair_states_select(
            states_enabled=security_finding_states_enabled(), project_ids=project_ids
        )
    ).all()
    return [(row[0], str(row[1]), str(row[2])) for row in rows]


def count_states(rows: Iterable[Sequence[Any]]) -> dict[str, int]:
    """Pairs by state, every state present (zero included). ``rows`` are
    ``(project_id, check_type, state)``."""
    counts = dict.fromkeys(PAIR_STATES, 0)
    for row in rows:
        state = str(row[2])
        counts[state] = counts.get(state, 0) + 1
    return counts


def remaining(session: Session, project_ids: Sequence[uuid.UUID] | None = None) -> dict[str, int]:
    """What ``--check`` reports: the pairs left, by why. Empty when none is."""
    counts = count_states(pair_states(session, project_ids))
    return {state: count for state, count in counts.items() if state != "cut_over" and count}


def _finalized_select(project_ids: Sequence[uuid.UUID] | None = None) -> Select[Any]:
    statement = (
        select(J.sca_verdict_finalized_reason, func.count())
        .where(J.sca_verdict_finalized_reason.is_not(None))
        .group_by(J.sca_verdict_finalized_reason)
    )
    if project_ids is not None:
        statement = statement.where(J.project_id.in_(list(project_ids)))
    return statement


def finalized_counts(
    session: Session, project_ids: Sequence[uuid.UUID] | None = None
) -> dict[str, int]:
    """Finalized pairs by the reason they were finalized for (stage 2b-16b).
    They are ``cut_over`` in :func:`pair_states`: their verdict reads from
    the finding layer like any cut-over pair's."""
    return {str(row[0]): int(row[1]) for row in session.execute(_finalized_select(project_ids))}


async def finalized_counts_async(session: AsyncSession) -> dict[str, int]:
    """:func:`finalized_counts` for the admin status."""
    rows = (await session.execute(_finalized_select())).all()
    return {str(row[0]): int(row[1]) for row in rows}

def judged_run_condition(project_id: Any, check_type: Any) -> ColumnElement[bool]:
    """A run of the pair marked with a portal verdict unit: the pair state
    ``unit_already_judged`` (the rule the cutover's first resolution read)."""
    return exists().where(
        R.project_id == project_id,
        R.check_type == check_type,
        R.source == SELF_SCAN,
        R.tool_family == TOOL_FAMILY,
    )


#: Pairs the admin status lists by name; the total counts the rest.
DEFAULT_BRANCH_LISTED: Final = 200


async def project_pair_states(
    session: AsyncSession, project_id: uuid.UUID
) -> list[tuple[str, str]]:
    """``(check_type, state)`` of one project's pairs, for the project API."""
    rows = await session.execute(
        pair_states_select(
            states_enabled=security_finding_states_enabled(), project_ids=[project_id]
        )
    )
    return [(str(row[1]), str(row[2])) for row in rows.all()]


@dataclass(frozen=True)
class DefaultBranchNeeded:
    project_id: uuid.UUID
    project_name: str
    team_id: uuid.UUID
    check_type: str
    default_branch: str | None
    #: One of :data:`DEFAULT_BRANCH_STATES`.
    state: str = "no_baseline_scan"


async def cutover_status(
    session: AsyncSession,
) -> tuple[dict[str, int], list[DefaultBranchNeeded], int]:
    """The admin status: pairs by state, and the pairs whose default branch
    needs a look (:data:`DEFAULT_BRANCH_STATES`: none of its scans is a
    baseline scan, or its baseline scans are stale; oldest project first,
    :data:`DEFAULT_BRANCH_LISTED` at most) with their total. ``upload_only``
    pairs are not listed: no default branch makes an upload a baseline scan."""
    states = pair_states_select(states_enabled=security_finding_states_enabled()).subquery()
    counts = count_states(
        (row[0], row[1], str(row[2]))
        for row in (
            await session.execute(select(states.c.project_id, states.c.check_type, states.c.state))
        ).all()
    )
    needed = (
        select(
            Project.id,
            Project.name,
            Project.team_id,
            states.c.check_type,
            Project.default_branch,
        )
        .join(states, states.c.project_id == Project.id)
        .add_columns(states.c.state)
        .where(states.c.state.in_(DEFAULT_BRANCH_STATES))
        .order_by(Project.created_at, Project.id, states.c.check_type)
        .limit(DEFAULT_BRANCH_LISTED)
    )
    listed = [
        DefaultBranchNeeded(row[0], str(row[1]), row[2], str(row[3]), row[4], str(row[5]))
        for row in (await session.execute(needed)).all()
    ]
    return counts, listed, sum(counts.get(name, 0) for name in DEFAULT_BRANCH_STATES)
