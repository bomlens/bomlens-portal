# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``/v1/dashboard/action-queue`` — what needs a person, right now.

Why this is not a list of gate verdicts
---------------------------------------
The obvious implementation calls :func:`services.policy_gate.evaluate_gate`
once per project. That costs five to seven queries each — latest succeeded
scan, critical reachability counts, the owning team, its effective licence
policy, forbidden-licence components, EPSS — so a portfolio view would issue
hundreds of round trips to render one panel.

The two obvious fixes are both wrong. Stamping the verdict onto the scan row
and caching the aggregate share the same defect: the gate's inputs are
mutable after the scan finishes. Triage moves a finding to ``not_affected``,
and an admin edits the team's licence policy. A stored verdict would keep
reporting "blocked" after the blocking CVE was dismissed, and the invalidation
surface needed to prevent that is larger than the problem.

So this module aggregates the gate's *inputs* rather than its output — open
critical findings, forbidden-licence components, EPSS-gated findings — grouped
across every accessible project, with the same threshold applied on top.
Always live, and the number of queries does not grow with the portfolio.

One input resists grouping outright. A team licence policy can override an
allowed licence to forbidden, waive a forbidden one, or decide what an
unrecognised licence counts as, and none of that is visible in the stored
``License.category``. Policies resolve per team, so they are looked up once
per distinct team, and only scans in a policy-enabled team pay for the
per-scan evaluator at all. Re-classifying those scans is still per-scan CPU
work (the memoised evaluator in ``services.policy_gate`` runs once per scan's
distinct license expressions), but it is loaded with one batched query for
every affected scan in the request (``policy_gate.load_scan_license_rows_batch``,
``load_flagged_purls_batch`` for the malicious axis), not one query per scan.
A portfolio with many projects in one policy-enabled team used to pay a query
per project here; it now pays one query for the whole team regardless of how
many projects it has. Query *cost* still grows with the portfolio, since
these aggregates read every open finding in scope, which is why the route
stays rate limited per actor.

The cost of all this is that the blocking rule now exists in two places, which
is exactly the duplicated-vocabulary trap CLAUDE.md hardening rule #2 is
about. ``tests/integration/test_action_queue_gate_parity.py`` is what pays
for it: it runs both paths over the same rows and fails on disagreement.

That test is only worth as much as the states it reaches. Its first version
built every team without a policy, so both paths took the identical static
branch — it proved the two agree where they *cannot* differ, while a
policy-blocked project was silently missing from the panel whose job is to
list blocked builds. An independent security review found that; the matrix
now covers policy overrides, waivers, and the EPSS-only path.

Team isolation rides ``services.dashboard_service._accessible_project_ids``,
the same helper the summary endpoint uses, so there is one definition of
"projects this caller may see" rather than a second one here.

The project list's ``gate=blocked``, ``kev_due`` and ``stale`` filters
(``filter_queue_projects``) decide membership with the same functions the
buckets are counted with, so the rule does not gain a third copy. Each bucket
reports its exact count beside a preview capped at ``BUCKET_LIMIT``; the
count is what the dashboard links to the filtered list with, and
``tests/integration/test_project_list_queue_filters.py`` holds the two equal
past both the preview cap and the list's page size.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any, NamedTuple

import structlog
from sqlalchemy import ARRAY, Select, String, and_, cast, func, literal, or_, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.sql.selectable import Subquery

from core.config import gate_field_reflects_exceptions_enabled
from core.security import CurrentUser
from models import (
    ComponentApproval,
    ComponentVersion,
    License,
    LicenseFinding,
    Project,
    Scan,
    ScanComponent,
    SecurityFinding,
    Vulnerability,
    VulnerabilityFinding,
)
from models.license_policy import LicensePolicy
from models.security_finding_vocab import VERDICT_READ_CURRENT, VERDICT_READ_SCAN_PINNED
from schemas.action_queue import (
    ActionQueue,
    GateBlockedProject,
    KevSlaBucket,
    StaleProject,
)
from services.dashboard_service import (
    _accessible_project_ids,
    _among,
    _latest_succeeded_scan_ids,
)
from services.dependency_scope import not_excluded
from services.gate_checks import excepted_and_held
from services.license_policy_service import get_effective_policy
from services.malicious import malicious_catalog
from services.policy_gate import (
    _active_malicious_waivers,
    _categorize_license_rows,
    _resolve_axis_enabled,
    _resolve_epss_threshold,
    load_flagged_purls_batch,
    load_scan_license_rows_batch,
)
from services.sca_verdict import package_open_condition, verdict_select
from services.scan_resolution import current_scan_ids

logger = structlog.get_logger("action_queue.service")

# A project with no successful scan in this long is not being watched, whatever
# its last verdict said. Two weeks is long enough that a normal fortnightly
# cadence does not trip it and short enough that a forgotten project surfaces
# inside a sprint.
STALE_SCAN_DAYS = 14

# How far ahead a KEV remediation deadline counts as "imminent". CISA due dates
# are absolute, so the useful question is "is this close enough that starting
# now still leaves time", not "how long has it been open".
KEV_DUE_SOON_DAYS = 7

# Rows returned per bucket. The queue is a prompt to act, not a work list —
# past a handful of entries the user should be on the dedicated page, and an
# unbounded list would let one noisy project crowd out every other signal.
BUCKET_LIMIT = 10


def _scan_verdicts(verdicts: Select[Any], scan_ids: list[uuid.UUID]) -> Subquery:
    """Every finding of ``scan_ids`` with its verdict, and the columns the
    queue groups and joins by.

    ``verdicts`` is the accessor's statement (``sca_verdict.verdict_select``)
    in the read mode the caller names. The queue builds on it instead of
    joining the accessor's view to ``vulnerability_findings``, so a portfolio
    read passes over the findings once: over 200 scans of 1,000 findings each
    the view join took about twice as long (unit 2b-05a measurement).
    """
    return (
        verdicts.add_columns(
            VulnerabilityFinding.vulnerability_id.label("vulnerability_id"),
            Scan.project_id.label("project_id"),
        )
        .where(VulnerabilityFinding.scan_id.in_(scan_ids))
        .subquery("queue_verdicts")
    )


def _judged_verdicts() -> Select[Any]:
    """The pinned verdicts of the findings the build gate judges."""
    return verdict_select(VERDICT_READ_SCAN_PINNED).where(
        *not_excluded(VulnerabilityFinding.scan_id, VulnerabilityFinding.component_version_id)
    )


async def _gate_input_counts(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
    project_ids: list[uuid.UUID],
) -> tuple[dict[uuid.UUID, int], dict[uuid.UUID, int]]:
    """Open critical findings and forbidden-licence components, per scan.

    Two grouped queries for the whole portfolio, mirroring what
    ``policy_gate`` computes per project. "Open" is the verdict accessor's
    (``services.sca_verdict``), read ``scan_pinned`` as the build gate reads
    it: this bucket lists the builds the gate blocks, and the gate answers for
    one scan, so a finding the default branch resolved automatically still
    blocks the branch scan that has it. The accessor's open set is the
    complement of the gate's ``_CLOSED_FINDING_STATUSES``
    (``tests/unit/test_sca_verdict_contract.py``), so what counts as closed
    cannot change on one side only.

    With ``GATE_FIELD_REFLECTS_EXCEPTIONS`` on, a critical finding an approved
    exception released is not counted, by the gate's own condition
    (:func:`_not_released`), so the panel does not keep listing a build the
    gate result says passes.
    """
    if not scan_ids:
        return {}, {}

    verdict = _scan_verdicts(_judged_verdicts(), scan_ids)

    # Severity lives on the vulnerability, not the finding — the same join
    # `policy_gate._verdict_counts` makes. Reading a `severity`
    # column off the finding would silently count nothing.
    critical_stmt = (
        select(verdict.c.scan_id, func.count())
        .select_from(verdict)
        .join(Vulnerability, Vulnerability.id == verdict.c.vulnerability_id)
        .where(cast(Vulnerability.severity, String) == "critical")
        .where(package_open_condition(verdict))
        .group_by(verdict.c.scan_id)
    )
    if gate_field_reflects_exceptions_enabled():
        critical_stmt = await _not_released(
            session, critical_stmt, verdict, project_ids=project_ids
        )
    critical = {
        row[0]: int(row[1]) for row in (await session.execute(critical_stmt)).all()
    }

    # Distinct component versions, not licence-finding rows: one component
    # carrying two forbidden licences is one blocked component, which is what
    # the gate counts.
    forbidden_stmt = (
        select(
            LicenseFinding.scan_id,
            func.count(func.distinct(LicenseFinding.component_version_id)),
        )
        .join(License, License.id == LicenseFinding.license_id)
        .where(LicenseFinding.scan_id.in_(scan_ids))
        .where(cast(License.category, String) == "forbidden")
        .where(*not_excluded(LicenseFinding.scan_id, LicenseFinding.component_version_id))
        .group_by(LicenseFinding.scan_id)
    )
    forbidden = {
        row[0]: int(row[1]) for row in (await session.execute(forbidden_stmt)).all()
    }

    return critical, forbidden


async def _not_released(
    session: AsyncSession,
    stmt: Select[Any],
    verdict: Subquery,
    *,
    project_ids: list[uuid.UUID],
) -> Select[Any]:
    """``stmt`` over ``verdict`` and its vulnerability, without the findings
    the gate leaves out because of an exception.

    The condition is ``gate_checks.excepted_and_held``, the one the gate
    result reads: a finding EPSS or KEV still blocks on stays, and a
    ``path_pattern`` exception releases only on the project's current scan,
    which the statement before this one looks up for every project at once.
    """
    identity = aliased(SecurityFinding, name="queue_identity")
    epss_threshold = _resolve_epss_threshold()
    kev = _resolve_axis_enabled("GATE_KEV_ENABLED")
    today = datetime.now(tz=UTC).date()

    def released(*, path_patterns: bool) -> ColumnElement[bool]:
        excepted, held = excepted_and_held(
            identity,
            epss_threshold=epss_threshold,
            kev=kev,
            path_patterns=path_patterns,
            today=today,
        )
        return and_(excepted, ~held)

    # One array, not one parameter per project.
    current = literal(
        list(await current_scan_ids(session, project_ids)), ARRAY(PG_UUID(as_uuid=True))
    )
    return stmt.outerjoin(identity, identity.id == verdict.c.security_finding_id).where(
        ~or_(
            released(path_patterns=False),
            and_(verdict.c.scan_id == func.any(current), released(path_patterns=True)),
        )
    )


async def _malicious_counts(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
) -> dict[uuid.UUID, int]:
    """Components each scan carries that the malicious snapshot flags.

    A project can be blocked by this term alone — the gate fails on any
    non-empty reason clause, and this is one of five. Omitting it here would
    drop exactly those builds from the panel whose whole purpose is listing
    blocked builds, and the most urgent ones at that: a malicious package is
    an attack in the build, not a defect to schedule.

    Raw tally: waivers are subtracted afterwards by
    ``_malicious_counts_under_policy``, which reuses the gate's own resolver
    rather than restating the rule here.
    """
    if not scan_ids:
        return {}

    stmt = (
        select(
            ScanComponent.scan_id,
            func.count(func.distinct(ScanComponent.component_version_id)),
        )
        .select_from(ScanComponent)
        .join(
            ComponentVersion,
            ComponentVersion.id == ScanComponent.component_version_id,
        )
        .where(ScanComponent.scan_id.in_(scan_ids))
        .where(ComponentVersion.malicious_state == "flagged")
        .group_by(ScanComponent.scan_id)
    )
    return {sid: int(count) for sid, count in (await session.execute(stmt)).all()}


async def _epss_counts(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
) -> dict[uuid.UUID, int]:
    """Open findings whose CVE scores at or above the EPSS gate threshold.

    A project can be blocked by this term alone — `evaluate_gate` fails on any
    non-empty reason clause, and the EPSS clause is one of three. Leaving it
    out meant an operator who had configured `GATE_EPSS_THRESHOLD` got a panel
    that omitted exactly the builds their own configuration was failing.

    When the threshold is unset the gate condition is disabled, so this costs
    nothing: no query is issued at all.
    """
    threshold = _resolve_epss_threshold()
    if threshold is None or not scan_ids:
        return {}

    # Read as the gate reads it, for the reason ``_gate_input_counts`` gives.
    verdict = _scan_verdicts(_judged_verdicts(), scan_ids)
    stmt = (
        select(verdict.c.scan_id, func.count())
        .select_from(verdict)
        .join(Vulnerability, Vulnerability.id == verdict.c.vulnerability_id)
        .where(Vulnerability.epss_score >= threshold)
        .where(package_open_condition(verdict))
        .group_by(verdict.c.scan_id)
    )
    return {row[0]: int(row[1]) for row in (await session.execute(stmt)).all()}


async def _forbidden_counts_under_policy(
    session: AsyncSession,
    *,
    scan_by_project: dict[uuid.UUID, uuid.UUID],
    static_counts: dict[uuid.UUID, int],
) -> dict[uuid.UUID, int]:
    """Re-count forbidden components for teams that run a licence policy.

    The catalogue category a licence was stored with is not the last word. A
    team policy can override an allowed licence to forbidden, waive a
    forbidden one, or decide what an unrecognised licence counts as — and
    `evaluate_gate` honours all three. A grouped read of `License.category`
    honours none of them, so on a policy-enabled team the two answers diverge
    in both directions: a build the gate blocks goes missing from the panel
    whose job is to list blocked builds, and a waived project keeps being
    listed until people stop reading the panel.

    Policies resolve per team, not per project, so the lookup is bounded by
    team count. Only scans in a team that actually has an enabled policy pay
    for the dynamic re-classification; everything else keeps the grouped
    result it already has, which is the common case.

    The re-classification itself no longer costs a query per scan. Every scan
    that needs it is collected first, then loaded in ONE query
    (``policy_gate.load_scan_license_rows_batch``) regardless of how many
    projects the policy-enabled team has, replacing the query-per-project
    loop that used to make the panel's cost track the portfolio's project
    count, not its team count.
    """
    if not scan_by_project:
        return static_counts

    team_rows = (
        await session.execute(
            select(Project.id, Project.team_id).where(
                Project.id.in_(list(scan_by_project))
            )
        )
    ).all()

    policies: dict[uuid.UUID, LicensePolicy | None] = {}
    counts = dict(static_counts)

    # Scans whose owning team runs an enabled policy: the only ones that need
    # the dynamic recount. Collected first so the row load below is one query
    # for the whole batch.
    scan_policy: dict[uuid.UUID, LicensePolicy] = {}
    for project_id, team_id in team_rows:
        if team_id is None:
            continue
        if team_id not in policies:
            policies[team_id] = await get_effective_policy(session, team_id=team_id)
        policy = policies[team_id]
        if policy is None:
            continue
        scan_policy[scan_by_project[project_id]] = policy

    if not scan_policy:
        return counts

    rows_by_scan = await load_scan_license_rows_batch(session, list(scan_policy))
    for scan_id, policy in scan_policy.items():
        verdicts = _categorize_license_rows(rows_by_scan.get(scan_id, []), policy)
        counts[scan_id] = sum(1 for v in verdicts.values() if v.category == "forbidden")

    return counts


async def _malicious_counts_under_policy(
    session: AsyncSession,
    *,
    scan_by_project: dict[uuid.UUID, uuid.UUID],
    raw_counts: dict[uuid.UUID, int],
) -> dict[uuid.UUID, int]:
    """Subtract active waivers so the panel agrees with the gate.

    A waived component does not block, so listing its project under "blocked
    builds" is the failure this module's docstring already describes for the
    licence axis: the panel keeps naming a project until people stop reading
    the panel.

    No waiver rule is duplicated here — the resolution is
    ``policy_gate._active_malicious_waivers``, reused. Only teams that run a
    policy pay for the extra lookup, and a team with no malicious waivers
    exits after one dict miss.

    The purl lookup that follows a waiver hit is one query for every affected
    scan (``policy_gate.load_flagged_purls_batch``), not one query per scan:
    the same batching :func:`_forbidden_counts_under_policy` applies to the
    licence axis, for the same reason. A policy-enabled team's cost here used
    to track its project count.
    """
    if not raw_counts or not scan_by_project:
        return raw_counts

    now = datetime.now(tz=UTC)
    team_rows = (
        await session.execute(
            select(Project.id, Project.team_id).where(
                Project.id.in_(list(scan_by_project))
            )
        )
    ).all()

    policies: dict[uuid.UUID, LicensePolicy | None] = {}
    counts = dict(raw_counts)

    # Scans that (a) belong to a policy-bearing team and (b) have a nonzero
    # raw malicious count (a scan with nothing flagged has nothing to waive).
    # Collected first so the purl lookup below is one query for the batch.
    scan_waived: dict[uuid.UUID, frozenset[str]] = {}
    for project_id, team_id in team_rows:
        scan_id = scan_by_project.get(project_id)
        if scan_id is None or not counts.get(scan_id):
            continue
        if team_id is None:
            continue
        if team_id not in policies:
            policies[team_id] = await get_effective_policy(session, team_id=team_id)
        waived = _active_malicious_waivers(policies[team_id], now)
        if not waived:
            continue
        scan_waived[scan_id] = waived

    if not scan_waived:
        return counts

    purls_by_scan = await load_flagged_purls_batch(session, list(scan_waived))
    for scan_id, waived in scan_waived.items():
        purls = purls_by_scan.get(scan_id, [])
        counts[scan_id] = sum(
            1 for purl in purls if malicious_catalog.base_purl(purl) not in waived
        )

    return counts


async def _gate_verdicts(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
) -> dict[uuid.UUID, tuple[uuid.UUID, int, int, int, int]]:
    """The build gate's verdict for each scan, as the blocked ones only.

    Returns ``project_id -> (scan_id, critical, forbidden, epss, malicious)``
    for every scan that trips the gate. This is the ONE place the blocking
    rule is applied outside ``services.policy_gate``: the dashboard bucket and
    the project list's ``gate=blocked`` filter both read it, so the number on
    the dashboard and the rows its link opens cannot disagree.
    """
    if not scan_ids:
        return {}

    scan_by_project = {
        project_id: scan_id
        for scan_id, project_id in (
            await session.execute(
                select(Scan.id, Scan.project_id).where(Scan.id.in_(scan_ids))
            )
        ).all()
    }
    critical, forbidden = await _gate_input_counts(
        session, scan_ids=scan_ids, project_ids=list(scan_by_project)
    )
    forbidden = await _forbidden_counts_under_policy(
        session, scan_by_project=scan_by_project, static_counts=forbidden
    )

    epss = await _epss_counts(session, scan_ids=scan_ids)
    malicious = await _malicious_counts(session, scan_ids=scan_ids)
    malicious = await _malicious_counts_under_policy(
        session, scan_by_project=scan_by_project, raw_counts=malicious
    )

    verdicts: dict[uuid.UUID, tuple[uuid.UUID, int, int, int, int]] = {}
    for project_id, sid in scan_by_project.items():
        counts = (
            critical.get(sid, 0),
            forbidden.get(sid, 0),
            epss.get(sid, 0),
            malicious.get(sid, 0),
        )
        if any(counts):
            verdicts[project_id] = (sid, *counts)
    return verdicts


async def _gate_blocked(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
    scan_ids: list[uuid.UUID],
) -> list[GateBlockedProject]:
    """Every project whose latest succeeded scan trips the build gate, worst first.

    Uncapped: the caller decides how many rows to show, and the length of this
    list is the exact count the dashboard reports.
    """
    verdicts = await _gate_verdicts(session, scan_ids=scan_ids)
    if not verdicts:
        return []

    name_rows = (
        await session.execute(
            select(Project.id, Project.name)
            .where(Project.id.in_(list(verdicts)))
            # Redundant today (the scan ids descend from a scoped query), but
            # it keeps the isolation inside the statement that reads the rows,
            # rather than two calls away where a later edit could widen the id
            # list without noticing.
            .where(_among(Project.id, project_ids))
        )
    ).all()
    names: dict[uuid.UUID, str] = {pid: name for pid, name in name_rows}

    blocked = [
        GateBlockedProject(
            project_id=project_id,
            project_name=names[project_id],
            scan_id=scan_id,
            critical_cve_count=critical,
            forbidden_license_count=forbidden,
            epss_gate_count=epss,
            malicious_component_count=malicious,
        )
        for project_id, (scan_id, critical, forbidden, epss, malicious) in verdicts.items()
        if project_id in names
    ]
    # Worst first, then by name. The name is not cosmetic: without a
    # tie-break, two projects with equal totals swap places between calls and
    # the one dropped at the BUCKET_LIMIT boundary changes at random.
    blocked.sort(
        key=lambda b: (
            -(
                b.critical_cve_count
                + b.forbidden_license_count
                + b.epss_gate_count
                + b.malicious_component_count
            ),
            b.project_name,
            str(b.project_id),
        )
    )
    return blocked


async def _blocked_for_projects(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
) -> list[GateBlockedProject]:
    """Resolve the latest succeeded scans, then evaluate the gate bucket.

    The request path threads scan ids through so the resolution happens once.
    Callers that hold only project ids — the parity tests, chiefly — get this
    wrapper rather than reaching for the private pair, so a change to how
    scans are resolved cannot make the tests and the endpoint disagree about
    which scan they are talking about.
    """
    scan_ids = await _latest_succeeded_scan_ids(session, project_ids=project_ids)
    return await _gate_blocked(session, project_ids=project_ids, scan_ids=scan_ids)


class KevFindingCounts(NamedTuple):
    """Open KEV findings by deadline, for one scan set (the project band)."""

    overdue: int
    due_soon: int


def _open_kev_findings(
    scan_ids: list[uuid.UUID], *, today: date
) -> tuple[Select[Any], Subquery]:
    """The open KEV findings that count as due: past, or within the window.

    One definition for both readers below, so "a KEV finding the queue counts"
    and "a KEV finding that puts a project on the ``kev_due`` list" cannot
    drift apart. The caller adds its own columns, from the statement or from
    the findings subquery returned beside it.

    A deadline is work owed now, so "open" is the verdict accessor's
    ``current`` reading: a finding the default branch resolved is not due.
    """
    # `kev` / `kev_due_date` live on the vulnerability, alongside `severity` —
    # the finding row carries triage state, not the CVE's own attributes.
    verdict = _scan_verdicts(verdict_select(VERDICT_READ_CURRENT), scan_ids)
    stmt = (
        select()
        .select_from(verdict)
        .join(Vulnerability, Vulnerability.id == verdict.c.vulnerability_id)
        .where(*open_kev_due_predicates(today=today, open_finding=package_open_condition(verdict)))
    )
    return stmt, verdict


def open_kev_due_predicates(
    *, today: date, open_finding: ColumnElement[bool]
) -> tuple[Any, ...]:
    """What makes a finding an open KEV finding that counts as due.

    Over ``vulnerability_findings`` joined to ``vulnerabilities``. Shared with
    the project findings list's ``kev_due`` filter, so the count on a
    project's Overview tab opens exactly the rows it counts. ``open_finding``
    is the caller's "this finding is open": the accessor's open condition
    here; the findings list passes its own until it reads through the
    accessor (unit 2b-08a), and the two agree on every pair not cut over.
    """
    return (
        Vulnerability.kev.is_(True),
        Vulnerability.kev_due_date.is_not(None),
        Vulnerability.kev_due_date <= today + timedelta(days=KEV_DUE_SOON_DAYS),
        open_finding,
    )


async def _kev_sla(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
    today: date,
) -> KevFindingCounts:
    """Open KEV findings past, or close to, their CISA remediation date.

    Finding counts, for one project's band (``project_governance_service``).
    The portfolio queue counts projects instead (:func:`_kev_due_projects`),
    because its number links to a project list.

    Counted over the latest succeeded scan per project so a superseded scan's
    findings do not double-count, and restricted to open statuses because a
    dismissed finding is not work.
    """
    if not scan_ids:
        return KevFindingCounts(overdue=0, due_soon=0)

    overdue_case = func.count().filter(Vulnerability.kev_due_date < today)
    stmt, _ = _open_kev_findings(scan_ids, today=today)
    row = (await session.execute(stmt.add_columns(overdue_case, func.count()))).one()
    overdue = int(row[0])
    return KevFindingCounts(overdue=overdue, due_soon=int(row[1]) - overdue)


async def _kev_due_projects(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
    today: date,
) -> dict[uuid.UUID, date]:
    """Projects with an open KEV finding due by the end of the window.

    Maps each such project to its earliest due date, so the caller can tell
    an overdue project (earliest date before ``today``) from one only due
    soon. One grouped query over the latest succeeded scans.
    """
    if not scan_ids:
        return {}
    open_kev, verdict = _open_kev_findings(scan_ids, today=today)
    stmt = open_kev.add_columns(
        verdict.c.project_id, func.min(Vulnerability.kev_due_date)
    ).group_by(verdict.c.project_id)
    return {
        project_id: earliest
        for project_id, earliest in (await session.execute(stmt)).all()
    }


def _kev_bucket(due: dict[uuid.UUID, date], *, today: date) -> KevSlaBucket:
    overdue = sum(1 for earliest in due.values() if earliest < today)
    return KevSlaBucket(
        project_count=len(due),
        overdue=overdue,
        due_soon=len(due) - overdue,
    )


def _stale_where(project_ids: list[uuid.UUID], *, now: datetime) -> tuple[Any, Any]:
    """``(last success subquery, predicate)`` for "no successful scan lately".

    Shared by the queue's stale bucket and the project list's ``stale``
    filter. A project that has never succeeded counts as stale from its
    creation, not from never: otherwise a project registered and then
    forgotten stays invisible precisely because nothing ever ran on it.
    """
    cutoff = now - timedelta(days=STALE_SCAN_DAYS)
    last_success = (
        select(
            Scan.project_id.label("project_id"),
            func.max(Scan.created_at).label("last_at"),
        )
        .where(_among(Scan.project_id, project_ids))
        .where(cast(Scan.status, String) == "succeeded")
        .group_by(Scan.project_id)
        .subquery()
    )
    predicate = (
        (last_success.c.last_at.is_(None) & (Project.created_at < cutoff))
        | (last_success.c.last_at < cutoff)
    )
    return last_success, predicate


async def _stale_projects(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
    now: datetime,
    limit: int | None = BUCKET_LIMIT,
) -> tuple[list[StaleProject], int]:
    """Projects with no successful scan inside ``STALE_SCAN_DAYS``.

    Returns the first ``limit`` rows, oldest first, and the exact number of
    stale projects. The count rides the same statement as a window over the
    whole match (evaluated before ``LIMIT``), so it costs no extra query.
    """
    if not project_ids:
        return [], 0

    last_success, predicate = _stale_where(project_ids, now=now)
    stmt = (
        select(
            Project.id,
            Project.name,
            last_success.c.last_at,
            func.count().over().label("total"),
        )
        .outerjoin(last_success, last_success.c.project_id == Project.id)
        .where(_among(Project.id, project_ids))
        .where(predicate)
        .order_by(last_success.c.last_at.asc().nullsfirst(), Project.name, Project.id)
    )
    if limit is not None:
        stmt = stmt.limit(limit)
    rows = (await session.execute(stmt)).all()

    stale = [
        StaleProject(
            project_id=project_id,
            project_name=name,
            last_succeeded_at=last_at,
        )
        for project_id, name, last_at, _total in rows
    ]
    return stale, int(rows[0][3]) if rows else 0


async def _pending_approvals(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
) -> int:
    if not project_ids:
        return 0
    stmt = (
        select(func.count())
        .select_from(ComponentApproval)
        .where(ComponentApproval.project_id.in_(project_ids))
        .where(cast(ComponentApproval.status, String).in_(("pending", "under_review")))
    )
    return int((await session.execute(stmt)).scalar_one())


async def filter_queue_projects(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
    gate_blocked: bool = False,
    kev_due: bool = False,
    stale: bool = False,
    now: datetime | None = None,
) -> list[uuid.UUID]:
    """The subset of ``project_ids`` in every requested queue bucket.

    What ``GET /v1/projects?gate=blocked|kev_due=1|stale=1`` filters with.
    Each bucket is decided by the same function the action queue counts it
    with, over the ids the list has already scoped, so a dashboard number
    and the rows its link opens are the same set by construction (and
    ``tests/integration/test_project_list_queue_filters.py`` holds them to
    it). The caller owns scoping: this only ever narrows what it is given.
    """
    moment = now or datetime.now(tz=UTC)
    kept = list(project_ids)
    if not kept or not (gate_blocked or kev_due or stale):
        return kept

    if gate_blocked or kev_due:
        scan_ids = await _latest_succeeded_scan_ids(session, project_ids=kept)
        if gate_blocked:
            verdicts = await _gate_verdicts(session, scan_ids=scan_ids)
            kept = [pid for pid in kept if pid in verdicts]
        if kev_due and kept:
            due = await _kev_due_projects(
                session, scan_ids=scan_ids, today=moment.date()
            )
            kept = [pid for pid in kept if pid in due]

    if stale and kept:
        last_success, predicate = _stale_where(kept, now=moment)
        matched = set(
            (
                await session.execute(
                    select(Project.id)
                    .outerjoin(last_success, last_success.c.project_id == Project.id)
                    .where(_among(Project.id, kept))
                    .where(predicate)
                )
            ).scalars()
        )
        kept = [pid for pid in kept if pid in matched]
    return kept


async def get_action_queue(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    now: datetime | None = None,
) -> ActionQueue:
    """Everything waiting on a person, scoped to the caller's projects.

    ``now`` is injectable so tests can pin the clock rather than seed data
    relative to wall time — a date-boundary bug that only appears near
    midnight is not something to discover in production.

    Every bucket carries its exact count next to a preview capped at
    ``BUCKET_LIMIT``: the count is what the dashboard shows and what its link
    opens, the preview is only the first rows.
    """
    moment = now or datetime.now(tz=UTC)
    project_ids = await _accessible_project_ids(session, actor=actor)
    # Resolved once and threaded through. Both the gate and the KEV bucket
    # read the latest succeeded scan per project, and each computing it
    # separately meant the same DISTINCT ON over the whole portfolio ran
    # twice per request for nothing.
    scan_ids = await _latest_succeeded_scan_ids(session, project_ids=project_ids)

    blocked = await _gate_blocked(session, project_ids=project_ids, scan_ids=scan_ids)
    stale, stale_count = await _stale_projects(
        session, project_ids=project_ids, now=moment
    )
    kev_due = await _kev_due_projects(session, scan_ids=scan_ids, today=moment.date())

    queue = ActionQueue(
        pending_approvals=await _pending_approvals(session, project_ids=project_ids),
        kev_sla=_kev_bucket(kev_due, today=moment.date()),
        gate_blocked=blocked[:BUCKET_LIMIT],
        gate_blocked_count=len(blocked),
        stale_projects=stale,
        stale_project_count=stale_count,
    )
    logger.info(
        "action_queue.built",
        project_count=len(project_ids),
        pending_approvals=queue.pending_approvals,
        gate_blocked=queue.gate_blocked_count,
        kev_due=queue.kev_sla.project_count,
        stale=queue.stale_project_count,
    )
    return queue


__all__ = [
    "BUCKET_LIMIT",
    "KEV_DUE_SOON_DAYS",
    "STALE_SCAN_DAYS",
    "filter_queue_projects",
    "get_action_queue",
    "open_kev_due_predicates",
]
