# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Release-diff service — feature #28 Phase 2 (compare two release snapshots).

Powers ``GET /v1/projects/{id}/diff?base=<scan_id>&target=<scan_id>``: given two
*succeeded* scans of the SAME project, compute the change in SCA posture between
them. Each succeeded scan is an immutable snapshot (``scan_components`` /
``vulnerability_findings`` / ``license_findings`` keyed by ``scan_id``), so a diff
is a pure set comparison over two scan ids — no mutation, no migration.

Both anchors are validated through ``services.scan_resolution.resolve_snapshot_scan_id``
(belongs to THIS project AND ``status='succeeded'``); an invalid / cross-project /
non-succeeded id raises :class:`SnapshotScanNotFound` → existence-hide 404 at the
router. ``base == target`` is allowed and yields an all-empty diff with equal
summaries.

What is computed (and why it can't drift from the rest of the app)
------------------------------------------------------------------
* **summary** — risk_score / severity component-counts / build-gate verdict /
  component_count for EACH side, reusing the SAME per-scan aggregation helpers
  the Releases table (``services.release_snapshot_service``) and the Overview tab
  use. We call the release-snapshot service's private aggregators directly so the
  diff summary is byte-for-byte the same numbers the Releases row shows.

* **components** — identity is the ``component`` *package* (``components.id`` /
  purl-without-version). A scan can carry several component_versions of one
  package (versions, or purl qualifiers such as a Maven classifier), so each
  side is a SET of them per package and those on both sides are left out. What
  remains is paired into *changed* (base_version → target_version) when exactly
  one is left on each side for the same qualifiers, or exactly one is left on
  each side overall; the rest is *added* and *removed*. The set algebra runs in
  Python.

* **vulnerabilities** — keyed by ``(vulnerability_id, component_version_id)``
  over the OPEN finding set: a finding whose status is ``not_affected`` /
  ``false_positive`` / ``suppressed`` / ``fixed`` (resolved/suppressed, incl.
  via VEX) counts as NOT open. introduced = open-in-target minus open-in-base;
  resolved = the converse. One query per side returns the open keys + severity
  + names; the diff is a set difference over the keys. The portfolio-wide
  version of this same question lives in ``services.dashboard_trends_service``,
  which imports the closed-status tuple from here and is held to these numbers
  by ``tests/integration/test_dashboard_trends_parity.py``.

* **licenses** — per-category component counts for base and target (reusing the
  release-snapshot license-distribution aggregator), surfaced as base/target
  pairs so the UI can render the delta.

Defensive cap
-------------
Component / vulnerability change-set lists are typically small, but a pathological
scan pair could in principle produce thousands of entries. Each enumerated list is
capped at :data:`_MAX_LIST` items and ``truncated`` is set when any cap bites. The
SUMMARY counts are always exact (they come from the grouped aggregations, not the
enumerated lists).

Authorization
-------------
Mirrors ``services.release_snapshot_service.list_release_snapshots`` /
``services.project_detail_service.get_project_overview``: load the project, then
``assert_team_access`` (super_admin bypasses; non-member → ``ProjectForbidden``
403; missing project → ``ProjectNotFound`` 404). The router translates both to
RFC 7807. No auth happens in the aggregation helpers — the caller team-scopes the
project first.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy import String, cast, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import assert_team_access
from core.security import CurrentUser
from models import (
    Component,
    ComponentVersion,
    Project,
    Scan,
    ScanComponent,
    Vulnerability,
    VulnerabilityFinding,
)
from models.security_finding_vocab import VERDICT_READ_SCAN_PINNED
from services.project_service import ProjectForbidden, ProjectNotFound
from services.release_snapshot_service import (
    _component_count_by_scan,
    _compute_risk_score,
    _license_distribution_by_scan,
    _release_label,
    _severity_distribution_by_scan,
)
from services.sca_verdict import verdict_view
from services.scan_resolution import resolve_snapshot_scan_id
from services.stated_gate import stated_verdict, verdict_snapshot

log = structlog.get_logger("project_diff.service")

# The four risk-bearing severity buckets surfaced on the diff summary (info /
# none are not actionable). Matches schemas.project_diff.DiffSeverityDelta and
# release_snapshot_service._SUMMARY_BUCKETS.
_SUMMARY_BUCKETS = ("critical", "high", "medium", "low")

# Map the internal license_category ENUM values to the diff response keys. The
# response uses "prohibited"/"permissive" (product vocabulary) while the DB ENUM
# uses "forbidden"/"allowed"; "conditional"/"unknown" line up directly.
_LICENSE_CATEGORY_TO_RESPONSE = {
    "forbidden": "prohibited",
    "conditional": "conditional",
    "allowed": "permissive",
    "unknown": "unknown",
}
_RESPONSE_LICENSE_KEYS = ("prohibited", "conditional", "permissive", "unknown")

# Finding statuses that mean a finding is NOT open for diff purposes: resolved or
# suppressed (incl. via VEX — ``suppressed`` maps to OpenVEX ``not_affected``).
# Broader than policy_gate._CLOSED_FINDING_STATUSES (which keeps ``suppressed``
# blocking for release gating) BECAUSE the diff answers "did the user's perceived
# exposure change?": a suppressed CVE is not exposure the user is still tracking
# as open in the vuln list, so flipping it to/from suppressed should read as
# resolved/introduced — exactly the task's "suppressed/resolved via VEX → not
# open" rule. Kept for stage 2b (unit 2b-05b decision): the diff applies it to
# the verdict accessor's status, so a pair not cut over answers as before.
_CLOSED_FINDING_STATUSES: tuple[str, ...] = (
    "not_affected",
    "false_positive",
    "suppressed",
    "fixed",
)

# Defensive per-list cap. Component / vuln change-sets are normally tens–hundreds;
# this only bites on a pathological scan pair. Summary counts stay exact.
_MAX_LIST = 1000


class _ComponentRow:
    """One ``(package, version)`` observed in a scan — the unit of the component diff."""

    __slots__ = (
        "component_id",
        "name",
        "namespace",
        "purl_no_version",
        "version",
        "purl_with_version",
        "cv_id",
    )

    def __init__(
        self,
        *,
        component_id: uuid.UUID,
        name: str,
        namespace: str | None,
        purl_no_version: str,
        version: str,
        purl_with_version: str,
        cv_id: uuid.UUID,
    ) -> None:
        self.component_id = component_id
        self.name = name
        self.namespace = namespace
        self.purl_no_version = purl_no_version
        self.version = version
        self.purl_with_version = purl_with_version
        self.cv_id = cv_id


async def _components_by_package(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
) -> dict[uuid.UUID, dict[uuid.UUID, _ComponentRow]]:
    """``{component_id: {component_version_id: _ComponentRow}}`` for one scan.

    The outer key is the PACKAGE, which lets a version bump register as
    *changed*. The inner map keeps every version the scan carries, so the
    result does not depend on the order the database returns rows in.

    One indexed query (``scan_components`` PK / ``ix`` cover the join). Reuses the
    same scan_components → component_version → component join the components-list
    service uses.
    """
    stmt = (
        select(
            Component.id.label("component_id"),
            Component.name.label("name"),
            Component.namespace.label("namespace"),
            Component.purl.label("purl_no_version"),
            ComponentVersion.id.label("cv_id"),
            ComponentVersion.version.label("version"),
            ComponentVersion.purl_with_version.label("purl_with_version"),
        )
        .select_from(ScanComponent)
        .join(
            ComponentVersion,
            ComponentVersion.id == ScanComponent.component_version_id,
        )
        .join(Component, Component.id == ComponentVersion.component_id)
        .where(ScanComponent.scan_id == scan_id)
    )
    result = await session.execute(stmt)
    rows: dict[uuid.UUID, dict[uuid.UUID, _ComponentRow]] = {}
    for r in result.all():
        rows.setdefault(r.component_id, {})[r.cv_id] = _ComponentRow(
            component_id=r.component_id,
            name=r.name,
            namespace=r.namespace,
            purl_no_version=r.purl_no_version,
            version=r.version,
            purl_with_version=r.purl_with_version,
            cv_id=r.cv_id,
        )
    return rows


def _qualifiers(row: _ComponentRow) -> str:
    """The purl's ``?qualifiers`` and ``#subpath``: which artefact of a version."""
    purl = row.purl_with_version
    cuts = [i for i in (purl.find("?"), purl.find("#")) if i >= 0]
    return purl[min(cuts) :] if cuts else ""


def _pair_changes(
    gone: list[_ComponentRow], new: list[_ComponentRow]
) -> tuple[list[tuple[_ComponentRow, _ComponentRow]], list[_ComponentRow], list[_ComponentRow]]:
    """``(changed, added, removed)`` among one package's unmatched rows.

    Rows with the same qualifiers pair first, so a plain jar and a native jar
    that are both bumped read as two changes. Whatever is left pairs only if it
    is one row on each side.
    """
    by_qualifiers: dict[str, tuple[list[_ComponentRow], list[_ComponentRow]]] = {}
    for side, rows in enumerate((gone, new)):
        for row in rows:
            by_qualifiers.setdefault(_qualifiers(row), ([], []))[side].append(row)
    changed = [
        (old[0], replacement[0])
        for old, replacement in by_qualifiers.values()
        if len(old) == 1 and len(replacement) == 1
    ]
    paired_old = {pair[0].cv_id for pair in changed}
    paired_new = {pair[1].cv_id for pair in changed}
    removed = [r for r in gone if r.cv_id not in paired_old]
    added = [r for r in new if r.cv_id not in paired_new]
    if len(removed) == 1 and len(added) == 1:
        changed.append((removed.pop(), added.pop()))
    return changed, added, removed


def _diff_components(
    base: dict[uuid.UUID, dict[uuid.UUID, _ComponentRow]],
    target: dict[uuid.UUID, dict[uuid.UUID, _ComponentRow]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Return ``(added, removed, changed, truncated)`` for the package sets.

    Per package, the component_versions present on both sides are unchanged and
    the others are sorted out by :func:`_pair_changes`.
    Deterministic order (by name then purl) so the response is stable across runs.
    """
    added_rows: list[_ComponentRow] = []
    removed_rows: list[_ComponentRow] = []
    changed_rows: list[tuple[_ComponentRow, _ComponentRow]] = []
    for component_id in base.keys() | target.keys():
        before = base.get(component_id, {})
        after = target.get(component_id, {})
        gone = [before[cv_id] for cv_id in before.keys() - after.keys()]
        new = [after[cv_id] for cv_id in after.keys() - before.keys()]
        paired, unpaired_new, unpaired_old = _pair_changes(gone, new)
        changed_rows.extend(paired)
        added_rows.extend(unpaired_new)
        removed_rows.extend(unpaired_old)

    added_rows.sort(key=lambda r: (r.name, r.purl_with_version))
    removed_rows.sort(key=lambda r: (r.name, r.purl_with_version))
    changed_rows.sort(
        key=lambda pair: (
            pair[0].name,
            pair[0].purl_no_version,
            pair[0].purl_with_version,
            pair[1].purl_with_version,
        )
    )

    truncated = (
        len(added_rows) > _MAX_LIST
        or len(removed_rows) > _MAX_LIST
        or len(changed_rows) > _MAX_LIST
    )

    added = [
        {
            "name": r.name,
            "namespace": r.namespace,
            "purl": r.purl_with_version,
            "version": r.version,
        }
        for r in added_rows[:_MAX_LIST]
    ]
    removed = [
        {
            "name": r.name,
            "namespace": r.namespace,
            "purl": r.purl_with_version,
            "version": r.version,
        }
        for r in removed_rows[:_MAX_LIST]
    ]
    changed = [
        {
            "name": b.name,
            "namespace": b.namespace,
            "purl": b.purl_no_version,
            "base_version": b.version,
            "target_version": t.version,
        }
        for b, t in changed_rows[:_MAX_LIST]
    ]
    return added, removed, changed, truncated


async def _open_findings_by_key(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
) -> dict[tuple[uuid.UUID, uuid.UUID], dict[str, Any]]:
    """``{(vulnerability_id, component_version_id): finding info}`` for OPEN findings.

    "Open" = status NOT IN ``_CLOSED_FINDING_STATUSES`` (resolved / suppressed,
    incl. via VEX, are excluded). The key is the exposure's identity: this CVE
    against this package version. Two packages that happen to share a version
    string are two exposures, and the same CVE recorded twice against one
    package version is one — an earlier key of ``(cve external_id, version
    string)`` collapsed the first case into the second, silently dropping one
    package from both the introduced and the resolved list whenever a CVE hit
    two packages at the same version (a monorepo publishing its packages in
    lockstep is the ordinary way that happens).

    One indexed query per side; the set difference happens in Python over the
    two small key sets.

    The status is the verdict accessor's ``scan_pinned`` reading: each side is
    a fixed snapshot, so the default branch resolving a finding automatically
    never shows as "resolved" between two scans that both have it. On a pair
    cut over, a person's verdict is one per finding (D2b-12), so both sides
    read the same verdict and changing it moves the finding on both.
    """
    verdict = verdict_view(VERDICT_READ_SCAN_PINNED)
    stmt = (
        select(
            VulnerabilityFinding.vulnerability_id.label("vulnerability_id"),
            VulnerabilityFinding.component_version_id.label("component_version_id"),
            Vulnerability.external_id.label("cve_id"),
            cast(Vulnerability.severity, String).label("severity"),
            Component.name.label("component_name"),
            ComponentVersion.version.label("component_version"),
            ComponentVersion.purl_with_version.label("purl"),
        )
        .select_from(VulnerabilityFinding)
        .join(
            Vulnerability,
            Vulnerability.id == VulnerabilityFinding.vulnerability_id,
        )
        .join(
            ComponentVersion,
            ComponentVersion.id == VulnerabilityFinding.component_version_id,
        )
        .join(Component, Component.id == ComponentVersion.component_id)
        .join(verdict, verdict.c.vulnerability_finding_id == VulnerabilityFinding.id)
        .where(VulnerabilityFinding.scan_id == scan_id)
        .where(cast(verdict.c.status, String).notin_(_CLOSED_FINDING_STATUSES))
    )
    result = await session.execute(stmt)
    findings: dict[tuple[uuid.UUID, uuid.UUID], dict[str, Any]] = {}
    for r in result.all():
        key = (r.vulnerability_id, r.component_version_id)
        # Dedupe on the exposure: two finding rows for the same CVE against the
        # same package version describe one thing to fix, so keep the first.
        if key in findings:
            continue
        findings[key] = {
            "cve_id": r.cve_id,
            "severity": r.severity,
            "component_name": r.component_name,
            "component_version": r.component_version,
            "purl": r.purl,
        }
    return findings


def _diff_vulnerabilities(
    base: dict[tuple[uuid.UUID, uuid.UUID], dict[str, Any]],
    target: dict[tuple[uuid.UUID, uuid.UUID], dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Return ``(introduced, resolved, truncated)``.

    introduced = open-in-target keys minus open-in-base keys; resolved = the
    converse. Deterministic order by (cve_id, component_name, component_version,
    purl) — see ``_order`` for why the purl is not optional.
    """
    base_keys = set(base.keys())
    target_keys = set(target.keys())

    # The purl is part of the sort key, not decoration. Two exposures can share
    # a CVE, a package name AND a version string — Maven artefacts differing
    # only by classifier do — and a sort with ties falls back to whatever order
    # Postgres returned, which is not stable across executions. A diff feeding
    # a PR comment would then produce a different comment body for identical
    # inputs.
    def _order(entry: dict[str, Any]) -> tuple[str, str, str, str]:
        return (
            entry["cve_id"],
            entry["component_name"],
            entry["component_version"],
            entry["purl"],
        )

    introduced_rows = sorted((target[k] for k in target_keys - base_keys), key=_order)
    resolved_rows = sorted((base[k] for k in base_keys - target_keys), key=_order)

    truncated = len(introduced_rows) > _MAX_LIST or len(resolved_rows) > _MAX_LIST
    return introduced_rows[:_MAX_LIST], resolved_rows[:_MAX_LIST], truncated


def _severity_summary_pair(
    base_dist: dict[str, int],
    target_dist: dict[str, int],
) -> dict[str, dict[str, int]]:
    """``{bucket: {"base": n, "target": n}}`` for the four risk-bearing buckets."""
    return {
        bucket: {
            "base": base_dist.get(bucket, 0),
            "target": target_dist.get(bucket, 0),
        }
        for bucket in _SUMMARY_BUCKETS
    }


def _license_category_pair(
    base_dist: dict[str, int],
    target_dist: dict[str, int],
) -> dict[str, dict[str, int]]:
    """``{response_category: {"base": n, "target": n}}`` over the four categories.

    The aggregator emits internal ENUM keys (forbidden/allowed/…); we re-key to
    the response vocabulary (prohibited/permissive/…) and ensure all four keys
    are present (zero when a category is absent in that snapshot).
    """
    base_resp: dict[str, int] = dict.fromkeys(_RESPONSE_LICENSE_KEYS, 0)
    target_resp: dict[str, int] = dict.fromkeys(_RESPONSE_LICENSE_KEYS, 0)
    for internal, response_key in _LICENSE_CATEGORY_TO_RESPONSE.items():
        base_resp[response_key] += base_dist.get(internal, 0)
        target_resp[response_key] += target_dist.get(internal, 0)
    return {
        key: {"base": base_resp[key], "target": target_resp[key]}
        for key in _RESPONSE_LICENSE_KEYS
    }


async def _gate_status(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
) -> tuple[str | None, int | None]:
    """Build-gate verdict pinned to one snapshot (None if not evaluable), and
    how many critical findings an exception released from it.

    Mirrors ``release_snapshot_service``: the gate with an explicit
    succeeded ``scan_id`` always returns a real 'pass'/'fail' verdict; we map the
    (impossible-here) no-verdict shape to None to keep the contract honest.
    """
    verdict = await stated_verdict(session, project_id, scan_id=scan_id)
    status = verdict.result.gate if verdict.result.scan_id is not None else None
    return status, verdict.released_by_exception


async def diff_release_snapshots(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    actor: CurrentUser,
    base_scan_id: uuid.UUID,
    target_scan_id: uuid.UUID,
) -> dict[str, Any]:
    """Compute the diff between two succeeded-scan snapshots of one project.

    Order: the project and the caller's access to it first, then both anchors.
    Each anchor must be a succeeded scan of this project, judged by
    :func:`services.scan_resolution.resolve_snapshot_scan_id`; otherwise
    :class:`services.scan_resolution.SnapshotScanNotFound` (404).

    Returns a plain dict shaped to :class:`schemas.project_diff.ProjectDiff`.

    Authorization mirrors :func:`get_project_overview`: ``ProjectNotFound`` (404)
    for a missing project, ``ProjectForbidden`` (403) for a non-member (super_admin
    bypasses).
    """
    project_result = await session.execute(
        select(Project).where(Project.id == project_id)
    )
    project = project_result.scalar_one_or_none()
    if project is None:
        raise ProjectNotFound(f"project {project_id} not found")

    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="project_diff",
        resource_id=str(project_id),
        deny=lambda: ProjectForbidden(
            f"actor is not a member of team {project.team_id}",
        ),
    )

    async with verdict_snapshot(session):
        return await _build_diff(
            session,
            project_id=project_id,
            base_scan_id=base_scan_id,
            target_scan_id=target_scan_id,
        )


async def _build_diff(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    base_scan_id: uuid.UUID,
    target_scan_id: uuid.UUID,
) -> dict[str, Any]:
    """The comparison, once the caller may read the project."""
    for anchor in (base_scan_id, target_scan_id):
        await resolve_snapshot_scan_id(session, project_id, anchor)

    # Load the two scan rows so we can surface the release label + created_at for
    # each anchor (both are known-succeeded by the resolver).
    scan_rows = (
        await session.execute(
            select(Scan).where(Scan.id.in_({base_scan_id, target_scan_id}))
        )
    ).scalars().all()
    scan_by_id = {s.id: s for s in scan_rows}
    base_scan = scan_by_id[base_scan_id]
    target_scan = scan_by_id[target_scan_id]

    same_scan = base_scan_id == target_scan_id

    # ---- summary (reuse the Releases / Overview per-scan aggregators) ----
    scan_ids = [base_scan_id] if same_scan else [base_scan_id, target_scan_id]
    severity_by_scan = await _severity_distribution_by_scan(session, scan_ids=scan_ids)
    license_by_scan = await _license_distribution_by_scan(session, scan_ids=scan_ids)
    component_count_by_scan = await _component_count_by_scan(session, scan_ids=scan_ids)

    base_sev = severity_by_scan.get(base_scan_id, {})
    target_sev = severity_by_scan.get(target_scan_id, {})
    base_lic = license_by_scan.get(base_scan_id, {})
    target_lic = license_by_scan.get(target_scan_id, {})

    base_risk = _compute_risk_score(base_sev, base_lic)
    target_risk = _compute_risk_score(target_sev, target_lic)

    base_gate, base_released = await _gate_status(
        session, project_id=project_id, scan_id=base_scan_id
    )
    target_gate, target_released = (
        (base_gate, base_released)
        if same_scan
        else await _gate_status(session, project_id=project_id, scan_id=target_scan_id)
    )

    summary = {
        "risk_score": {"base": base_risk, "target": target_risk},
        "severity": _severity_summary_pair(base_sev, target_sev),
        "gate": {
            "base": base_gate,
            "target": target_gate,
            "base_released_by_exception": base_released,
            "target_released_by_exception": target_released,
        },
        "component_count": {
            "base": component_count_by_scan.get(base_scan_id, 0),
            "target": component_count_by_scan.get(target_scan_id, 0),
        },
    }

    # ---- change sets (empty by construction when base == target) ----
    components: dict[str, list[dict[str, Any]]]
    vulnerabilities: dict[str, list[dict[str, Any]]]
    if same_scan:
        components = {"added": [], "removed": [], "changed": []}
        vulnerabilities = {"introduced": [], "resolved": []}
        truncated = False
    else:
        base_components = await _components_by_package(session, scan_id=base_scan_id)
        target_components = await _components_by_package(session, scan_id=target_scan_id)
        added, removed, changed, comp_trunc = _diff_components(
            base_components, target_components
        )

        base_findings = await _open_findings_by_key(session, scan_id=base_scan_id)
        target_findings = await _open_findings_by_key(session, scan_id=target_scan_id)
        introduced, resolved, vuln_trunc = _diff_vulnerabilities(
            base_findings, target_findings
        )

        components = {"added": added, "removed": removed, "changed": changed}
        vulnerabilities = {"introduced": introduced, "resolved": resolved}
        truncated = comp_trunc or vuln_trunc

    licenses = {"category_delta": _license_category_pair(base_lic, target_lic)}

    return {
        "base": {
            "scan_id": base_scan_id,
            "release": _release_label(base_scan),
            "created_at": base_scan.created_at,
        },
        "target": {
            "scan_id": target_scan_id,
            "release": _release_label(target_scan),
            "created_at": target_scan.created_at,
        },
        "summary": summary,
        "components": components,
        "vulnerabilities": vulnerabilities,
        "licenses": licenses,
        "truncated": truncated,
    }


__all__ = ["diff_release_snapshots"]
