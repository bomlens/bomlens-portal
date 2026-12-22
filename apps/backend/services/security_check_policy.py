# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The effective per-gate policy of a project (stage 4-04).

``security_check_policies`` holds rows for an organization (``group_id``
NULL) and for groups within it, one per gate. This module answers, for one
project and one gate, which ``block_severity``, ``enforcement_mode``,
``missing_run_mode`` and ``block_priority`` apply, and where each came from.
It only reads.

Resolution, field by field:

1. The group value is the nearest one along the project's group chain: the
   project's own group, then its parent, up to the root. A NULL column means
   "not decided here", so the walk continues past it. With
   ``GROUP_CASCADE_ENABLED`` off a group inherits nothing from its ancestors
   (``services.group_inheritance``), so the chain is the project's own group
   only.
2. The floor is the organization row's value, or, where the organization
   decided nothing, the built-in default below. ``block_priority`` has no
   built-in default: with nothing decided the floor is None (no priority
   threshold), which every tier is stricter than.
3. The effective value is ``policy_strictness.stricter(group value, floor)``.
   A group may enforce more than its organization, never less (D4-5): a
   group admin who writes ``observe`` under an organization at ``block``
   changes nothing. Ancestor groups between the project and the root are
   not floors; only the organization is.

Built-in defaults (D4-12): SCA blocks at ``critical``, which is what
``services.policy_gate.evaluate_gate`` does today (any open critical fails,
nothing below it does). Every other gate observes. A missing run is
``failed`` for every gate (D4-4: when the verdict is asked for, a gate
without its completed run does not pass); the value only matters once a
gate blocks.

Commit statuses. ``enforcement_mode`` is the gate's mode for the exit code
and the verdict record. A commit status may not use it as is for every gate,
so the result also carries ``commit_status_enforcement_mode``, capped at
``observe`` with a reason for:

* ``container`` and ``dast`` (D4-3): an image is not bound to a commit, and
  a dynamic scan is not run per commit;
* the upload gates ``sast``, ``secret_detection`` and ``iac`` (stage 3 plan,
  revision 1, D4-1): until a project can name a protected verdict key, an
  upload is caller-reported and anyone who can push could send an empty
  report and turn the status green. The cap lifts when that key exists;
  that unit replaces the entry in ``COMMIT_STATUS_OBSERVE_ONLY``.

SCA is not capped: its verdict comes from the portal's own scan of a commit
the worker confirmed. Whether an SCA verdict that rests on an uploaded
baseline needs the same cap is for the verdict endpoint (4-11) to decide per
run; this module does not see runs.

``evaluate_gate`` does not call this module. Unit 4-08's per-gate checks
(``services.gate_checks``) do; a guard test lists every importer.

What callers must keep:

* The resolver only adds conditions to ``evaluate_gate``. It never replaces
  that function's other blockers: forbidden licences, KEV, EPSS, malicious
  packages, end of life and incomplete scans keep failing the build as
  they do now. ``block_severity`` decides which vulnerability severities
  count; it is not a way to switch the gate off. Unit 4-08 must keep every
  existing blocker when it wires this in.
* It does not authorise and does not hide existence. It answers for any
  project id: the result carries the project's group chain and which rows
  decided each field, and a project that does not exist comes back with an
  empty chain. Callers check the caller's access to the project first, as
  for ``evaluate_gate``, and must not pass a result to someone who could
  not see the project.
* The organization row is the floor, so it may set a value looser than the
  built-in default (an organization that turns SCA down to ``observe``).
  That is by design: the default stands in for an organization that has
  decided nothing. Unit 4-05a must judge every write with
  ``policy_strictness.loosens`` against the effective values before and
  after, and send a loosening through a change request, so such a value
  never takes effect without a second person.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from sqlalchemy import Select, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from models import Project, SecurityCheckPolicy, Team
from models.security_check_vocab import CHECK_TYPE_VALUES
from services.group_inheritance import inherited_path
from services.policy_strictness import SECURITY_CHECK_POLICY_FIELDS, stricter

#: The policy columns, in a fixed order for results and tests.
CHECK_POLICY_FIELDS: tuple[str, ...] = (
    "block_severity",
    "enforcement_mode",
    "missing_run_mode",
    "block_priority",
)

if frozenset(CHECK_POLICY_FIELDS) != SECURITY_CHECK_POLICY_FIELDS:  # pragma: no cover
    raise RuntimeError("security_check_policies fields differ from policy_strictness")


@dataclass(frozen=True)
class CheckPolicyValues:
    block_severity: str
    enforcement_mode: str
    missing_run_mode: str
    #: No built-in priority threshold (unit 4-23): None is a real effective
    #: value, and the loosest.
    block_priority: str | None = None


#: What a gate resolves to where no row decided a field (D4-12, D4-4).
SCA_DEFAULTS = CheckPolicyValues(
    block_severity="critical", enforcement_mode="block", missing_run_mode="failed"
)
OBSERVED_GATE_DEFAULTS = CheckPolicyValues(
    block_severity="critical", enforcement_mode="observe", missing_run_mode="failed"
)
BUILT_IN_DEFAULTS: Mapping[str, CheckPolicyValues] = {
    check_type: SCA_DEFAULTS if check_type == "sca" else OBSERVED_GATE_DEFAULTS
    for check_type in CHECK_TYPE_VALUES
}

#: Why a gate's commit status stays at ``observe`` whatever its policy says.
COMMIT_STATUS_OBSERVE_ONLY: Mapping[str, str] = {
    # D4-3
    "container": "image_not_bound_to_commit",
    "dast": "not_run_per_commit",
    # Stage 3 plan revision 1, D4-1: no protected verdict key yet.
    "sast": "no_protected_verdict_key",
    "secret_detection": "no_protected_verdict_key",
    "iac": "no_protected_verdict_key",
}

Origin = Literal["group", "organization", "default"]


@dataclass(frozen=True)
class CheckFieldSource:
    """Where one effective value came from.

    ``origin`` is the row (or the built-in default) whose value took effect,
    and ``group_id`` names the group for ``origin == "group"``.
    ``floored_group_id`` is set when the nearest group decided a looser value
    that the floor overrode: the row an operator would otherwise expect to
    be in force. On a tie the group's value is reported as in force.
    """

    origin: Origin
    group_id: uuid.UUID | None = None
    floored_group_id: uuid.UUID | None = None


@dataclass(frozen=True)
class ResolvedCheckPolicy:
    check_type: str
    block_severity: str
    enforcement_mode: str
    missing_run_mode: str
    #: ``enforcement_mode``, or ``observe`` for a gate in
    #: ``COMMIT_STATUS_OBSERVE_ONLY``.
    commit_status_enforcement_mode: str
    #: The ``COMMIT_STATUS_OBSERVE_ONLY`` reason, or None when not capped.
    commit_status_observe_reason: str | None
    sources: Mapping[str, CheckFieldSource] = field(default_factory=dict)
    #: The group chain walked, nearest first; empty when the project was not
    #: found. With the cascade off it is the project's own group only.
    chain: tuple[uuid.UUID, ...] = ()
    #: The stored finding priority at or above which a finding also counts
    #: (unit 4-23), or None for no priority threshold. Resolved whatever
    #: ``BLOCK_PRIORITY_ENABLED`` says, so a write is judged on it either
    #: way; only ``services.gate_checks`` with the switch on lets it block.
    block_priority: str | None = None


def _check_type(check_type: str) -> str:
    if check_type not in CHECK_TYPE_VALUES:
        raise ValueError(f"unknown check_type {check_type!r}")
    return check_type


def fold_check_policy(
    check_type: str,
    chain: Sequence[uuid.UUID],
    group_rows: Mapping[uuid.UUID, Any],
    organization_row: Any | None,
) -> ResolvedCheckPolicy:
    """The effective policy from rows already read. Pure.

    ``group_rows`` maps a group id to that group's row for ``check_type``;
    rows of groups outside ``chain`` are ignored. ``organization_row`` is the
    organization's row for ``check_type`` or None.
    """
    _check_type(check_type)
    defaults = BUILT_IN_DEFAULTS[check_type]
    values: dict[str, str | None] = {}
    sources: dict[str, CheckFieldSource] = {}
    for name in CHECK_POLICY_FIELDS:
        group_value: str | None = None
        group_id: uuid.UUID | None = None
        for candidate in chain:
            row = group_rows.get(candidate)
            value = getattr(row, name) if row is not None else None
            if value is not None:
                group_value, group_id = value, candidate
                break

        org_value = getattr(organization_row, name) if organization_row is not None else None
        floor: str | None = org_value if org_value is not None else getattr(defaults, name)
        floor_origin: Origin = "organization" if org_value is not None else "default"

        if group_value is None:
            values[name] = floor
            sources[name] = CheckFieldSource(origin=floor_origin)
            continue
        effective = stricter(name, group_value, floor)
        assert effective is None or isinstance(effective, str)
        values[name] = effective
        if effective == group_value:
            sources[name] = CheckFieldSource(origin="group", group_id=group_id)
        else:
            sources[name] = CheckFieldSource(origin=floor_origin, floored_group_id=group_id)

    reason = COMMIT_STATUS_OBSERVE_ONLY.get(check_type)
    enforcement_mode = str(values["enforcement_mode"])
    return ResolvedCheckPolicy(
        check_type=check_type,
        block_severity=str(values["block_severity"]),
        enforcement_mode=enforcement_mode,
        missing_run_mode=str(values["missing_run_mode"]),
        commit_status_enforcement_mode="observe" if reason else enforcement_mode,
        commit_status_observe_reason=reason,
        sources=sources,
        chain=tuple(chain),
        block_priority=values["block_priority"],
    )


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def _scope_statement(project_id: uuid.UUID) -> Select[Any]:
    return (
        select(Team.id, Team.path, Team.organization_id)
        .join(Project, Project.team_id == Team.id)
        .where(Project.id == project_id)
    )


def _chain(group_id: uuid.UUID, stored_path: Sequence[uuid.UUID] | None) -> tuple[uuid.UUID, ...]:
    # ``path`` is root first; nearest first is its reverse. ``inherited_path``
    # is empty with the cascade off.
    return (group_id, *reversed(inherited_path(stored_path)))


_P = SecurityCheckPolicy

#: The columns the fold reads. Selected as plain values, not ORM entities: a
#: session that already holds a policy row in its identity map would hand
#: back that row's old values after another transaction changed it, and
#: resolve against a policy no longer in force.
_ROW_COLUMNS = (
    _P.group_id,
    _P.check_type,
    _P.block_severity,
    _P.enforcement_mode,
    _P.missing_run_mode,
    _P.block_priority,
)


def _rows_statement(
    organization_id: uuid.UUID, chain: Sequence[uuid.UUID], check_types: Iterable[str]
) -> Select[Any]:
    return select(*_ROW_COLUMNS).where(
        _P.organization_id == organization_id,
        _P.check_type.in_(list(check_types)),
        # Not ``in_([*chain, None])``: SQL never matches NULL that way, and the
        # organization row would be invisible.
        or_(_P.group_id.in_(list(chain)), _P.group_id.is_(None)),
    )


def _fold_all(
    check_types: Sequence[str],
    chain: tuple[uuid.UUID, ...],
    rows: Iterable[Any],
) -> dict[str, ResolvedCheckPolicy]:
    by_type: dict[str, tuple[dict[uuid.UUID, Any], list[Any]]] = {t: ({}, []) for t in check_types}
    for row in rows:
        groups, org = by_type[row.check_type]
        if row.group_id is None:
            org.append(row)
        else:
            groups[row.group_id] = row
    result: dict[str, ResolvedCheckPolicy] = {}
    for t in check_types:
        groups, org = by_type[t]
        if len(org) > 1:  # pragma: no cover - the partial unique index forbids it
            raise RuntimeError(f"{len(org)} organization rows for {t}")
        result[t] = fold_check_policy(t, chain, groups, org[0] if org else None)
    return result


def _requested(check_types: Iterable[str] | None) -> tuple[str, ...]:
    if check_types is None:
        return CHECK_TYPE_VALUES
    return tuple(dict.fromkeys(_check_type(t) for t in check_types))


async def resolve_check_policies(
    session: AsyncSession,
    project_id: uuid.UUID,
    check_types: Iterable[str] | None = None,
) -> dict[str, ResolvedCheckPolicy]:
    """The effective policy of each requested gate (all six by default).

    Two statements whatever the depth of the group tree: the project's
    scope, then every candidate row. A project that does not exist resolves
    to the built-in defaults with an empty chain.
    """
    wanted = _requested(check_types)
    scope = (await session.execute(_scope_statement(project_id))).one_or_none()
    if scope is None:
        return {t: fold_check_policy(t, (), {}, None) for t in wanted}
    group_id, stored_path, organization_id = scope
    chain = _chain(group_id, stored_path)
    rows = (await session.execute(_rows_statement(organization_id, chain, wanted))).all()
    return _fold_all(wanted, chain, rows)


async def resolve_check_policy(
    session: AsyncSession, project_id: uuid.UUID, check_type: str
) -> ResolvedCheckPolicy:
    """The effective policy of one gate for one project."""
    return (await resolve_check_policies(session, project_id, [check_type]))[check_type]


def resolve_check_policies_sync(
    session: Session,
    project_id: uuid.UUID,
    check_types: Iterable[str] | None = None,
) -> dict[str, ResolvedCheckPolicy]:
    """:func:`resolve_check_policies` on a synchronous session (workers)."""
    wanted = _requested(check_types)
    scope = session.execute(_scope_statement(project_id)).one_or_none()
    if scope is None:
        return {t: fold_check_policy(t, (), {}, None) for t in wanted}
    group_id, stored_path, organization_id = scope
    chain = _chain(group_id, stored_path)
    rows = session.execute(_rows_statement(organization_id, chain, wanted)).all()
    return _fold_all(wanted, chain, rows)


__all__ = [
    "BUILT_IN_DEFAULTS",
    "CHECK_POLICY_FIELDS",
    "COMMIT_STATUS_OBSERVE_ONLY",
    "CheckFieldSource",
    "CheckPolicyValues",
    "ResolvedCheckPolicy",
    "fold_check_policy",
    "resolve_check_policies",
    "resolve_check_policies_sync",
    "resolve_check_policy",
]
