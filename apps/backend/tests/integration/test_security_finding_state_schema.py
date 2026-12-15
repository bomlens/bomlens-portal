# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0105 (stage 2a finding state schema) against a real database.

What this pins:

* The live CHECK definitions carry exactly the values in
  ``models.security_finding_vocab`` (hardening rule 2), read from
  ``pg_get_constraintdef``.
* Every vocabulary value is accepted and an unknown one is rejected, and each
  invariant CHECK rejects a row that breaks only it. Each assertion names the
  constraint that fired (rule 7), so a row refused for another reason does
  not count.
* Delete rules (plan revision 1, R6): approvals and exceptions block the
  deletion of what they point at, holds block the deletion of their run and
  unit, while a project or group deletion still removes everything, and the
  retention task's finding deletion is not blocked by per-unit targets.
* Tenancy: the composite FKs refuse a target or an exception that pairs rows
  of different projects.
* One open approval per subject, for each new subject column.
* Every FK column of the new tables and columns has an index that leads with
  it, and model and migration agree on columns and CHECK names.
* An upgrade from 0104 over existing rows: an SCA approval stays valid and
  existing findings get no state.
"""

from __future__ import annotations

import os
import re
import subprocess
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from models import (
    Base,
    FindingException,
    Organization,
    Project,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    Team,
    TransitionApproval,
    User,
)
from models import security_check_vocab as check_vocab
from models import security_finding_vocab as vocab
from tests._db_required import BACKEND_ROOT, migrate_to_head

pytestmark = pytest.mark.integration

NEW_TABLES = (
    "security_check_units",
    "security_check_judgment_states",
    "security_finding_targets",
    "security_finding_holds",
    "finding_exceptions",
)
CHANGED_TABLES = ("security_findings", "transition_approvals")

HEX64 = "b" * 64


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


# ---------------------------------------------------------------------------
# Row builders
# ---------------------------------------------------------------------------


class World:
    """Committed parents (org, group, users, two projects) and row builders."""

    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        self.org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(self.org)
        session.flush()
        self.group = Team(organization_id=self.org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(self.group)
        session.flush()
        self.user = self.make_user()
        self.other_user = self.make_user()
        self.project = Project(
            team_id=self.group.id, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team"
        )
        self.other_project = Project(
            team_id=self.group.id, name=f"O {suffix}", slug=f"o-{suffix}", visibility="team"
        )
        session.add_all([self.project, self.other_project])
        session.commit()

    def make_user(self) -> User:
        suffix = uuid.uuid4().hex[:10]
        user = User(
            email=f"sfs-{suffix}@example.com",
            hashed_password="x",  # noqa: S106 - never used to log in
            full_name=f"User {suffix}",
            is_active=True,
            is_superuser=False,
        )
        self.s.add(user)
        self.s.flush()
        return user

    def _insert(self, model: type[Base], row: dict[str, Any]) -> Any:
        table = model.__table__  # type: ignore[attr-defined]
        pk = list(table.primary_key)
        result = self.s.execute(sa.insert(table).values(**row).returning(*pk))
        return result.one()[0] if len(pk) == 1 else tuple(result.one())

    def run(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "source": "sarif_upload",
            "document_sha256": HEX64,
            "document_bytes": 10,
        }
        row.update(over)
        return self._insert(SecurityCheckRun, row)  # type: ignore[no-any-return]

    def finding(self, **over: Any) -> uuid.UUID:
        now = datetime.now(tz=UTC)
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "fingerprint": uuid.uuid4().hex * 2,
            "fingerprint_version": 1,
            "tool_family": "semgrep",
            "rule_id": "rule.a",
            "fingerprint_basis": "line",
            "severity": "high",
            "first_seen_at": now,
            "last_seen_at": now,
        }
        row.update(over)
        return self._insert(SecurityFinding, row)  # type: ignore[no-any-return]

    def unit(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "tool_family": "semgrep",
            "scan_target": uuid.uuid4().hex,
        }
        row.update(over)
        return self._insert(SecurityCheckUnit, row)  # type: ignore[no-any-return]

    def judgment_state(self, **over: Any) -> Any:
        row: dict[str, Any] = {"project_id": self.project.id, "check_type": "sast"}
        row.update(over)
        return self._insert(SecurityCheckJudgmentState, row)

    def hold(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "reason": "drop",
            "finding_count": 3,
        }
        row.update(over)
        row.setdefault("unit_id", self.unit())
        row.setdefault("run_id", self.run())
        return self._insert(SecurityFindingHold, row)  # type: ignore[no-any-return]

    def target(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "state": "present",
        }
        row.update(over)
        row.setdefault("finding_id", self.finding())
        row.setdefault("unit_id", self.unit())
        return self._insert(SecurityFindingTarget, row)  # type: ignore[no-any-return]

    def exception(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "scope_kind": "project_rule",
            "check_type": "sast",
            "rule_id": "rule.a",
            "justification": "Compensated by input validation",
            "decision_kind": "accept",
            "requested_by_user_id": self.user.id,
            "expires_on": date.today() + timedelta(days=90),
        }
        row.update(over)
        return self._insert(FindingException, row)  # type: ignore[no-any-return]

    def approval(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "team_id": self.group.id,
            "target_status": "fixed",
            "justification": "Fixed upstream",
            "requested_by_user_id": self.user.id,
        }
        if "exception_id" in over:
            # ck_transition_approvals_target_status (0106): an exception asks
            # to be approved.
            row["target_status"] = "approved"
        row.update(over)
        return self._insert(TransitionApproval, row)  # type: ignore[no-any-return]


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    w = World(sync_session)
    yield w
    sync_session.rollback()
    # Deleting the organization removes the group, its projects and approvals,
    # and with them every row these tests made.
    sync_session.execute(sa.delete(Organization).where(Organization.id == w.org.id))
    sync_session.commit()


def _fired(excinfo: pytest.ExceptionInfo[IntegrityError]) -> str | None:
    return getattr(getattr(excinfo.value.orig, "diag", None), "constraint_name", None)


def _violates(world: World, constraint: str, action: Callable[[], object]) -> None:
    """Run ``action`` and require that exactly ``constraint`` rejected it."""
    with pytest.raises(IntegrityError) as excinfo:
        action()
        world.s.flush()
    world.s.rollback()
    fired = _fired(excinfo)
    assert fired == constraint, f"expected {constraint}, got {fired}: {excinfo.value.orig}"


def _accepts(world: World, action: Callable[[], object]) -> None:
    action()
    world.s.flush()
    world.s.rollback()


def _count(session: Session, table: str, **where: Any) -> int:
    clause = " AND ".join(f"{k} = :{k}" for k in where)
    statement = sa.text(f"SELECT count(*) FROM {table} WHERE {clause}")  # noqa: S608 - fixed names
    return int(session.execute(statement, where).scalar_one())


# ---------------------------------------------------------------------------
# Live definitions vs the vocabulary module and the models
# ---------------------------------------------------------------------------

#: constraint name -> (vocabulary, builder for one value). Builders keep every
#: other constraint satisfied for each value they are given.
VOCAB_CASES: dict[str, tuple[tuple[str, ...], Callable[[World, str | None], object]]] = {
    "ck_security_findings_resolution_context": (
        vocab.RESOLUTION_CONTEXT_VALUES,
        lambda w, v: w.finding(
            resolution_context=v, resolved_at=None if v is None else datetime.now(tz=UTC)
        ),
    ),
    "ck_security_check_units_check_type": (
        check_vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.unit(check_type=v),
    ),
    "ck_security_check_units_retired_kind": (
        vocab.UNIT_RETIRED_KIND_VALUES,
        lambda w, v: w.unit(
            retired_kind=v,
            retired_at=None if v is None else datetime.now(tz=UTC),
            retired_reason=None if v is None else "Matrix leg removed",
        ),
    ),
    "ck_security_check_judgment_states_check_type": (
        check_vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.judgment_state(check_type=v),
    ),
    # Composite FKs need a finding and unit of the same gate.
    "ck_security_finding_targets_check_type": (
        check_vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.target(
            check_type=v, finding_id=w.finding(check_type=v), unit_id=w.unit(check_type=v)
        )
        if v in check_vocab.CHECK_TYPE_VALUES
        else w.target(check_type=v),
    ),
    "ck_security_finding_targets_state": (
        vocab.TARGET_STATE_VALUES,
        lambda w, v: w.target(state=v, hold_reason="drop" if v == "held" else None),
    ),
    "ck_security_finding_targets_hold_reason": (
        vocab.HOLD_REASON_VALUES,
        lambda w, v: w.target(state="present" if v is None else "held", hold_reason=v),
    ),
    "ck_security_finding_holds_check_type": (
        check_vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.hold(check_type=v, unit_id=w.unit(check_type=v), run_id=w.run(check_type=v))
        if v in check_vocab.CHECK_TYPE_VALUES
        else w.hold(check_type=v),
    ),
    "ck_security_finding_holds_reason": (
        vocab.HOLD_REASON_VALUES,
        lambda w, v: w.hold(reason=v),
    ),
    "ck_security_finding_holds_status": (
        vocab.HOLD_STATUS_VALUES,
        lambda w, v: w.hold(status=v, decided_at=None if v == "open" else datetime.now(tz=UTC)),
    ),
    "ck_finding_exceptions_check_type": (
        check_vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.exception(
            scope_kind="path_pattern", path_pattern="tests/**", rule_id=None, check_type=v
        ),
    ),
    "ck_finding_exceptions_scope_kind": (
        vocab.EXCEPTION_SCOPE_VALUES,
        lambda w, v: w.exception(**_scope_row(w, v)),
    ),
    "ck_finding_exceptions_status": (
        vocab.EXCEPTION_STATUS_VALUES,
        lambda w, v: w.exception(**_status_row(w, v)),
    ),
    "ck_finding_exceptions_decision_kind": (
        vocab.EXCEPTION_DECISION_KIND_VALUES,
        lambda w, v: w.exception(decision_kind=v),
    ),
}

NULLABLE_VOCAB = {
    "ck_security_findings_resolution_context",
    "ck_security_check_units_retired_kind",
    "ck_security_finding_targets_hold_reason",
    "ck_finding_exceptions_check_type",
}


def _scope_row(w: World, scope: str | None) -> dict[str, Any]:
    if scope == "finding":
        return {"scope_kind": scope, "rule_id": None, "security_finding_id": w.finding()}
    if scope == "path_pattern":
        return {"scope_kind": scope, "rule_id": None, "path_pattern": "vendor/**"}
    if scope == "group_rule":
        return {"scope_kind": scope, "project_id": None, "group_id": w.group.id}
    return {"scope_kind": scope}


def _status_row(w: World, status: str | None) -> dict[str, Any]:
    now = datetime.now(tz=UTC)
    approved = {"approver_user_id": w.other_user.id, "approved_at": now}
    rows: dict[str | None, dict[str, Any]] = {
        "requested": {},
        "approved": approved,
        "rejected": {"closed_at": now, "closed_by_user_id": w.other_user.id, "reject_reason": "No"},
        "expired": {**approved, "closed_at": now},
        "revoked": {**approved, "closed_at": now, "revoke_reason": "Fixed after all"},
    }
    return {"status": status, **rows.get(status, {})}


def _constraint_defs(session: Session, tables: tuple[str, ...]) -> dict[str, str]:
    rows = session.execute(
        sa.text(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE contype = 'c' AND conrelid::regclass::text = ANY(:tables)"
        ),
        {"tables": list(tables)},
    ).all()
    return {name: definition for name, definition in rows}


def _literals(definition: str) -> set[str]:
    return set(re.findall(r"'([^']*)'::(?:character varying|text)", definition))


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_live_check_lists_exactly_the_vocabulary(sync_session: Session, name: str) -> None:
    definition = _constraint_defs(sync_session, NEW_TABLES + CHANGED_TABLES)[name]
    assert _literals(definition) == set(VOCAB_CASES[name][0]), definition


def test_live_open_due_index_lists_the_sla_open_statuses(sync_session: Session) -> None:
    """Rebuilt by 0110 with every gate's open set; the predicate itself is
    compared with ``open_condition`` in ``test_sca_verdict_schema.py``."""
    definition = sync_session.execute(
        sa.text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_security_findings_open_due'")
    ).scalar_one()
    statuses = set(re.findall(r"'([^']*)'::vuln_finding_status", definition))
    expected = set().union(*vocab.SLA_OPEN_STATUSES_BY_GATE.values())
    assert statuses == expected, definition


def test_status_column_uses_the_shared_enum(sync_session: Session) -> None:
    udt = sync_session.execute(
        sa.text(
            "SELECT udt_name, is_nullable FROM information_schema.columns "
            "WHERE table_name = 'security_findings' AND column_name = 'status'"
        )
    ).one()
    assert tuple(udt) == ("vuln_finding_status", "YES")
    labels = sync_session.execute(
        sa.text("SELECT unnest(enum_range(NULL::vuln_finding_status))::text")
    ).scalars()
    assert set(labels) == set(vocab.FINDING_STATUS_VALUES)


@pytest.mark.parametrize("table", NEW_TABLES + CHANGED_TABLES)
def test_check_constraint_names_match_the_models(sync_session: Session, table: str) -> None:
    """``alembic check`` ignores CHECKs, so model/migration drift shows here."""
    declared = {
        c.name for c in Base.metadata.tables[table].constraints if isinstance(c, sa.CheckConstraint)
    }
    assert set(_constraint_defs(sync_session, (table,))) == declared


@pytest.mark.parametrize("table", NEW_TABLES + CHANGED_TABLES)
def test_columns_match_the_models(sync_session: Session, table: str) -> None:
    rows = sync_session.execute(
        sa.text(
            "SELECT column_name, is_nullable FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = :t"
        ),
        {"t": table},
    ).all()
    live = {name: nullable == "YES" for name, nullable in rows}
    declared = {c.name: bool(c.nullable) for c in Base.metadata.tables[table].columns}
    assert live == declared


_NEW_FINDING_FK_COLUMNS = {
    "analyst_user_id",
    "assignee_user_id",
    "revocation_confirmed_by_user_id",
    "active_exception_id",
}
_NEW_APPROVAL_FK_COLUMNS = {"security_finding_id", "hold_id", "exception_id"}


def test_every_new_foreign_key_has_a_leading_index(sync_session: Session) -> None:
    inspector = sa.inspect(sync_session.connection())
    unindexed: list[str] = []
    checked = 0
    for table in NEW_TABLES + CHANGED_TABLES:
        leading = {tuple(index["column_names"][:1]) for index in inspector.get_indexes(table)}
        unique = inspector.get_unique_constraints(table)
        leading |= {tuple(u["column_names"][:1]) for u in unique}
        pk = inspector.get_pk_constraint(table)["constrained_columns"]
        leading.add(tuple(pk[:1]))
        for fk in inspector.get_foreign_keys(table):
            first = fk["constrained_columns"][0]
            if table == "security_findings" and first not in _NEW_FINDING_FK_COLUMNS:
                continue
            if table == "transition_approvals" and first not in _NEW_APPROVAL_FK_COLUMNS:
                continue
            checked += 1
            if (first,) not in leading:
                unindexed.append(f"{table}.{first}")
    assert checked >= 25, f"foreign keys were not read ({checked})"
    assert not unindexed, unindexed


@pytest.mark.parametrize(
    ("table", "column", "referred", "ondelete"),
    [
        ("transition_approvals", "security_finding_id", "security_findings", "RESTRICT"),
        ("transition_approvals", "hold_id", "security_finding_holds", "RESTRICT"),
        ("transition_approvals", "exception_id", "finding_exceptions", "RESTRICT"),
        ("finding_exceptions", "security_finding_id", "security_findings", "RESTRICT"),
        ("security_finding_targets", "hold_id", "security_finding_holds", "RESTRICT"),
        ("security_finding_holds", "run_id", "security_check_runs", "RESTRICT"),
        ("security_finding_holds", "unit_id", "security_check_units", "RESTRICT"),
        ("security_check_units", "current_run_id", "security_check_runs", "RESTRICT"),
        ("security_check_units", "previous_current_run_id", "security_check_runs", "RESTRICT"),
        ("security_finding_targets", "finding_id", "security_findings", "CASCADE"),
        ("security_finding_targets", "evidence_run_id", "security_check_runs", "SET NULL"),
        ("security_findings", "active_exception_id", "finding_exceptions", "SET NULL"),
        ("security_findings", "assignee_user_id", "users", "SET NULL"),
        ("finding_exceptions", "approver_user_id", "users", "SET NULL"),
    ],
)
def test_delete_rules(
    sync_session: Session, table: str, column: str, referred: str, ondelete: str
) -> None:
    fks = [
        fk
        for fk in sa.inspect(sync_session.connection()).get_foreign_keys(table)
        if fk["constrained_columns"][0] == column
    ]
    assert len(fks) == 1, fks
    assert fks[0]["referred_table"] == referred
    assert fks[0]["options"].get("ondelete") == ondelete


# ---------------------------------------------------------------------------
# Vocabulary behaviour
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_every_vocabulary_value_is_accepted(world: World, name: str) -> None:
    values, build = VOCAB_CASES[name]
    for value in values:
        build(world, value)
    if name in NULLABLE_VOCAB:
        build(world, None)
    world.s.flush()
    world.s.rollback()


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_unknown_value_is_rejected_by_its_check(world: World, name: str) -> None:
    _values, build = VOCAB_CASES[name]
    _violates(world, name, lambda: build(world, "bogus"))


# ---------------------------------------------------------------------------
# Invariants: each row breaks exactly one CHECK
# ---------------------------------------------------------------------------

_NOW = datetime(2026, 12, 1, tzinfo=UTC)

INVARIANTS: list[tuple[str, Callable[[World], object]]] = [
    ("ck_security_findings_reopened_count", lambda w: w.finding(reopened_count=-1)),
    ("ck_security_findings_fixed_has_resolved_at", lambda w: w.finding(status="fixed")),
    (
        "ck_security_findings_resolution_context_needs_resolved_at",
        lambda w: w.finding(resolution_context="general"),
    ),
    (
        "ck_security_findings_revocation_fields",
        lambda w: w.finding(
            check_type="secret_detection", tool_family="gitleaks", revocation_note="Rotated"
        ),
    ),
    (
        "ck_security_findings_revocation_secret_only",
        lambda w: w.finding(revocation_confirmed_at=_NOW),
    ),
    ("ck_security_check_units_retired_fields", lambda w: w.unit(retired_at=_NOW)),
    (
        "ck_security_check_units_retired_fields",
        lambda w: w.unit(retired_reason="Leftover reason"),
    ),
    (
        "ck_security_check_units_manual_retirement_reason",
        lambda w: w.unit(retired_at=_NOW, retired_kind="manual", retired_reason="  "),
    ),
    (
        "ck_security_check_units_previous_differs",
        lambda w: (lambda r: w.unit(current_run_id=r, previous_current_run_id=r))(w.run()),
    ),
    ("ck_security_finding_holds_finding_count", lambda w: w.hold(finding_count=-1)),
    ("ck_security_finding_holds_decided_fields", lambda w: w.hold(status="released")),
    ("ck_security_finding_holds_decided_fields", lambda w: w.hold(decided_at=_NOW)),
    (
        "ck_security_finding_holds_decided_fields",
        lambda w: w.hold(decided_by_user_id=w.user.id),
    ),
    ("ck_security_finding_targets_held_fields", lambda w: w.target(state="held")),
    (
        "ck_security_finding_targets_held_fields",
        lambda w: w.target(state="absent", hold_reason="drop"),
    ),
    (
        "ck_security_finding_targets_held_fields",
        lambda w: (lambda u: w.target(unit_id=u, state="absent", hold_id=w.hold(unit_id=u)))(
            w.unit()
        ),
    ),
    (
        "ck_finding_exceptions_scope_finding",
        lambda w: w.exception(scope_kind="finding", rule_id=None),
    ),
    (
        "ck_finding_exceptions_scope_finding",
        lambda w: w.exception(scope_kind="finding", security_finding_id=w.finding()),
    ),
    (
        "ck_finding_exceptions_scope_project_rule",
        lambda w: w.exception(rule_id=None),
    ),
    (
        "ck_finding_exceptions_scope_project_rule",
        lambda w: w.exception(group_id=w.group.id),
    ),
    (
        "ck_finding_exceptions_scope_path_pattern",
        lambda w: w.exception(scope_kind="path_pattern", rule_id=None),
    ),
    (
        "ck_finding_exceptions_scope_path_pattern",
        lambda w: w.exception(
            scope_kind="path_pattern", path_pattern="a/**", security_finding_id=w.finding()
        ),
    ),
    (
        "ck_finding_exceptions_scope_group_rule",
        lambda w: w.exception(scope_kind="group_rule", group_id=w.group.id),
    ),
    (
        "ck_finding_exceptions_scope_group_rule",
        lambda w: w.exception(scope_kind="group_rule", project_id=None),
    ),
    ("ck_finding_exceptions_text_not_blank", lambda w: w.exception(justification=" ")),
    ("ck_finding_exceptions_text_not_blank", lambda w: w.exception(rule_id=" ")),
    (
        "ck_finding_exceptions_approval_fields",
        lambda w: w.exception(status="approved", approver_user_id=w.other_user.id),
    ),
    (
        "ck_finding_exceptions_approval_fields",
        lambda w: w.exception(approved_at=_NOW),
    ),
    (
        "ck_finding_exceptions_approval_fields",
        lambda w: w.exception(approver_user_id=w.other_user.id),
    ),
    # Revoked, so the approval trigger (which fires first, on approval) stays
    # out of the way and the CHECK is what refuses it.
    (
        "ck_finding_exceptions_not_self_approved",
        lambda w: w.exception(
            status="revoked",
            approved_at=_NOW,
            approver_user_id=w.user.id,
            closed_at=_NOW,
            revoke_reason="Withdrawn",
        ),
    ),
    (
        "ck_finding_exceptions_target_not_requester",
        lambda w: w.exception(approval_target_user_id=w.user.id),
    ),
    (
        "ck_finding_exceptions_closed_fields",
        lambda w: w.exception(closed_at=_NOW),
    ),
    (
        "ck_finding_exceptions_closed_fields",
        lambda w: w.exception(status="expired", approved_at=_NOW, approver_user_id=w.other_user.id),
    ),
    (
        "ck_finding_exceptions_reject_reason",
        lambda w: w.exception(status="rejected", closed_at=_NOW),
    ),
    (
        "ck_finding_exceptions_reject_reason",
        lambda w: w.exception(status="rejected", closed_at=_NOW, reject_reason="  "),
    ),
    (
        "ck_finding_exceptions_revoke_reason",
        lambda w: w.exception(
            status="revoked", approved_at=_NOW, approver_user_id=w.other_user.id, closed_at=_NOW
        ),
    ),
    (
        "ck_finding_exceptions_revoke_reason",
        lambda w: w.exception(revoke_reason="Stray"),
    ),
    ("ck_transition_approvals_one_subject", lambda w: w.approval()),
    (
        "ck_transition_approvals_one_subject",
        lambda w: w.approval(security_finding_id=w.finding(), hold_id=w.hold()),
    ),
    (
        "ck_transition_approvals_target_status",
        lambda w: w.approval(hold_id=w.hold(), target_status="suppressed"),
    ),
    (
        "ck_transition_approvals_target_status",
        lambda w: w.approval(exception_id=w.exception(), target_status="fixed"),
    ),
    (
        "ck_transition_approvals_target_status",
        lambda w: w.approval(security_finding_id=w.finding(), target_status="approved"),
    ),
]


# The live CHECK (0106) against the model's sets, one kind at a time: every
# value the model allows is accepted, and every value another kind allows
# but this one does not is rejected. The SCA kind needs a vulnerability
# finding this world does not build; the unit contract test compares its set.
_TARGET_KINDS = ("security_finding", "hold", "exception")


@pytest.mark.parametrize("kind", _TARGET_KINDS)
def test_target_status_check_follows_the_model(world: World, kind: str) -> None:
    from models.transition_approval import (
        TRANSITION_APPROVAL_SUBJECT_COLUMNS,
        TRANSITION_APPROVAL_TARGET_STATUSES,
    )

    def subject() -> dict[str, uuid.UUID]:
        column = TRANSITION_APPROVAL_SUBJECT_COLUMNS[kind]
        build = {"security_finding": world.finding, "hold": world.hold}.get(kind, world.exception)
        return {column: build()}

    def asking_for(value: str) -> Callable[[], object]:
        return lambda: world.approval(**subject(), target_status=value)

    allowed = TRANSITION_APPROVAL_TARGET_STATUSES[kind]
    for value in allowed:
        _accepts(world, asking_for(value))
        world.s.rollback()
    others = {v for values in TRANSITION_APPROVAL_TARGET_STATUSES.values() for v in values}
    refused = sorted(others - set(allowed))
    assert refused
    for value in refused:
        _violates(world, "ck_transition_approvals_target_status", asking_for(value))


@pytest.mark.parametrize(
    ("constraint", "build"),
    INVARIANTS,
    ids=[f"{c}-{i}" for i, (c, _) in enumerate(INVARIANTS)],
)
def test_invariant_rejects(world: World, constraint: str, build: Callable[[World], object]) -> None:
    _violates(world, constraint, lambda: build(world))


def test_valid_shapes_the_invariants_allow(world: World) -> None:
    """The positive half, so a CHECK that refuses everything does not pass."""
    _accepts(world, lambda: world.finding(status="new", reopened_count=2))
    _accepts(world, lambda: world.finding(status="fixed", resolved_at=_NOW))
    _accepts(
        world,
        lambda: world.finding(
            status="fixed", resolved_at=_NOW, resolution_context="tool_version_changed"
        ),
    )
    # A person closed it and it later disappeared: resolved_at alone (D2-3).
    _accepts(world, lambda: world.finding(status="not_affected", resolved_at=_NOW))
    _accepts(
        world,
        lambda: world.finding(
            check_type="secret_detection",
            tool_family="gitleaks",
            revocation_confirmed_at=_NOW,
            revocation_confirmed_by_user_id=world.user.id,
            revocation_note="Rotated in the vault",
        ),
    )
    # A secret-category finding of another gate may be confirmed too.
    _accepts(world, lambda: world.finding(secret_category=True, revocation_confirmed_at=_NOW))
    _accepts(
        world,
        lambda: world.unit(retired_at=_NOW, retired_kind="auto"),
    )
    _accepts(
        world,
        lambda: world.unit(
            retired_at=_NOW,
            retired_kind="manual",
            retired_reason="Image renamed",
            retired_by_user_id=world.user.id,
        ),
    )
    _accepts(
        world,
        lambda: world.unit(current_run_id=world.run(), previous_current_run_id=world.run()),
    )
    _accepts(
        world,
        lambda: world.hold(status="dismissed", decided_at=_NOW, decided_by_user_id=world.user.id),
    )
    unit = world.unit()
    _accepts(
        world,
        lambda: world.target(
            unit_id=unit, state="held", hold_reason="drop", hold_id=world.hold(unit_id=unit)
        ),
    )
    _accepts(
        world,
        lambda: world.exception(
            scope_kind="path_pattern", path_pattern="tests/**", rule_id="rule.a"
        ),
    )
    _accepts(
        world,
        lambda: world.exception(
            scope_kind="path_pattern", path_pattern="tests/**", rule_id=None, check_type=None
        ),
    )
    _accepts(world, lambda: world.exception(approval_target_user_id=world.other_user.id))
    # An unapproved request may expire.
    _accepts(world, lambda: world.exception(status="expired", closed_at=_NOW))
    _accepts(world, lambda: world.approval(security_finding_id=world.finding()))
    _accepts(world, lambda: world.approval(hold_id=world.hold()))
    _accepts(world, lambda: world.approval(exception_id=world.exception()))


def test_one_unit_row_per_verdict_unit_including_null_tool_family(world: World) -> None:
    """NULLS NOT DISTINCT: a unit without a tool family is still one row."""
    world.unit(tool_family=None, scan_target="")
    _violates(
        world,
        "uq_security_check_units_unit",
        lambda: world.unit(tool_family=None, scan_target=""),
    )


def test_one_hold_per_unit_run_and_reason(world: World) -> None:
    unit, run = world.unit(), world.run()
    _violates(
        world,
        "uq_security_finding_holds_unit_run_reason",
        lambda: (world.hold(unit_id=unit, run_id=run), world.hold(unit_id=unit, run_id=run)),
    )


def test_one_target_row_per_finding_and_unit(world: World) -> None:
    finding, unit = world.finding(), world.unit()
    _violates(
        world,
        "uq_security_finding_targets_finding_unit",
        lambda: (
            world.target(finding_id=finding, unit_id=unit),
            world.target(finding_id=finding, unit_id=unit, state="absent"),
        ),
    )


def test_one_judgment_state_per_project_and_gate(world: World) -> None:
    _violates(
        world,
        "pk_security_check_judgment_states",
        lambda: (world.judgment_state(), world.judgment_state()),
    )


# ---------------------------------------------------------------------------
# Finding exceptions: the service's rules held by the table (0108)
# ---------------------------------------------------------------------------

#: 23:30 UTC on 1 December, which is already 2 December in Seoul: the CHECK
#: has to read the request day in UTC, not in the session's time zone.
_LATE_REQUEST = datetime(2026, 12, 1, 23, 30, tzinfo=UTC)


@pytest.mark.parametrize("expires_on", [date(2026, 12, 1), date(2026, 11, 30)])
def test_an_exception_ends_after_the_day_it_was_asked_for(world: World, expires_on: date) -> None:
    world.s.execute(sa.text("SET LOCAL TIME ZONE 'Asia/Seoul'"))
    _violates(
        world,
        "ck_finding_exceptions_expiry_after_request",
        lambda: world.exception(requested_at=_LATE_REQUEST, expires_on=expires_on),
    )


def test_an_exception_may_end_the_day_after_it_was_asked_for(world: World) -> None:
    world.s.execute(sa.text("SET LOCAL TIME ZONE 'Asia/Seoul'"))
    _accepts(
        world, lambda: world.exception(requested_at=_LATE_REQUEST, expires_on=date(2026, 12, 2))
    )


def _finding_exception(world: World, finding: uuid.UUID, **over: Any) -> uuid.UUID:
    return world.exception(scope_kind="finding", security_finding_id=finding, rule_id=None, **over)


@pytest.mark.parametrize(
    "first",
    [
        {},
        {"status": "approved", "approved_at": _NOW, "approver_user_id": "other"},
    ],
    ids=["requested", "approved"],
)
def test_one_open_exception_per_finding(world: World, first: dict[str, Any]) -> None:
    finding = world.finding()
    if first.get("approver_user_id") == "other":
        first = {**first, "approver_user_id": world.other_user.id}
    _finding_exception(world, finding, **first)
    world.s.flush()
    _violates(
        world,
        "uq_finding_exceptions_open_finding",
        lambda: _finding_exception(world, finding),
    )


def test_a_closed_exception_leaves_its_finding_open_to_a_new_one(world: World) -> None:
    finding = world.finding()
    _finding_exception(
        world, finding, status="rejected", closed_at=_NOW, reject_reason="Not convincing"
    )
    _finding_exception(world, finding, status="expired", closed_at=_NOW)
    _finding_exception(
        world,
        finding,
        status="revoked",
        approved_at=_NOW,
        approver_user_id=world.other_user.id,
        closed_at=_NOW,
        revoke_reason="Fixed after all",
    )
    _accepts(world, lambda: _finding_exception(world, finding))


def test_the_open_exception_index_leaves_wider_scopes_alone(world: World) -> None:
    """Only the finding scope is unique in the table; the others are the
    service's to keep (their columns are nullable)."""
    world.exception()
    _accepts(world, lambda: world.exception())


# ---------------------------------------------------------------------------
# One open approval per subject
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("column", ["security_finding_id", "hold_id", "exception_id"])
def test_one_pending_approval_per_subject(world: World, column: str) -> None:
    subject = {
        "security_finding_id": world.finding,
        "hold_id": world.hold,
        "exception_id": world.exception,
    }[column]()
    world.approval(**{column: subject}, state="approved")
    world.approval(**{column: subject}, state="rejected")
    world.approval(**{column: subject})
    world.s.flush()
    _violates(
        world,
        f"uq_transition_approvals_open_{column.removesuffix('_id')}",
        lambda: world.approval(**{column: subject}),
    )


# ---------------------------------------------------------------------------
# Tenancy
# ---------------------------------------------------------------------------


def test_target_cannot_pair_another_projects_finding(world: World) -> None:
    other = world.finding(project_id=world.other_project.id)
    _violates(
        world,
        "fk_security_finding_targets_finding",
        lambda: world.target(finding_id=other),
    )


def test_target_cannot_pair_another_gates_unit(world: World) -> None:
    unit = world.unit(check_type="iac", tool_family="checkov")
    _violates(world, "fk_security_finding_targets_unit", lambda: world.target(unit_id=unit))


def test_hold_run_must_belong_to_the_unit_project(world: World) -> None:
    run = world.run(project_id=world.other_project.id)
    _violates(world, "fk_security_finding_holds_run", lambda: world.hold(run_id=run))


def test_exception_cannot_name_another_projects_finding(world: World) -> None:
    other = world.finding(project_id=world.other_project.id)
    _violates(
        world,
        "fk_finding_exceptions_security_finding",
        lambda: world.exception(scope_kind="finding", rule_id=None, security_finding_id=other),
    )


def test_unit_current_run_must_be_the_same_project(world: World) -> None:
    run = world.run(project_id=world.other_project.id)
    _violates(world, "fk_security_check_units_current_run", lambda: world.unit(current_run_id=run))


# ---------------------------------------------------------------------------
# Delete rules
# ---------------------------------------------------------------------------


def _blocked(world: World, constraint: str, statement: sa.Executable) -> None:
    world.s.commit()
    with pytest.raises(IntegrityError) as excinfo:
        world.s.execute(statement)
        world.s.flush()
    world.s.rollback()
    assert _fired(excinfo) == constraint, excinfo.value.orig


def test_approval_blocks_deleting_its_security_finding(world: World) -> None:
    finding = world.finding()
    world.approval(security_finding_id=finding, state="approved")
    _blocked(
        world,
        "transition_approvals_security_finding_id_fkey",
        sa.delete(SecurityFinding).where(SecurityFinding.id == finding),
    )


def test_exception_blocks_deleting_its_finding(world: World) -> None:
    finding = world.finding()
    world.exception(scope_kind="finding", rule_id=None, security_finding_id=finding)
    _blocked(
        world,
        "fk_finding_exceptions_security_finding",
        sa.delete(SecurityFinding).where(SecurityFinding.id == finding),
    )


def test_approval_blocks_deleting_its_hold_and_exception(world: World) -> None:
    hold = world.hold()
    world.approval(hold_id=hold)
    _blocked(
        world,
        "transition_approvals_hold_id_fkey",
        sa.delete(SecurityFindingHold).where(SecurityFindingHold.id == hold),
    )
    exception = world.exception()
    world.approval(exception_id=exception)
    _blocked(
        world,
        "transition_approvals_exception_id_fkey",
        sa.delete(FindingException).where(FindingException.id == exception),
    )


def test_hold_blocks_deleting_its_run_and_unit(world: World) -> None:
    unit, run = world.unit(), world.run()
    world.hold(unit_id=unit, run_id=run)
    _blocked(
        world,
        "fk_security_finding_holds_run",
        sa.delete(SecurityCheckRun).where(SecurityCheckRun.id == run),
    )
    _blocked(
        world,
        "fk_security_finding_holds_unit",
        sa.delete(SecurityCheckUnit).where(SecurityCheckUnit.id == unit),
    )


def test_target_blocks_deleting_its_hold(world: World) -> None:
    unit = world.unit()
    hold = world.hold(unit_id=unit)
    world.target(unit_id=unit, state="held", hold_reason="drop", hold_id=hold)
    _blocked(
        world,
        "fk_security_finding_targets_hold",
        sa.delete(SecurityFindingHold).where(SecurityFindingHold.id == hold),
    )


@pytest.mark.parametrize("column", ["current_run_id", "previous_current_run_id"])
def test_unit_blocks_deleting_its_runs(world: World, column: str) -> None:
    run = world.run()
    world.unit(**{column: run})
    _blocked(
        world,
        f"fk_security_check_units_{column.removesuffix('_id')}",
        sa.delete(SecurityCheckRun).where(SecurityCheckRun.id == run),
    )


def test_targets_do_not_block_the_retention_delete_of_a_finding(world: World) -> None:
    """Retention deletes findings no occurrence points at; their per-unit rows
    go with them, and the run they cite is only nulled when it goes."""
    finding, run = world.finding(), world.run()
    target = world.target(finding_id=finding, state="absent", evidence_run_id=run)
    world.s.commit()
    world.s.execute(sa.delete(SecurityCheckRun).where(SecurityCheckRun.id == run))
    world.s.commit()
    # SET NULL (evidence_run_id): the tenant copies stay.
    assert world.s.execute(
        sa.select(
            SecurityFindingTarget.evidence_run_id,
            SecurityFindingTarget.project_id,
            SecurityFindingTarget.check_type,
        ).where(SecurityFindingTarget.id == target)
    ).one() == (None, world.project.id, "sast")
    world.s.execute(sa.delete(SecurityFinding).where(SecurityFinding.id == finding))
    world.s.commit()
    assert _count(world.s, "security_finding_targets", id=target) == 0


def test_deleting_an_unreferenced_exception_clears_active_exception(world: World) -> None:
    exception = world.exception()
    finding = world.finding(active_exception_id=exception)
    world.s.commit()
    world.s.execute(sa.delete(FindingException).where(FindingException.id == exception))
    world.s.commit()
    assert (
        world.s.execute(
            sa.select(SecurityFinding.active_exception_id).where(SecurityFinding.id == finding)
        ).scalar_one()
        is None
    )


def test_deleting_a_user_keeps_every_record(world: World) -> None:
    user, target = world.make_user(), world.make_user()
    finding = world.finding(assignee_user_id=user.id, analyst_user_id=user.id)
    exception = world.exception(requested_by_user_id=user.id, approval_target_user_id=target.id)
    hold = world.hold(status="released", decided_at=_NOW, decided_by_user_id=user.id)
    world.s.commit()
    world.s.execute(sa.delete(User).where(User.id.in_([user.id, target.id])))
    world.s.commit()
    assert world.s.execute(
        sa.select(SecurityFinding.assignee_user_id, SecurityFinding.analyst_user_id).where(
            SecurityFinding.id == finding
        )
    ).one() == (None, None)
    assert world.s.execute(
        sa.select(
            FindingException.requested_by_user_id, FindingException.approval_target_user_id
        ).where(FindingException.id == exception)
    ).one() == (None, None)
    assert (
        world.s.execute(
            sa.select(SecurityFindingHold.decided_by_user_id).where(SecurityFindingHold.id == hold)
        ).scalar_one()
        is None
    )


def _populate(world: World) -> dict[str, uuid.UUID]:
    """One row of every new table in ``world.project``, all cross-referenced."""
    run = world.run()
    unit = world.unit(current_run_id=run, last_baseline_received_at=_NOW)
    finding = world.finding()
    hold = world.hold(unit_id=unit, run_id=run)
    world.target(finding_id=finding, unit_id=unit, state="held", hold_reason="drop", hold_id=hold)
    exception = world.exception(scope_kind="finding", rule_id=None, security_finding_id=finding)
    world.s.execute(
        sa.update(SecurityFinding)
        .where(SecurityFinding.id == finding)
        .values(active_exception_id=exception, status="new")
    )
    world.judgment_state(initial_calc_completed_at=_NOW)
    world.approval(security_finding_id=finding)
    world.approval(hold_id=hold)
    world.approval(exception_id=exception)
    world.s.commit()
    return {"finding": finding, "hold": hold, "exception": exception}


def test_deleting_the_organization_removes_everything(world: World) -> None:
    """The demo reset path: one statement, every cascade, RESTRICT checked last."""
    _populate(world)
    project_id = world.project.id
    world.s.execute(sa.delete(Organization).where(Organization.id == world.org.id))
    world.s.commit()
    for table in NEW_TABLES:
        column = "project_id"
        assert _count(world.s, table, **{column: project_id}) == 0, table
    assert _count(world.s, "security_findings", project_id=project_id) == 0
    assert _count(world.s, "transition_approvals", team_id=world.group.id) == 0


def test_deleting_a_project_without_approvals_removes_everything(world: World) -> None:
    _populate(world)
    world.s.execute(
        sa.delete(TransitionApproval).where(TransitionApproval.team_id == world.group.id)
    )
    world.s.commit()
    project_id = world.project.id
    world.s.execute(sa.delete(Project).where(Project.id == project_id))
    world.s.commit()
    for table in NEW_TABLES:
        assert _count(world.s, table, project_id=project_id) == 0, table


def test_an_approval_refuses_a_hard_delete_of_its_project(world: World) -> None:
    """Approvals hang off the group, not the project, so deleting one project
    with an approval on its findings is refused rather than losing the record.
    The application archives projects; it never deletes one."""
    _populate(world)
    with pytest.raises(IntegrityError) as excinfo:
        world.s.execute(sa.delete(Project).where(Project.id == world.project.id))
    world.s.rollback()
    assert (_fired(excinfo) or "").startswith("transition_approvals_"), excinfo.value.orig


# ---------------------------------------------------------------------------
# Upgrade from 0104 over existing rows
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def database_at_0104(
    sync_session_url: str,
) -> Iterator[tuple[sa.Engine, Callable[[str], None]]]:
    """A throwaway database migrated to 0104, dropped afterwards."""
    url = make_url(sync_session_url)
    name = f"bp_mig0105_{uuid.uuid4().hex[:10]}"
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    env_url = target.set(drivername="postgresql+asyncpg").render_as_string(hide_password=False)

    def upgrade(revision: str) -> None:
        env = {**os.environ, "DATABASE_URL": env_url}
        # Owner and app DSNs would otherwise point the migration elsewhere.
        env.pop("DATABASE_URL_OWNER", None)
        env.pop("DATABASE_URL_APP", None)
        result = subprocess.run(
            ["alembic", "upgrade", revision],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=300,
        )
        assert result.returncode == 0, result.stderr[-2000:]

    engine = sa.create_engine(target)
    try:
        upgrade("0104")
        yield engine, upgrade
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture(scope="module")
def sync_session_url() -> str:
    from core.config import database_url_sync

    return database_url_sync()


def test_upgrade_keeps_existing_rows_valid(
    database_at_0104: tuple[sa.Engine, Callable[[str], None]],
) -> None:
    engine, upgrade = database_at_0104
    with engine.begin() as conn:
        ids = conn.execute(
            sa.text(
                """
                WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
                g AS (INSERT INTO groups (organization_id, name, slug)
                      SELECT id, 'G', 'g' FROM o RETURNING id),
                p AS (INSERT INTO projects (group_id, name, slug)
                      SELECT id, 'P', 'p' FROM g RETURNING id),
                s AS (INSERT INTO scans (project_id, kind)
                      SELECT id, 'source' FROM p RETURNING id),
                c AS (INSERT INTO components (package_type, name, purl)
                      VALUES ('npm', 'left-pad', 'pkg:npm/left-pad') RETURNING id),
                cv AS (INSERT INTO component_versions
                         (component_id, version, purl_with_version)
                       SELECT id, '1.0.0', 'pkg:npm/left-pad@1.0.0' FROM c RETURNING id),
                v AS (INSERT INTO vulnerabilities (external_id, source, severity)
                      VALUES ('CVE-2026-0001', 'nvd', 'high') RETURNING id),
                vf AS (INSERT INTO vulnerability_findings
                         (scan_id, component_version_id, vulnerability_id)
                       SELECT s.id, cv.id, v.id FROM s, cv, v RETURNING id),
                ta AS (INSERT INTO transition_approvals
                         (finding_id, team_id, target_status, justification)
                       SELECT vf.id, g.id, 'suppressed', 'Accepted' FROM vf, g RETURNING id),
                sf AS (INSERT INTO security_findings
                         (project_id, check_type, fingerprint, fingerprint_version,
                          tool_family, rule_id, fingerprint_basis, severity,
                          first_seen_at, last_seen_at)
                       SELECT id, 'sast', repeat('c', 64), 1, 'semgrep', 'r', 'line',
                              'high', now(), now() FROM p RETURNING id)
                SELECT (SELECT id FROM ta), (SELECT id FROM sf)
                """
            )
        ).one()
    approval_id, finding_id = ids

    upgrade("0105")

    with engine.begin() as conn:
        approval = conn.execute(
            sa.text(
                "SELECT finding_id IS NOT NULL, security_finding_id, hold_id, exception_id "
                "FROM transition_approvals WHERE id = :id"
            ),
            {"id": approval_id},
        ).one()
        assert tuple(approval) == (True, None, None, None)
        finding = conn.execute(
            sa.text(
                "SELECT status, reopened_count, resolved_at, active_exception_id "
                "FROM security_findings WHERE id = :id"
            ),
            {"id": finding_id},
        ).one()
        assert tuple(finding) == (None, 0, None, None)
        validated = conn.execute(
            sa.text(
                "SELECT bool_and(convalidated) FROM pg_constraint "
                "WHERE conname = 'ck_transition_approvals_one_subject'"
            )
        ).scalar_one()
        assert validated is True


# ---------------------------------------------------------------------------
# Review fixes: approval guard, active exception scope, scoped target FKs
# ---------------------------------------------------------------------------

_GUARD = "trg_finding_exceptions_approval_guard"
_SCOPE = "trg_security_findings_active_exception_scope"


def _approved(w: World, **over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "status": "approved",
        "approved_at": _NOW,
        "approver_user_id": w.other_user.id,
    }
    row.update(over)
    return row


@pytest.mark.parametrize(
    "over",
    [
        {"requested_by_user_id": None},
        {"approver_user_id": None},
        {"approver_user_id": "requester"},
    ],
    ids=["no-requester", "no-approver", "self"],
)
def test_insert_as_approved_needs_two_different_people(world: World, over: dict[str, Any]) -> None:
    if over.get("approver_user_id") == "requester":
        over = {"approver_user_id": world.user.id}
    _violates(world, _GUARD, lambda: world.exception(**_approved(world, **over)))


def test_insert_as_approved_by_another_person_is_accepted(world: World) -> None:
    _accepts(world, lambda: world.exception(**_approved(world)))


@pytest.mark.parametrize(
    "values",
    [
        {"approver_user_id": None},
        {"approver_user_id": "requester"},
        {"requested_by_user_id": None, "approver_user_id": "other"},
    ],
    ids=["no-approver", "self", "no-requester"],
)
def test_transition_to_approved_needs_two_different_people(
    world: World, values: dict[str, Any]
) -> None:
    exception = world.exception()
    world.s.commit()
    people = {"requester": world.user.id, "other": world.other_user.id}
    values = {k: people.get(v, v) if isinstance(v, str) else v for k, v in values.items()}
    _violates(
        world,
        _GUARD,
        lambda: world.s.execute(
            sa.update(FindingException)
            .where(FindingException.id == exception)
            .values(status="approved", approved_at=_NOW, **values)
        ),
    )


def test_repointing_the_approver_of_an_approved_row_to_the_requester_is_refused(
    world: World,
) -> None:
    exception = world.exception(**_approved(world))
    world.s.commit()
    # The CHECK would also refuse this; the trigger fires first (BEFORE).
    _violates(
        world,
        _GUARD,
        lambda: world.s.execute(
            sa.update(FindingException)
            .where(FindingException.id == exception)
            .values(approver_user_id=world.user.id)
        ),
    )


def test_user_deletion_after_approval_keeps_the_row(world: World) -> None:
    requester, approver = world.make_user(), world.make_user()
    exception = world.exception(
        **_approved(world, requested_by_user_id=requester.id, approver_user_id=approver.id)
    )
    world.s.commit()
    world.s.execute(sa.delete(User).where(User.id.in_([requester.id, approver.id])))
    world.s.commit()
    row = world.s.execute(
        sa.select(
            FindingException.status,
            FindingException.requested_by_user_id,
            FindingException.approver_user_id,
        ).where(FindingException.id == exception)
    ).one()
    assert tuple(row) == ("approved", None, None)
    # A later unrelated update of the same row still passes.
    world.s.execute(
        sa.update(FindingException).where(FindingException.id == exception).values(pauses_sla=True)
    )
    world.s.commit()


def _group(w: World, parent: uuid.UUID | None) -> uuid.UUID:
    suffix = uuid.uuid4().hex[:8]
    group = Team(
        organization_id=w.org.id, name=f"G {suffix}", slug=f"g-{suffix}", parent_group_id=parent
    )
    w.s.add(group)
    w.s.flush()
    return group.id


def _project_in(w: World, group_id: uuid.UUID) -> uuid.UUID:
    suffix = uuid.uuid4().hex[:8]
    project = Project(team_id=group_id, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team")
    w.s.add(project)
    w.s.flush()
    return project.id


def _set_active(w: World, finding: uuid.UUID, exception: uuid.UUID) -> None:
    w.s.execute(
        sa.update(SecurityFinding)
        .where(SecurityFinding.id == finding)
        .values(active_exception_id=exception)
    )


def _group_rule(w: World, group_id: uuid.UUID, **over: Any) -> uuid.UUID:
    return w.exception(scope_kind="group_rule", project_id=None, group_id=group_id, **over)


def test_active_exception_of_the_same_project_is_accepted(world: World) -> None:
    finding = world.finding()
    _accepts(world, lambda: _set_active(world, finding, world.exception()))
    _accepts(
        world,
        lambda: world.finding(active_exception_id=world.exception()),
    )


def test_active_exception_of_another_project_is_refused(world: World) -> None:
    finding = world.finding()
    other = world.exception(project_id=world.other_project.id)
    _violates(world, _SCOPE, lambda: _set_active(world, finding, other))
    other = world.exception(project_id=world.other_project.id)
    _violates(world, _SCOPE, lambda: world.finding(active_exception_id=other))


def test_group_rule_of_the_project_group_or_an_ancestor_is_accepted(world: World) -> None:
    child = _group(world, world.group.id)
    grandchild = _group(world, child)
    project = _project_in(world, grandchild)
    finding = world.finding(project_id=project)
    for group in (grandchild, child, world.group.id):
        _set_active(world, finding, _group_rule(world, group))
        world.s.flush()
    world.s.rollback()


@pytest.mark.parametrize("where", ["descendant", "sibling", "other-root"])
def test_group_rule_outside_the_project_tree_is_refused(world: World, where: str) -> None:
    child = _group(world, world.group.id)
    project = _project_in(world, child)
    finding = world.finding(project_id=project)
    group = {
        "descendant": lambda: _group(world, child),
        "sibling": lambda: _group(world, world.group.id),
        "other-root": lambda: _group(world, None),
    }[where]()
    exception = _group_rule(world, group)
    _violates(world, _SCOPE, lambda: _set_active(world, finding, exception))


def test_active_exception_of_another_gate_is_refused(world: World) -> None:
    finding = world.finding()
    exception = world.exception(check_type="iac")
    _violates(world, _SCOPE, lambda: _set_active(world, finding, exception))


def test_finding_scope_exception_covers_only_its_finding(world: World) -> None:
    first, second = world.finding(), world.finding()
    exception = world.exception(scope_kind="finding", rule_id=None, security_finding_id=first)
    world.s.commit()
    _accepts(world, lambda: _set_active(world, first, exception))
    _violates(world, _SCOPE, lambda: _set_active(world, second, exception))


def test_target_hold_must_be_of_the_same_unit(world: World) -> None:
    hold = world.hold(unit_id=world.unit())
    _violates(
        world,
        "fk_security_finding_targets_hold",
        lambda: world.target(unit_id=world.unit(), state="held", hold_reason="drop", hold_id=hold),
    )


def test_target_evidence_run_must_be_of_the_same_project(world: World) -> None:
    run = world.run(project_id=world.other_project.id)
    _violates(
        world,
        "fk_security_finding_targets_evidence_run",
        lambda: world.target(evidence_run_id=run),
    )


def test_evidence_run_fk_clears_only_its_own_column(sync_session: Session) -> None:
    definition = sync_session.execute(
        sa.text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conname = 'fk_security_finding_targets_evidence_run'"
        )
    ).scalar_one()
    assert "(evidence_run_id, project_id, check_type)" in definition
    assert definition.endswith("ON DELETE SET NULL (evidence_run_id)"), definition
