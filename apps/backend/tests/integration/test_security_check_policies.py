# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0121 and the per-gate policy resolver (stage 4-04), on Postgres.

What this pins:

* Schema: the live CHECKs carry exactly the vocabularies, which are the
  strictness orders of ``services.policy_strictness`` (hardening rule 2);
  one row per (organization, group, gate) and one organization row per gate;
  a group row cannot name another organization's group; model and database
  agree on columns and constraint names; every FK has a leading index.
* Resolution through the real database, async and sync alike: no rows give
  today's SCA gate and observe elsewhere; a group looser than its
  organization resolves to the organization's value field by field; the
  nearest group wins over a farther one; ``sources`` names the row in force;
  with ``GROUP_CASCADE_ENABLED`` off ancestors no longer reach a project but
  the organization floor still does; reparenting a group changes the
  answer (rule 5); another organization's rows never reach a project.
* Golden: with no rows, ``evaluate_gate`` blocks on an open critical and
  passes with only lower severities (the SCA default ``critical``/``block``),
  and writing policy rows changes no ``GateResult`` byte, because nothing
  wires the resolver into the gate before unit 4-08.

Each refusal names the constraint that fired (rule 7).
"""

from __future__ import annotations

import dataclasses
import json
import re
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import cast, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from models import (
    Base,
    ComponentVersion,
    Organization,
    Project,
    ScanComponent,
    SecurityCheckPolicy,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from models import security_check_vocab as vocab
from services import policy_strictness as ps
from services.policy_gate import GateResult, evaluate_gate
from services.security_check_policy import (
    CheckFieldSource,
    ResolvedCheckPolicy,
    resolve_check_policies,
    resolve_check_policies_sync,
    resolve_check_policy,
)
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import AXIOS, MINIMIST
from tests.integration._sca_verdict_world import World as ScaWorld

pytestmark = pytest.mark.integration

TABLE = "security_check_policies"
T = SecurityCheckPolicy.__table__

VOCAB_CASES: dict[str, tuple[str, tuple[str, ...]]] = {
    "ck_security_check_policies_check_type": ("check_type", vocab.CHECK_TYPE_VALUES),
    "ck_security_check_policies_block_severity": (
        "block_severity",
        vocab.CHECK_POLICY_BLOCK_SEVERITY_VALUES,
    ),
    "ck_security_check_policies_enforcement_mode": (
        "enforcement_mode",
        vocab.CHECK_POLICY_ENFORCEMENT_MODE_VALUES,
    ),
    "ck_security_check_policies_missing_run_mode": (
        "missing_run_mode",
        vocab.CHECK_POLICY_MISSING_RUN_MODE_VALUES,
    ),
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


class World:
    """An organization with ``root > child > grandchild`` and ``root >
    sibling``, a project in each, and a second organization with its own
    group and project."""

    def __init__(self, session: Session) -> None:
        self.s = session
        self.orgs: list[uuid.UUID] = []
        self.org = self.make_org()
        self.other_org = self.make_org()
        self.root = self.group(self.org)
        self.child = self.group(self.org, parent=self.root)
        self.grandchild = self.group(self.org, parent=self.child)
        self.sibling = self.group(self.org, parent=self.root)
        self.foreign_root = self.group(self.other_org)
        self.p_root = self.project(self.root)
        self.p_child = self.project(self.child)
        self.p_grandchild = self.project(self.grandchild)
        self.p_foreign = self.project(self.foreign_root)
        session.commit()

    def make_org(self) -> uuid.UUID:
        suffix = uuid.uuid4().hex[:10]
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        self.s.add(org)
        self.s.flush()
        self.orgs.append(org.id)
        return org.id

    def group(self, org: uuid.UUID, parent: uuid.UUID | None = None) -> uuid.UUID:
        suffix = uuid.uuid4().hex[:10]
        group = Team(
            organization_id=org, name=f"G {suffix}", slug=f"g-{suffix}", parent_group_id=parent
        )
        self.s.add(group)
        self.s.flush()
        return group.id

    def project(self, group: uuid.UUID) -> uuid.UUID:
        suffix = uuid.uuid4().hex[:10]
        project = Project(team_id=group, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team")
        self.s.add(project)
        self.s.flush()
        return project.id

    def policy(
        self,
        group: uuid.UUID | None,
        check_type: str = "sast",
        *,
        org: uuid.UUID | None = None,
        commit: bool = True,
        **fields: str | None,
    ) -> uuid.UUID:
        row: dict[str, Any] = {
            "organization_id": org or self.org,
            "group_id": group,
            "check_type": check_type,
            **fields,
        }
        new_id = self.s.execute(sa.insert(T).values(**row).returning(T.c.id)).scalar_one()
        if commit:
            self.s.commit()
        return new_id  # type: ignore[no-any-return]

    def reparent(self, group: uuid.UUID, parent: uuid.UUID) -> None:
        self.s.execute(
            sa.update(Team.__table__)
            .where(Team.__table__.c.id == group)
            .values(parent_group_id=parent)
        )
        self.s.commit()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    w = World(sync_session)
    yield w
    sync_session.rollback()
    sync_session.execute(sa.delete(Organization).where(Organization.id.in_(w.orgs)))
    sync_session.commit()


@pytest.fixture
def resolve(world: World, db_factory: async_sessionmaker[Any]) -> Callable[[uuid.UUID, str], Any]:
    """Resolve through both the async and the sync read; they must agree."""

    async def run(project_id: uuid.UUID, check_type: str = "sast") -> ResolvedCheckPolicy:
        async with db_factory() as session:
            single = await resolve_check_policy(session, project_id, check_type)
            every = await resolve_check_policies(session, project_id)
        world.s.rollback()
        sync = resolve_check_policies_sync(world.s, project_id)
        world.s.rollback()
        assert every[check_type] == single
        assert sync == every
        return single

    return run


def _violates(world: World, constraint: str, action: Callable[[], object]) -> None:
    with pytest.raises(IntegrityError) as excinfo:
        action()
        world.s.flush()
    world.s.rollback()
    fired = getattr(getattr(excinfo.value.orig, "diag", None), "constraint_name", None)
    assert fired == constraint, f"expected {constraint}, got {fired}: {excinfo.value.orig}"


def _constraint_defs(session: Session) -> dict[str, str]:
    rows = session.execute(
        sa.text(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE contype = 'c' AND conrelid::regclass::text = :t"
        ),
        {"t": TABLE},
    ).all()
    return {name: definition for name, definition in rows}


def _values(resolved: ResolvedCheckPolicy) -> tuple[str, str, str]:
    return (resolved.block_severity, resolved.enforcement_mode, resolved.missing_run_mode)


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_live_check_lists_exactly_the_vocabulary(sync_session: Session, name: str) -> None:
    definition = _constraint_defs(sync_session)[name]
    literals = set(re.findall(r"'([^']*)'::(?:character varying|text)", definition))
    column, values = VOCAB_CASES[name]
    assert literals == set(values), definition
    if column != "check_type":
        order = ps.STRICTNESS[column]
        assert isinstance(order, ps.RankedOrder)
        assert literals == set(order.loosest_first)


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_every_value_is_accepted_and_an_unknown_one_refused(world: World, name: str) -> None:
    column, values = VOCAB_CASES[name]
    for value in values:
        if column == "check_type":
            world.policy(None, value, commit=False)
        else:
            world.policy(world.root, "sast", commit=False, **{column: value})
            world.s.rollback()
    world.s.rollback()
    if column == "check_type":
        _violates(world, name, lambda: world.policy(None, "fuzzing", commit=False))
    else:
        _violates(world, name, lambda: world.policy(None, commit=False, **{column: "bogus"}))


def test_policy_columns_may_be_null(world: World) -> None:
    world.policy(world.root, "sca", commit=False)
    world.s.rollback()


def test_one_row_per_group_and_gate(world: World) -> None:
    world.policy(world.root, "sast")
    world.policy(world.root, "iac")
    _violates(
        world,
        "uq_security_check_policies_org_group_check",
        lambda: world.policy(world.root, "sast", commit=False),
    )


def test_one_organization_row_per_gate(world: World) -> None:
    world.policy(None, "sast")
    world.policy(None, "iac")
    world.policy(None, "sast", org=world.other_org)
    _violates(
        world,
        "uq_security_check_policies_org_default",
        lambda: world.policy(None, "sast", commit=False),
    )


def test_a_group_row_cannot_name_another_organizations_group(world: World) -> None:
    _violates(
        world,
        "fk_security_check_policies_group",
        lambda: world.policy(world.foreign_root, commit=False),
    )


def test_deleting_a_group_removes_its_rows(world: World) -> None:
    row = world.policy(world.grandchild, enforcement_mode="block")
    world.s.execute(sa.delete(Project).where(Project.id == world.p_grandchild))
    world.s.execute(sa.delete(Team).where(Team.id == world.grandchild))
    world.s.commit()
    assert world.s.execute(select(T.c.id).where(T.c.id == row)).first() is None


def test_check_constraint_names_match_the_model(sync_session: Session) -> None:
    declared = {
        c.name for c in Base.metadata.tables[TABLE].constraints if isinstance(c, sa.CheckConstraint)
    }
    assert set(_constraint_defs(sync_session)) == declared


def test_columns_match_the_model(sync_session: Session) -> None:
    rows = sync_session.execute(
        sa.text(
            "SELECT column_name, is_nullable FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = :t"
        ),
        {"t": TABLE},
    ).all()
    live = {name: nullable == "YES" for name, nullable in rows}
    declared = {c.name: bool(c.nullable) for c in Base.metadata.tables[TABLE].columns}
    assert live == declared


def test_indexes_match_the_model(sync_session: Session) -> None:
    """Names, columns, uniqueness and the partial predicate, so a model edit
    that the migration did not make (or the reverse) is caught."""
    rows = sync_session.execute(
        sa.text(
            "SELECT i.relname, ix.indisunique, pg_get_expr(ix.indpred, ix.indrelid), "
            "array(SELECT a.attname FROM unnest(ix.indkey) WITH ORDINALITY k(n, o) "
            "JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.n ORDER BY k.o) "
            "FROM pg_index ix JOIN pg_class i ON i.oid = ix.indexrelid "
            "WHERE ix.indrelid = CAST(:t AS regclass) AND NOT ix.indisprimary "
            "AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = ix.indexrelid)"
        ),
        {"t": TABLE},
    ).all()
    live = {name: (unique, pred, tuple(cols)) for name, unique, pred, cols in rows}
    declared = {}
    for index in Base.metadata.tables[TABLE].indexes:
        where = index.dialect_options["postgresql"]["where"]
        declared[index.name] = (
            bool(index.unique),
            f"({where.text})" if where is not None else None,
            tuple(c.name for c in index.columns),
        )
    assert live == declared


def test_every_foreign_key_has_a_leading_index(sync_session: Session) -> None:
    inspector = sa.inspect(sync_session.connection())
    leading = {tuple(i["column_names"][:1]) for i in inspector.get_indexes(TABLE)}
    leading |= {tuple(u["column_names"][:1]) for u in inspector.get_unique_constraints(TABLE)}
    fks = inspector.get_foreign_keys(TABLE)
    assert len(fks) == 3, fks
    unindexed = [fk["constrained_columns"][0] for fk in fks]
    assert [c for c in unindexed if (c,) not in leading] == []


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


async def test_no_rows_is_todays_sca_gate_and_observe_elsewhere(
    world: World, resolve: Callable[..., Any]
) -> None:
    for check_type in vocab.CHECK_TYPE_VALUES:
        resolved = await resolve(world.p_grandchild, check_type)
        expected_mode = "block" if check_type == "sca" else "observe"
        assert _values(resolved) == ("critical", expected_mode, "failed"), check_type
        assert set(resolved.sources.values()) == {CheckFieldSource(origin="default")}
        assert resolved.chain == (world.grandchild, world.child, world.root)


async def test_group_looser_than_organization_resolves_to_the_organization_per_field(
    world: World, resolve: Callable[..., Any]
) -> None:
    world.policy(None, block_severity="high", enforcement_mode="block", missing_run_mode="failed")
    world.policy(
        world.child,
        block_severity="critical",
        enforcement_mode="observe",
        missing_run_mode="pending",
    )
    resolved = await resolve(world.p_grandchild)
    assert _values(resolved) == ("high", "block", "failed")
    floored = CheckFieldSource(origin="organization", floored_group_id=world.child)
    assert dict(resolved.sources) == {
        "block_severity": floored,
        "enforcement_mode": floored,
        "missing_run_mode": floored,
        # Unit 4-23: no row decides it, so no priority threshold.
        "block_priority": CheckFieldSource(origin="default"),
    }


async def test_group_stricter_than_organization_wins(
    world: World, resolve: Callable[..., Any]
) -> None:
    world.policy(None, block_severity="high", enforcement_mode="warn")
    world.policy(world.child, block_severity="low", enforcement_mode="block")
    resolved = await resolve(world.p_grandchild)
    assert _values(resolved) == ("low", "block", "failed")
    assert resolved.sources["block_severity"] == CheckFieldSource(
        origin="group", group_id=world.child
    )
    assert resolved.sources["missing_run_mode"] == CheckFieldSource(origin="default")


async def test_a_group_cannot_turn_sca_down_without_an_organization_row(
    world: World, resolve: Callable[..., Any]
) -> None:
    world.policy(world.grandchild, "sca", enforcement_mode="observe", block_severity="critical")
    resolved = await resolve(world.p_grandchild, "sca")
    assert resolved.enforcement_mode == "block"
    assert resolved.sources["enforcement_mode"] == CheckFieldSource(
        origin="default", floored_group_id=world.grandchild
    )
    # The organization may: it is the floor.
    world.policy(None, "sca", enforcement_mode="observe")
    assert (await resolve(world.p_grandchild, "sca")).enforcement_mode == "observe"


async def test_nearest_group_wins_over_a_farther_one(
    world: World, resolve: Callable[..., Any]
) -> None:
    world.policy(world.root, block_severity="info", enforcement_mode="block")
    world.policy(world.grandchild, block_severity="high")
    resolved = await resolve(world.p_grandchild)
    assert resolved.block_severity == "high"
    assert resolved.sources["block_severity"] == CheckFieldSource(
        origin="group", group_id=world.grandchild
    )
    # The nearer row left enforcement_mode NULL, so the root's value reaches it.
    assert resolved.enforcement_mode == "block"
    assert resolved.sources["enforcement_mode"] == CheckFieldSource(
        origin="group", group_id=world.root
    )
    # A project higher up sees only its own chain.
    assert (await resolve(world.p_root)).block_severity == "info"


async def test_rows_of_other_gates_do_not_reach(world: World, resolve: Callable[..., Any]) -> None:
    world.policy(None, "iac", enforcement_mode="block")
    world.policy(world.grandchild, "iac", block_severity="info")
    resolved = await resolve(world.p_grandchild, "sast")
    assert _values(resolved) == ("critical", "observe", "failed")


async def test_cascade_off_drops_ancestors_but_keeps_the_organization_floor(
    world: World, resolve: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    world.policy(None, missing_run_mode="failed", block_severity="high")
    world.policy(world.child, enforcement_mode="block")
    world.policy(world.grandchild, block_severity="critical", missing_run_mode="pending")

    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    on = await resolve(world.p_grandchild)
    assert _values(on) == ("high", "block", "failed")

    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    off = await resolve(world.p_grandchild)
    assert off.chain == (world.grandchild,)
    # The child's block no longer reaches; the organization floor still does.
    assert _values(off) == ("high", "observe", "failed")
    assert off.sources["block_severity"] == CheckFieldSource(
        origin="organization", floored_group_id=world.grandchild
    )
    # A row on the project's own group still applies.
    world.policy(world.grandchild, "iac", enforcement_mode="warn")
    assert (await resolve(world.p_grandchild, "iac")).enforcement_mode == "warn"


async def test_reparenting_a_group_changes_the_resolution(
    world: World, resolve: Callable[..., Any]
) -> None:
    world.policy(world.child, enforcement_mode="block")
    before = await resolve(world.p_grandchild)
    assert before.enforcement_mode == "block"

    world.reparent(world.grandchild, world.sibling)
    after = await resolve(world.p_grandchild)
    assert after.chain == (world.grandchild, world.sibling, world.root)
    assert after.enforcement_mode == "observe"
    assert after.sources["enforcement_mode"] == CheckFieldSource(origin="default")

    world.policy(world.sibling, enforcement_mode="warn")
    assert (await resolve(world.p_grandchild)).enforcement_mode == "warn"


async def test_another_organizations_rows_never_reach(
    world: World, resolve: Callable[..., Any]
) -> None:
    for check_type in vocab.CHECK_TYPE_VALUES:
        world.policy(
            None,
            check_type,
            org=world.other_org,
            block_severity="info",
            enforcement_mode="block",
            missing_run_mode="failed",
        )
        world.policy(world.foreign_root, check_type, org=world.other_org, enforcement_mode="block")
    for check_type in vocab.CHECK_TYPE_VALUES:
        resolved = await resolve(world.p_grandchild, check_type)
        assert resolved.block_severity == "critical", check_type
        assert set(resolved.sources.values()) == {CheckFieldSource(origin="default")}
    # And the other organization's project does see them.
    assert (await resolve(world.p_foreign, "sast")).enforcement_mode == "block"


async def test_commit_status_mode_is_capped_for_gates_other_than_sca(
    world: World, resolve: Callable[..., Any]
) -> None:
    for check_type in vocab.CHECK_TYPE_VALUES:
        world.policy(None, check_type, enforcement_mode="block")
    for check_type in vocab.CHECK_TYPE_VALUES:
        resolved = await resolve(world.p_child, check_type)
        assert resolved.enforcement_mode == "block"
        capped = check_type != "sca"
        assert resolved.commit_status_enforcement_mode == ("observe" if capped else "block")
        assert (resolved.commit_status_observe_reason is not None) is capped


async def test_a_session_holding_the_row_sees_a_tightening_committed_elsewhere(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Session 1 has the organization row in its identity map; session 2
    tightens it and commits; session 1, in the same transaction, must
    resolve the committed value, not the copy it holds."""
    row_id = world.policy(None, enforcement_mode="observe")
    tighten = sa.update(T).where(T.c.id == row_id)

    async with db_factory() as reader:
        held = (
            await reader.execute(
                select(SecurityCheckPolicy).where(SecurityCheckPolicy.id == row_id)
            )
        ).scalar_one()
        assert held.enforcement_mode == "observe"
        before = await resolve_check_policy(reader, world.p_child, "sast")
        assert before.enforcement_mode == "observe"
        world.s.execute(tighten.values(enforcement_mode="block"))
        world.s.commit()
        after = await resolve_check_policy(reader, world.p_child, "sast")
        assert after.enforcement_mode == "block"
        assert after.sources["enforcement_mode"] == CheckFieldSource(origin="organization")
        await reader.rollback()

    with Session(bind=world.s.get_bind()) as sync_reader:
        held_sync = sync_reader.get(SecurityCheckPolicy, row_id)
        assert held_sync is not None and held_sync.enforcement_mode == "block"
        world.s.execute(tighten.values(enforcement_mode="warn", block_severity="info"))
        world.s.commit()
        resolved = resolve_check_policies_sync(sync_reader, world.p_child, ["sast"])["sast"]
        assert (resolved.enforcement_mode, resolved.block_severity) == ("warn", "info")
        sync_reader.rollback()


async def test_a_missing_project_resolves_to_the_defaults(
    world: World, resolve: Callable[..., Any]
) -> None:
    resolved = await resolve(uuid.uuid4(), "sca")
    assert _values(resolved) == ("critical", "block", "failed")
    assert resolved.chain == ()


# ---------------------------------------------------------------------------
# Golden: today's SCA gate is unchanged
# ---------------------------------------------------------------------------

_EPOCH = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def _gate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # Every setting evaluate_gate reads from the environment, so the
    # expected results below are the built-in defaults' answer.
    for name in (
        "GATE_EOL_ENABLED",
        "GATE_EOL_ON_MISSING_DATA",
        "GATE_EPSS_ON_MISSING_DATA",
        "GATE_EPSS_THRESHOLD",
        "GATE_INCOMPLETE_SCAN_ENABLED",
        "GATE_INCOMPLETE_SCAN_ON_UNKNOWN",
        "GATE_KEV_ENABLED",
        "GATE_KEV_ON_MISSING_DATA",
        "GATE_MALICIOUS_ENABLED",
        "GATE_REACHABLE_CRITICAL_ONLY",
    ):
        monkeypatch.delenv(name, raising=False)


async def _gate(
    factory: async_sessionmaker[Any], project_id: uuid.UUID, scan_id: uuid.UUID
) -> GateResult:
    async with factory() as session:
        result = await evaluate_gate(session, project_id, scan_id=scan_id)
        await session.rollback()
    return dataclasses.replace(result, evaluated_at=_EPOCH)


def _normalised(result: GateResult) -> dict[str, Any]:
    """The result without the fields that differ per run (ids, clock)."""
    values = dataclasses.asdict(result)
    for volatile in ("project_id", "scan_id", "evaluated_at"):
        values.pop(volatile)
    return values


#: The malicious verdict columns on the shared catalog row. The gate reports
#: ``malicious_scan_assessed`` from them, and the rows are keyed by purl, so a
#: scan earlier in the same run (a real ``scan_source_task`` over the same npm
#: report stamps them ``clear``) would change the answer here.
_MALICIOUS_COLUMNS = (
    ComponentVersion.malicious_state,
    ComponentVersion.malicious_id,
    ComponentVersion.malicious_source,
    ComponentVersion.malicious_evaluated_at,
)


def _pin_unassessed(session: Session, scan_ids: list[uuid.UUID]) -> list[Any]:
    """Clear the malicious verdict on the scans' catalog rows; return what was there.

    The golden values were captured with these rows never assessed, so the
    test sets that state itself rather than inherit whatever ran before it.
    """
    on_scans = select(ScanComponent.component_version_id).where(ScanComponent.scan_id.in_(scan_ids))
    saved = list(
        session.execute(
            select(ComponentVersion.id, *_MALICIOUS_COLUMNS).where(
                ComponentVersion.id.in_(on_scans)
            )
        ).all()
    )
    session.execute(
        sa.update(ComponentVersion)
        .where(ComponentVersion.id.in_(on_scans))
        .values({column.key: None for column in _MALICIOUS_COLUMNS})
    )
    return saved


def _restore_malicious(session: Session, saved: list[Any]) -> None:
    for row in saved:
        session.execute(
            sa.update(ComponentVersion)
            .where(ComponentVersion.id == row.id)
            .values({column.key: row._mapping[column.key] for column in _MALICIOUS_COLUMNS})
        )


def _bytes(result: GateResult) -> bytes:
    return json.dumps(dataclasses.asdict(result), default=str, sort_keys=True).encode()


def _severities(session: Session, scan_id: uuid.UUID) -> set[str]:
    rows = session.execute(
        select(cast(Vulnerability.severity, sa.String))
        .join(VulnerabilityFinding, VulnerabilityFinding.vulnerability_id == Vulnerability.id)
        .where(VulnerabilityFinding.scan_id == scan_id)
        .group_by(Vulnerability.severity)
        .having(func.count() > 0)
    ).scalars()
    return set(rows)


#: ``evaluate_gate`` on origin/main (b46c6f89) for the captured report under
#: the built-in settings, without the per-run fields. Written out, so a change
#: that moved the gate and the resolver together still fails here.
_GATE_DEFAULTS: dict[str, Any] = {
    "component_outcome": None,
    "eol_gate_count": 0,
    "eol_gate_enabled": False,
    "eol_on_missing_data": "allow",
    "eol_outcome": "not_configured",
    "epss_gate_count": 0,
    # Only counted while DEPENDENCY_SCOPE_EXCLUDED_ENABLED is on.
    "excluded_component_count": None,
    "epss_on_missing_data": "allow",
    "epss_outcome": "not_configured",
    "epss_threshold": None,
    "forbidden_license_count": 0,
    "incomplete_scan_basis": None,
    "incomplete_scan_gate_enabled": False,
    "incomplete_scan_on_unknown": "allow",
    "incomplete_scan_outcome": "not_configured",
    "kev_gate_count": 0,
    "kev_gate_enabled": False,
    "kev_on_missing_data": "allow",
    "kev_outcome": "not_configured",
    "malicious_component_count": 0,
    "malicious_gate_enforced": True,
    "malicious_scan_assessed": False,
    "matched_eol_count": 0,
    "reachable_critical_cve_count": 0,
    "reachable_gate_enforced": False,
    "reachable_relaxation_applied": False,
    # Only of a scan that is judged on an earlier source match.
    "source_match": None,
}
EXPECTED_WITH_CRITICAL = {
    **_GATE_DEFAULTS,
    "gate": "fail",
    "critical_cve_count": 1,
    "reason": "1 critical CVE detected",
}
EXPECTED_BELOW_CRITICAL = {
    **_GATE_DEFAULTS,
    "gate": "pass",
    "critical_cve_count": 0,
    "reason": None,
}


async def test_golden_sca_gate_matches_the_default_and_ignores_policy_rows(
    sync_session: Session, db_factory: async_sessionmaker[Any], _gate_env: None
) -> None:
    sca = ScaWorld(sync_session)
    org_id = sync_session.execute(
        select(Team.organization_id).where(Team.id == sca.group.id)
    ).scalar_one()
    saved: list[Any] = []
    try:
        with_critical = sca.scan(ref="main")
        sca.persist(with_critical)
        below_critical = sca.scan(ref="main")
        sca.persist(below_critical, drop={MINIMIST})
        high_only = sca.scan(ref="main")
        sca.persist(high_only, drop={MINIMIST, AXIOS})
        saved = _pin_unassessed(sync_session, [with_critical, below_critical, high_only])
        sync_session.commit()

        async with db_factory() as session:
            policy = await resolve_check_policy(session, sca.project.id, "sca")
        assert (policy.block_severity, policy.enforcement_mode) == ("critical", "block")

        # The default says: block at critical. The gate does exactly that,
        # pinned from both sides: one critical fails, a highest of high passes.
        assert _severities(sync_session, with_critical) == {"critical", "high", "medium", "low"}
        assert _severities(sync_session, below_critical) == {"high", "medium", "low"}
        assert _severities(sync_session, high_only) == {"high", "medium"}
        sync_session.rollback()
        fail = await _gate(db_factory, sca.project.id, with_critical)
        passing = await _gate(db_factory, sca.project.id, below_critical)
        high_passing = await _gate(db_factory, sca.project.id, high_only)
        assert _normalised(fail) == EXPECTED_WITH_CRITICAL
        assert _normalised(passing) == EXPECTED_BELOW_CRITICAL
        assert _normalised(high_passing) == EXPECTED_BELOW_CRITICAL

        # Rows that would loosen and tighten SCA change no byte of the verdict.
        for group_id, fields in (
            (None, {"block_severity": "info", "enforcement_mode": "observe"}),
            (sca.group.id, {"block_severity": "info", "missing_run_mode": "pending"}),
        ):
            sync_session.execute(
                sa.insert(T).values(
                    organization_id=org_id, group_id=group_id, check_type="sca", **fields
                )
            )
        sync_session.commit()
        assert _bytes(await _gate(db_factory, sca.project.id, with_critical)) == _bytes(fail)
        assert _bytes(await _gate(db_factory, sca.project.id, below_critical)) == _bytes(passing)
        assert _bytes(await _gate(db_factory, sca.project.id, high_only)) == _bytes(high_passing)
    finally:
        sync_session.rollback()
        _restore_malicious(sync_session, saved)
        sync_session.execute(sa.delete(Organization).where(Organization.id == org_id))
        sync_session.commit()
