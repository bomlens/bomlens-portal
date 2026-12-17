# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0110 (stage 2b-01) against a real database.

What this pins:

* The new columns, CHECKs and indexes match the models, every new constraint
  is validated, and the delete rules are the ones the plan names (RESTRICT on
  the scan link, SET NULL on the portal observation scan).
* Each new CHECK rejects a row that breaks only it, by name (rule 7), and
  accepts the shapes stage 2b writes.
* The link between a scan's snapshot row and its identity row stays inside
  one project and the gate of the scan's kind on every path that could move
  either side: linking, re-pointing the row to another scan, moving the
  identity row, changing the scan. The portal observation scan likewise.
* Deleting a project or an organization still removes everything; deleting
  a linked identity row alone is refused; deleting a scan frees it.
* The write ban function is attached by migration 0114, once, as a row
  trigger before insert or update, and refuses writes to the moved columns of
  a cut-over pair (unit 2b-12).
* ``open_condition`` for each gate, across gates, the Python twin and the
  rebuilt partial index predicate select the same rows, and the index serves
  every gate's condition.
* An upgrade from 0109 over stage 2a rows keeps them valid, and an empty
  database upgrades to head.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from models import (
    Base,
    Organization,
    Project,
    SecurityCheckJudgmentState,
    SecurityFinding,
    Team,
    VulnerabilityFinding,
)
from models import security_finding_vocab as vocab
from models.security_check import VEX_ORIGIN_MAX_BYTES
from models.security_check_vocab import CHECK_TYPE_VALUES
from services.security_check_self_scan import CHECK_TYPE_BY_SCAN_KIND
from services.security_finding_sla import is_open, open_condition
from tests._db_required import BACKEND_ROOT, migrate_to_head

pytestmark = pytest.mark.integration

TABLES = ("security_findings", "vulnerability_findings", "security_check_judgment_states")
LINK = "trg_vulnerability_findings_security_finding_scope"
PORTAL = "trg_security_findings_portal_scan_scope"
BAN = "trg_vulnerability_findings_cutover_verdict_write"

NEW_CONSTRAINTS = (
    "ck_security_findings_resolution_context",
    "ck_security_findings_observed_by",
    "ck_security_findings_vex_origin_size",
    "ck_security_findings_verdict_package_only",
    "ck_security_findings_portal_package_only",
    "ck_security_findings_portal_seen_pair",
    "fk_security_findings_portal_last_seen_scan",
    "fk_vulnerability_findings_security_finding",
    "ck_security_check_judgment_states_cutover_package_only",
)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


# ---------------------------------------------------------------------------
# Row builders
# ---------------------------------------------------------------------------


class World:
    """An organization, a group and two projects, committed, with builders."""

    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        self.org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(self.org)
        session.flush()
        self.group = Team(organization_id=self.org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(self.group)
        session.flush()
        self.project = Project(
            team_id=self.group.id, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team"
        )
        self.other_project = Project(
            team_id=self.group.id, name=f"O {suffix}", slug=f"o-{suffix}", visibility="team"
        )
        session.add_all([self.project, self.other_project])
        session.commit()

    def _one(self, sql: str, **params: Any) -> Any:
        return self.s.execute(sa.text(sql), params).scalar_one()

    def scan(self, kind: str = "source", project: Project | None = None) -> uuid.UUID:
        return self._one(  # type: ignore[no-any-return]
            "INSERT INTO scans (project_id, kind) VALUES (:p, CAST(:k AS scan_kind)) RETURNING id",
            p=(project or self.project).id,
            k=kind,
        )

    def finding(self, **over: Any) -> uuid.UUID:
        now = datetime.now(tz=UTC)
        check_type = over.get("check_type", "sca")
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": check_type,
            "fingerprint": uuid.uuid4().hex * 2,
            "fingerprint_version": 1,
            "tool_family": None if check_type in vocab.PACKAGE_CHECK_TYPES else "semgrep",
            "rule_id": "CVE-2026-0001",
            "fingerprint_basis": "package" if check_type in vocab.PACKAGE_CHECK_TYPES else "line",
            "severity": "high",
            "first_seen_at": now,
            "last_seen_at": now,
        }
        row.update(over)
        table = SecurityFinding.__table__
        return self.s.execute(  # type: ignore[no-any-return]
            sa.insert(table).values(**row).returning(table.c.id)
        ).scalar_one()

    def snapshot(self, scan_id: uuid.UUID, **over: Any) -> uuid.UUID:
        tag = uuid.uuid4().hex
        component = self._one(
            "INSERT INTO components (package_type, name, purl) "
            "VALUES ('npm', :n, :p) RETURNING id",
            n=f"pkg-{tag}",
            p=f"pkg:npm/pkg-{tag}",
        )
        version = self._one(
            "INSERT INTO component_versions (component_id, version, purl_with_version) "
            "VALUES (:c, '1.0.0', :p) RETURNING id",
            c=component,
            p=f"pkg:npm/pkg-{tag}@1.0.0",
        )
        vulnerability = self._one(
            "INSERT INTO vulnerabilities (external_id, source, severity) "
            "VALUES (:e, 'nvd', 'high') RETURNING id",
            e=f"CVE-T-{tag[:20]}",
        )
        row = {
            "scan_id": scan_id,
            "component_version_id": version,
            "vulnerability_id": vulnerability,
            **over,
        }
        table = VulnerabilityFinding.__table__
        return self.s.execute(  # type: ignore[no-any-return]
            sa.insert(table).values(**row).returning(table.c.id)
        ).scalar_one()

    def link(self, snapshot_id: uuid.UUID, finding_id: uuid.UUID | None) -> None:
        self.s.execute(
            sa.update(VulnerabilityFinding)
            .where(VulnerabilityFinding.id == snapshot_id)
            .values(security_finding_id=finding_id)
        )
        self.s.flush()

    def state(self, check_type: str = "sca", **over: Any) -> None:
        table = SecurityCheckJudgmentState.__table__
        self.s.execute(
            sa.insert(table).values(project_id=self.project.id, check_type=check_type, **over)
        )


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    w = World(sync_session)
    yield w
    sync_session.rollback()
    sync_session.execute(sa.delete(Organization).where(Organization.id == w.org.id))
    sync_session.commit()


def _fired(excinfo: pytest.ExceptionInfo[IntegrityError]) -> str | None:
    return getattr(getattr(excinfo.value.orig, "diag", None), "constraint_name", None)


def _violates(world: World, constraint: str, action: Callable[[], object]) -> None:
    """``action`` fails, and exactly ``constraint`` refused it."""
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


# ---------------------------------------------------------------------------
# Live definitions vs the models
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("table", TABLES)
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


@pytest.mark.parametrize("table", TABLES)
def test_check_constraint_names_match_the_models(sync_session: Session, table: str) -> None:
    live = set(
        sync_session.execute(
            sa.text(
                "SELECT conname FROM pg_constraint WHERE contype = 'c' "
                "AND conrelid = CAST(:t AS regclass)"
            ),
            {"t": table},
        ).scalars()
    )
    declared = {
        c.name for c in Base.metadata.tables[table].constraints if isinstance(c, sa.CheckConstraint)
    }
    assert live == declared


def test_every_new_constraint_is_validated(sync_session: Session) -> None:
    rows: dict[str, Any] = dict(
        sync_session.execute(
            sa.text("SELECT conname, convalidated FROM pg_constraint WHERE conname = ANY(:n)"),
            {"n": list(NEW_CONSTRAINTS)},
        ).all()
    )
    assert rows == dict.fromkeys(NEW_CONSTRAINTS, True)


def test_delete_rules_of_the_new_foreign_keys(sync_session: Session) -> None:
    rules: dict[str, Any] = dict(
        sync_session.execute(
            sa.text(
                "SELECT conname, (confdeltype::text, condeferrable, condeferred) "
                "FROM pg_constraint WHERE conname IN "
                "('fk_vulnerability_findings_security_finding', "
                "'fk_security_findings_portal_last_seen_scan')"
            )
        ).all()
    )
    # NO ACTION checked at commit: a cascade delete of a project does not
    # depend on the order of the RI triggers; SET NULL clears only the scan.
    assert {k: tuple(v.strip("()").split(",")) for k, v in rules.items()} == {
        "fk_vulnerability_findings_security_finding": ("a", "t", "t"),
        "fk_security_findings_portal_last_seen_scan": ("n", "f", "f"),
    }


def test_the_new_foreign_keys_have_a_leading_index(sync_session: Session) -> None:
    inspector = sa.inspect(sync_session.connection())
    for table, column in (
        ("vulnerability_findings", "security_finding_id"),
        ("security_findings", "portal_last_seen_scan_id"),
    ):
        leading = {i["column_names"][0] for i in inspector.get_indexes(table)}
        assert column in leading, (table, column)


def test_live_vocabulary_checks(sync_session: Session) -> None:
    defs: dict[str, Any] = dict(
        sync_session.execute(
            sa.text(
                "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname IN ('ck_security_findings_resolution_context', "
                "'ck_security_findings_observed_by')"
            )
        ).all()
    )
    import re

    def literals(name: str) -> set[str]:
        return set(re.findall(r"'([^']*)'::character varying", defs[name]))

    assert literals("ck_security_findings_resolution_context") == set(
        vocab.RESOLUTION_CONTEXT_VALUES
    )
    assert literals("ck_security_findings_observed_by") == set(vocab.OBSERVED_BY_VALUES)


def test_scan_kind_function_is_the_python_mapping(sync_session: Session) -> None:
    for kind, gate in CHECK_TYPE_BY_SCAN_KIND.items():
        live = sync_session.execute(
            sa.text("SELECT security_check_type_of_scan_kind(:k)"), {"k": kind}
        ).scalar_one()
        assert live == gate
    unknown = sync_session.execute(sa.text("SELECT security_check_type_of_scan_kind('x')"))
    assert unknown.scalar_one() is None


# ---------------------------------------------------------------------------
# security_findings CHECKs
# ---------------------------------------------------------------------------


def test_observed_by_defaults_to_sarif(world: World) -> None:
    finding = world.finding(check_type="sast")
    stored = world.s.execute(
        sa.select(SecurityFinding.observed_by).where(SecurityFinding.id == finding)
    ).scalar_one()
    assert stored == ["sarif"]


@pytest.mark.parametrize("value", [["portal"], ["sarif", "portal"], ["sarif"]])
def test_observed_by_accepts_the_sources(world: World, value: list[str]) -> None:
    _accepts(world, lambda: world.finding(observed_by=value))


@pytest.mark.parametrize("value", [[], ["grype"], [None], ["sarif", "upload"]])
def test_observed_by_rejects_anything_else(world: World, value: list[Any]) -> None:
    _violates(world, "ck_security_findings_observed_by", lambda: world.finding(observed_by=value))


def _origin_of_bytes(size: int) -> dict[str, str]:
    """A JSON object whose jsonb text is exactly ``size`` bytes."""
    base = json.dumps({"id": ""})
    return {"id": "x" * (size - len(base))}


def test_vex_origin_size_boundary(world: World) -> None:
    exact = _origin_of_bytes(VEX_ORIGIN_MAX_BYTES)
    measured = world.s.execute(
        sa.text("SELECT octet_length(CAST(CAST(:j AS jsonb) AS text))"), {"j": json.dumps(exact)}
    ).scalar_one()
    assert measured == VEX_ORIGIN_MAX_BYTES
    _accepts(world, lambda: world.finding(vex_origin=exact))
    _violates(
        world,
        "ck_security_findings_vex_origin_size",
        lambda: world.finding(vex_origin=_origin_of_bytes(VEX_ORIGIN_MAX_BYTES + 1)),
    )


@pytest.mark.parametrize("value", [["a"], "text", 3])
def test_vex_origin_is_an_object(world: World, value: Any) -> None:
    _violates(
        world,
        "ck_security_findings_vex_origin_size",
        lambda: world.finding(vex_origin=value),
    )


VERDICT_VALUES: dict[str, Any] = {
    "verdict_status": "not_affected",
    "analysis_state": "not_affected",
    "analysis_source": "vex_import",
    "vex_origin": {"format": "openvex"},
    "committed_due_on": date(2027, 1, 31),
}


@pytest.mark.parametrize("column", sorted(VERDICT_VALUES))
@pytest.mark.parametrize("gate", CHECK_TYPE_VALUES)
def test_verdict_columns_are_for_package_gates(world: World, column: str, gate: str) -> None:
    def build() -> object:
        return world.finding(check_type=gate, **{column: VERDICT_VALUES[column]})

    if gate in vocab.PACKAGE_CHECK_TYPES:
        _accepts(world, build)
    else:
        _violates(world, "ck_security_findings_verdict_package_only", build)


def _portal_values(world: World, column: str, gate: str) -> dict[str, Any]:
    now = datetime.now(tz=UTC)
    if column == "observed_by":
        return {"observed_by": ["sarif", "portal"]}
    if column == "portal_last_seen_at":
        return {"portal_last_seen_at": now}
    kind = "container" if gate == "container" else "source"
    return {"portal_last_seen_at": now, "portal_last_seen_scan_id": world.scan(kind)}


@pytest.mark.parametrize(
    "column", ["observed_by", "portal_last_seen_at", "portal_last_seen_scan_id"]
)
@pytest.mark.parametrize("gate", CHECK_TYPE_VALUES)
def test_portal_observation_is_for_package_gates(world: World, column: str, gate: str) -> None:
    values = _portal_values(world, column, gate)

    def build() -> object:
        return world.finding(check_type=gate, **values)

    if gate in vocab.PACKAGE_CHECK_TYPES:
        _accepts(world, build)
    else:
        _violates(world, "ck_security_findings_portal_package_only", build)


def test_a_portal_scan_needs_its_time(world: World) -> None:
    scan = world.scan()
    _violates(
        world,
        "ck_security_findings_portal_seen_pair",
        lambda: world.finding(portal_last_seen_scan_id=scan),
    )


def test_advisory_withdrawn_needs_a_resolution_time(world: World) -> None:
    _accepts(
        world,
        lambda: world.finding(
            resolution_context="advisory_withdrawn", resolved_at=datetime.now(tz=UTC)
        ),
    )
    _violates(
        world,
        "ck_security_findings_resolution_context_needs_resolved_at",
        lambda: world.finding(resolution_context="advisory_withdrawn"),
    )


@pytest.mark.parametrize("gate", CHECK_TYPE_VALUES)
def test_cutover_is_for_package_gates(world: World, gate: str) -> None:
    def build() -> object:
        world.state(gate, sca_verdict_cutover_at=datetime.now(tz=UTC))
        return None

    if gate in vocab.PACKAGE_CHECK_TYPES:
        _accepts(world, build)
    else:
        _violates(world, "ck_security_check_judgment_states_cutover_package_only", build)


# ---------------------------------------------------------------------------
# The link stays in one project and gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("kind", "gate"), sorted(CHECK_TYPE_BY_SCAN_KIND.items()))
def test_a_scan_finding_links_to_its_projects_finding_of_its_gate(
    world: World, kind: str, gate: str
) -> None:
    scan = world.scan(kind)
    finding = world.finding(check_type=gate)
    snapshot = world.snapshot(scan, security_finding_id=finding)
    world.s.commit()
    linked = world.s.execute(
        sa.select(VulnerabilityFinding.security_finding_id).where(
            VulnerabilityFinding.id == snapshot
        )
    ).scalar_one()
    assert linked == finding


def test_linking_another_projects_finding_is_refused(world: World) -> None:
    scan = world.scan()
    theirs = world.finding(project_id=world.other_project.id)
    _violates(world, LINK, lambda: world.snapshot(scan, security_finding_id=theirs))
    scan = world.scan()
    theirs = world.finding(project_id=world.other_project.id)
    snapshot = world.snapshot(scan)
    _violates(world, LINK, lambda: world.link(snapshot, theirs))


@pytest.mark.parametrize(
    ("kind", "gate"), [("source", "container"), ("sbom", "container"), ("container", "sca")]
)
def test_linking_a_finding_of_another_gate_is_refused(world: World, kind: str, gate: str) -> None:
    scan = world.scan(kind)
    finding = world.finding(check_type=gate)
    _violates(world, LINK, lambda: world.snapshot(scan, security_finding_id=finding))


def test_a_stage_2a_gate_finding_cannot_be_linked(world: World) -> None:
    scan = world.scan()
    finding = world.finding(check_type="sast")
    _violates(world, LINK, lambda: world.snapshot(scan, security_finding_id=finding))


def test_moving_a_linked_row_to_another_projects_scan_is_refused(world: World) -> None:
    finding = world.finding()
    snapshot = world.snapshot(world.scan(), security_finding_id=finding)
    theirs = world.scan(project=world.other_project)
    world.s.commit()

    def move() -> None:
        world.s.execute(
            sa.update(VulnerabilityFinding)
            .where(VulnerabilityFinding.id == snapshot)
            .values(scan_id=theirs)
        )

    _violates(world, LINK, move)


@pytest.mark.parametrize(
    "values", [{"check_type": "container"}, {"project_id": "other"}], ids=["gate", "project"]
)
def test_a_linked_finding_keeps_its_project_and_gate(
    world: World, values: dict[str, Any]
) -> None:
    finding = world.finding()
    world.snapshot(world.scan(), security_finding_id=finding)
    world.s.commit()
    if values.get("project_id") == "other":
        values = {"project_id": world.other_project.id}

    def move() -> None:
        world.s.execute(
            sa.update(SecurityFinding).where(SecurityFinding.id == finding).values(**values)
        )

    _violates(world, LINK, move)


def test_an_unlinked_finding_may_still_move(world: World) -> None:
    """Control for the test above: the guard fires on the link, not on every
    change of gate."""
    finding = world.finding()
    world.snapshot(world.scan())
    world.s.commit()
    _accepts(
        world,
        lambda: world.s.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.id == finding)
            .values(check_type="container")
        ),
    )


@pytest.mark.parametrize("change", ["project", "kind"])
def test_a_scan_with_linked_rows_keeps_its_project_and_kind(world: World, change: str) -> None:
    scan = world.scan("source")
    world.snapshot(scan, security_finding_id=world.finding())
    world.s.commit()
    if change == "project":
        sql = "UPDATE scans SET project_id = :v WHERE id = :s"
        params = {"v": world.other_project.id}
    else:
        sql, params = "UPDATE scans SET kind = 'container' WHERE id = :s", {}
    _violates(world, LINK, lambda: world.s.execute(sa.text(sql), {"s": scan, **params}))


def test_a_scan_kind_change_within_the_gate_is_accepted(world: World) -> None:
    """source and sbom both map to sca, so the link still holds."""
    scan = world.scan("source")
    world.snapshot(scan, security_finding_id=world.finding())
    world.s.commit()
    _accepts(
        world,
        lambda: world.s.execute(
            sa.text("UPDATE scans SET kind = 'sbom' WHERE id = :s"), {"s": scan}
        ),
    )


def test_an_unlinked_scan_may_change(world: World) -> None:
    scan = world.scan("source")
    world.snapshot(scan)
    world.s.commit()
    _accepts(
        world,
        lambda: world.s.execute(
            sa.text("UPDATE scans SET project_id = :p WHERE id = :s"),
            {"p": world.other_project.id, "s": scan},
        ),
    )


def test_the_portal_scan_is_of_the_findings_project_and_gate(world: World) -> None:
    now = datetime.now(tz=UTC)
    own = world.scan("source")
    _accepts(world, lambda: world.finding(portal_last_seen_at=now, portal_last_seen_scan_id=own))
    theirs = world.scan("source", project=world.other_project)
    _violates(
        world,
        PORTAL,
        lambda: world.finding(portal_last_seen_at=now, portal_last_seen_scan_id=theirs),
    )
    container = world.scan("container")
    _violates(
        world,
        PORTAL,
        lambda: world.finding(portal_last_seen_at=now, portal_last_seen_scan_id=container),
    )
    finding = world.finding()
    theirs = world.scan("source", project=world.other_project)
    world.s.commit()
    _violates(
        world,
        PORTAL,
        lambda: world.s.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.id == finding)
            .values(portal_last_seen_at=now, portal_last_seen_scan_id=theirs)
        ),
    )


def test_a_scan_named_as_portal_observation_keeps_its_project(world: World) -> None:
    scan = world.scan("source")
    world.finding(portal_last_seen_at=datetime.now(tz=UTC), portal_last_seen_scan_id=scan)
    world.s.commit()
    _violates(
        world,
        PORTAL,
        lambda: world.s.execute(
            sa.text("UPDATE scans SET project_id = :p WHERE id = :s"),
            {"p": world.other_project.id, "s": scan},
        ),
    )


# ---------------------------------------------------------------------------
# Delete rules
# ---------------------------------------------------------------------------


def test_a_linked_finding_cannot_be_deleted_alone(world: World) -> None:
    finding = world.finding()
    world.snapshot(world.scan(), security_finding_id=finding)
    world.s.commit()

    def delete_alone() -> None:
        world.s.execute(sa.delete(SecurityFinding).where(SecurityFinding.id == finding))
        world.s.commit()  # the FK is deferred to the commit

    _violates(world, "fk_vulnerability_findings_security_finding", delete_alone)


def test_a_link_to_a_missing_finding_is_refused_at_once(world: World) -> None:
    """The deferred FK would only object at commit; the scope trigger raises
    in the statement when it cannot see the identity row."""
    scan = world.scan()
    _violates(world, LINK, lambda: world.snapshot(scan, security_finding_id=uuid.uuid4()))


def test_deleting_the_scan_frees_the_finding(world: World) -> None:
    finding = world.finding()
    scan = world.scan()
    world.snapshot(scan, security_finding_id=finding)
    world.s.commit()
    world.s.execute(sa.text("DELETE FROM scans WHERE id = :s"), {"s": scan})
    world.s.execute(sa.delete(SecurityFinding).where(SecurityFinding.id == finding))
    world.s.commit()
    assert world.s.get(SecurityFinding, finding) is None


def test_deleting_the_portal_scan_keeps_the_time(world: World) -> None:
    scan = world.scan()
    seen = datetime.now(tz=UTC)
    finding = world.finding(portal_last_seen_at=seen, portal_last_seen_scan_id=scan)
    world.s.commit()
    world.s.execute(sa.text("DELETE FROM scans WHERE id = :s"), {"s": scan})
    world.s.commit()
    row = world.s.execute(
        sa.select(SecurityFinding.portal_last_seen_at, SecurityFinding.portal_last_seen_scan_id)
        .where(SecurityFinding.id == finding)
        .execution_options(populate_existing=True)
    ).one()
    assert tuple(row) == (seen, None)


def _linked_project(world: World) -> tuple[uuid.UUID, uuid.UUID]:
    scan = world.scan()
    finding = world.finding(portal_last_seen_at=datetime.now(tz=UTC), portal_last_seen_scan_id=scan)
    snapshot = world.snapshot(scan, security_finding_id=finding)
    world.s.commit()
    return finding, snapshot


def test_deleting_a_project_removes_linked_rows(world: World) -> None:
    finding, snapshot = _linked_project(world)
    world.s.execute(sa.delete(Project).where(Project.id == world.project.id))
    world.s.commit()
    assert world.s.get(SecurityFinding, finding) is None
    assert world.s.get(VulnerabilityFinding, snapshot) is None


@pytest.mark.parametrize("first", ["findings", "scans"])
def test_deleting_both_sides_succeeds_in_either_order(world: World, first: str) -> None:
    """What a cascade does, in both orders the RI triggers could fire in:
    the identity rows before their snapshot rows, or after. Checked at
    commit, both succeed."""
    finding, snapshot = _linked_project(world)
    findings = sa.delete(SecurityFinding).where(SecurityFinding.project_id == world.project.id)
    scans = sa.text("DELETE FROM scans WHERE project_id = :p")
    if first == "findings":
        world.s.execute(findings)
        world.s.execute(scans, {"p": world.project.id})
    else:
        world.s.execute(scans, {"p": world.project.id})
        world.s.execute(findings)
    world.s.commit()
    assert world.s.get(SecurityFinding, finding) is None
    assert world.s.get(VulnerabilityFinding, snapshot) is None


def test_deleting_the_organization_removes_linked_rows(world: World) -> None:
    finding, snapshot = _linked_project(world)
    world.s.execute(sa.delete(Organization).where(Organization.id == world.org.id))
    world.s.commit()
    assert world.s.get(SecurityFinding, finding) is None
    assert world.s.get(VulnerabilityFinding, snapshot) is None


# ---------------------------------------------------------------------------
# The write ban (function of 0110, attached by 0114 in unit 2b-12)
# ---------------------------------------------------------------------------


def test_the_write_ban_is_attached_once_before_each_row_write(sync_session: Session) -> None:
    """One trigger runs the function, named as the function names it in its
    error, before every insert and update of a row, and is enabled."""
    rows = sync_session.execute(
        sa.text(
            "SELECT t.tgname, c.relname, t.tgtype, t.tgenabled FROM pg_trigger t "
            "JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_class c ON c.oid = t.tgrelid "
            "WHERE p.proname = 'vulnerability_findings_refuse_cutover_verdict_write' "
            "AND NOT t.tgisinternal"
        )
    ).all()
    assert len(rows) == 1
    name, table, tgtype, enabled = rows[0]
    assert (name, table, enabled) == (BAN, "vulnerability_findings", "O")
    # pg_trigger.tgtype bits: ROW 1, BEFORE 2, INSERT 4, DELETE 8, UPDATE 16.
    assert tgtype == 1 | 2 | 4 | 16


MOVED_UPDATES: dict[str, Any] = {
    "status": "not_affected",
    "analysis_state": "not_affected",
    "analysis_justification": "code_not_reachable",
    "analysis_source": "vex_import",
    "vex_origin": {"format": "openvex"},
    "analyzed_at": datetime(2026, 12, 1, tzinfo=UTC),
    "due_on": date(2027, 1, 31),
    "ticket_url": "https://tracker.example/T-1",
    "ticket_key": "T-1",
    "ticket_status": "Done",
    "ticket_resolved": True,
    "ticket_checked_at": datetime(2026, 12, 1, tzinfo=UTC),
    "ticket_check_error": "unreachable",
    "first_detected_at": datetime(2026, 11, 1, tzinfo=UTC),
}


@pytest.mark.parametrize("column", sorted(MOVED_UPDATES))
def test_the_write_ban_refuses_a_moved_column_of_a_cut_over_pair(
    world: World, column: str
) -> None:
    scan = world.scan()
    snapshot = world.snapshot(scan)
    world.state("sca", sca_verdict_cutover_at=datetime.now(tz=UTC))

    def write() -> None:
        world.s.execute(
            sa.update(VulnerabilityFinding)
            .where(VulnerabilityFinding.id == snapshot)
            .values(**{column: MOVED_UPDATES[column]})
        )

    _violates(world, BAN, write)


def test_the_write_ban_follows_a_row_out_of_a_cut_over_pair(world: World) -> None:
    """An update is checked against the pair of the scan the row leaves too:
    moving a row out of a cut-over pair while changing a moved column is
    refused, the same move between pairs not cut over is not."""
    source = world.scan()
    # One active scan per project and ref: the first one is finished.
    world.s.execute(sa.text("UPDATE scans SET status = 'succeeded' WHERE id = :s"), {"s": source})
    container = world.scan("container")
    leaving = world.snapshot(source)
    staying = world.snapshot(source)
    world.state("sca")
    world.state("container")
    vf = VulnerabilityFinding.__table__
    world.s.execute(
        sa.update(vf).where(vf.c.id == staying).values(scan_id=container, status="exploitable")
    )
    world.s.flush()
    world.s.execute(
        sa.text(
            "UPDATE security_check_judgment_states SET sca_verdict_cutover_at = now() "
            "WHERE project_id = :p AND check_type = 'sca'"
        ),
        {"p": world.project.id},
    )
    _violates(
        world,
        BAN,
        lambda: world.s.execute(
            sa.update(vf)
            .where(vf.c.id == leaving)
            .values(scan_id=container, status="exploitable")
        ),
    )


def _person(world: World) -> uuid.UUID:
    return world._one(  # type: ignore[no-any-return]
        "INSERT INTO users (email, hashed_password, full_name) "
        "VALUES (:e, 'x', 'Analyst') RETURNING id",
        e=f"analyst-{uuid.uuid4().hex[:10]}@example.com",
    )


@pytest.mark.parametrize("column", ["analyst_user_id", "assignee_user_id"])
def test_the_write_ban_refuses_a_person_column_while_the_person_exists(
    world: World, column: str
) -> None:
    """Clearing or changing a person column of a cut-over pair is a write
    like any other while the person exists (only their deletion clears it)."""
    person, other = _person(world), _person(world)
    snapshot = world.snapshot(world.scan(), **{column: person})
    world.state("sca", sca_verdict_cutover_at=datetime.now(tz=UTC))
    world.s.commit()
    vf = VulnerabilityFinding.__table__
    for value in (None, other):

        def write(value: uuid.UUID | None = value) -> None:
            world.s.execute(sa.update(vf).where(vf.c.id == snapshot).values(**{column: value}))

        _violates(world, BAN, write)


def test_deleting_a_person_clears_their_columns_on_a_cut_over_pair(world: World) -> None:
    """``ON DELETE SET NULL`` of ``users`` is an update the trigger sees: it
    clears the deleted person's columns, and only theirs. The same update
    with any other moved column changed is still refused."""
    analyst, assignee = _person(world), _person(world)
    scan = world.scan()
    both = world.snapshot(scan, analyst_user_id=analyst, assignee_user_id=assignee)
    analysed = world.snapshot(scan, analyst_user_id=analyst)
    world.state("sca", sca_verdict_cutover_at=datetime.now(tz=UTC))
    world.s.commit()

    world.s.execute(sa.text("DELETE FROM users WHERE id = :u"), {"u": analyst})
    world.s.commit()
    vf = VulnerabilityFinding.__table__
    people = {
        row.id: (row.analyst_user_id, row.assignee_user_id)
        for row in world.s.execute(
            sa.select(vf.c.id, vf.c.analyst_user_id, vf.c.assignee_user_id).where(
                vf.c.id.in_([both, analysed])
            )
        )
    }
    assert people == {both: (None, assignee), analysed: (None, None)}

    # Clearing a person column together with another moved column is refused.
    _violates(
        world,
        BAN,
        lambda: world.s.execute(
            sa.update(vf).where(vf.c.id == both).values(assignee_user_id=None, status="exploitable")
        ),
    )
    world.s.execute(sa.text("DELETE FROM users WHERE id = :u"), {"u": assignee})
    world.s.commit()
    assert (
        world.s.execute(sa.select(vf.c.assignee_user_id).where(vf.c.id == both)).scalar_one()
        is None
    )


def test_the_write_ban_follows_the_pair_and_the_column(world: World) -> None:
    """Allowed: a pair not cut over, the other gate's pair cut over, an
    unchanged value, ``analysis_response``, and an insert at the defaults.
    Refused: an insert that carries a verdict."""
    scan = world.scan()
    snapshot = world.snapshot(scan)
    world.state("container", sca_verdict_cutover_at=datetime.now(tz=UTC))
    world.state("sca")
    vf = VulnerabilityFinding
    world.s.execute(sa.update(vf).where(vf.id == snapshot).values(status="exploitable"))
    world.s.execute(
        sa.text(
            "UPDATE security_check_judgment_states SET sca_verdict_cutover_at = now() "
            "WHERE project_id = :p AND check_type = 'sca'"
        ),
        {"p": world.project.id},
    )
    world.s.execute(sa.update(vf).where(vf.id == snapshot).values(status="exploitable"))
    world.s.execute(
        sa.update(vf).where(vf.id == snapshot).values(analysis_response={"trivy": ["x"]})
    )
    world.snapshot(scan)
    world.s.flush()
    _violates(world, BAN, lambda: world.snapshot(scan, status="not_affected"))


# ---------------------------------------------------------------------------
# The SLA open set: open_condition, is_open and the partial index agree
# ---------------------------------------------------------------------------


def _open_matrix(world: World) -> dict[uuid.UUID, tuple[str, str, bool]]:
    rows: dict[uuid.UUID, tuple[str, str, bool]] = {}
    resolved_at = datetime(2026, 12, 1, tzinfo=UTC)
    for gate in CHECK_TYPE_VALUES:
        for status in vocab.FINDING_STATUS_VALUES:
            for resolved in (False, True):
                if status == vocab.RESOLVED_STATUS and not resolved:
                    continue  # ck_security_findings_fixed_has_resolved_at
                finding = world.finding(
                    check_type=gate,
                    status=status,
                    resolved_at=resolved_at if resolved else None,
                    due_on=date(2026, 12, 2),
                )
                rows[finding] = (gate, status, resolved)
    world.s.commit()
    return rows


def _ids(world: World, condition: Any) -> set[uuid.UUID]:
    return set(
        world.s.execute(
            sa.select(SecurityFinding.id).where(
                SecurityFinding.project_id == world.project.id, condition
            )
        ).scalars()
    )


def test_open_condition_index_and_python_twin_agree(world: World) -> None:
    rows = _open_matrix(world)
    expected = {
        finding
        for finding, (gate, status, resolved) in rows.items()
        if is_open(gate, status, datetime(2026, 12, 1, tzinfo=UTC) if resolved else None)
    }
    # The decision, spelled out: unresolved suppressed only for package gates.
    suppressed_open = {
        rows[f][0] for f in expected if rows[f][1] == "suppressed"
    }
    assert suppressed_open == set(vocab.PACKAGE_CHECK_TYPES)
    assert not any(rows[f][1] == "suppressed" and rows[f][2] for f in expected)

    per_gate = set()
    for gate in CHECK_TYPE_VALUES:
        per_gate |= _ids(world, sa.and_(SecurityFinding.check_type == gate, open_condition(gate)))
    assert per_gate == expected
    assert _ids(world, open_condition(None)) == expected

    predicate = world.s.execute(
        sa.text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_security_findings_open_due'")
    ).scalar_one()
    where = predicate.split(" WHERE ", 1)[1]
    # The index is not per gate: it also holds an unresolved ``suppressed``
    # of a stage 2a gate, a status those gates never store (2a-09 bans it as
    # a target). Every open row is in it, which is what lets it serve them.
    stage_2a_suppressed = {
        finding
        for finding, (gate, status, resolved) in rows.items()
        if gate not in vocab.PACKAGE_CHECK_TYPES and status == "suppressed" and not resolved
    }
    assert len(stage_2a_suppressed) == len(CHECK_TYPE_VALUES) - len(vocab.PACKAGE_CHECK_TYPES)
    assert _ids(world, sa.text(where)) == expected | stage_2a_suppressed


@pytest.mark.parametrize("gate", [*CHECK_TYPE_VALUES, None])
def test_the_partial_index_serves_every_gates_condition(
    sync_session: Session, gate: str | None
) -> None:
    """Each gate's condition implies the index predicate, so the planner may
    use the index (forced here by turning sequential scans off)."""
    condition = sa.and_(
        SecurityFinding.due_on.is_not(None),
        SecurityFinding.due_on < date(2026, 12, 15),
        open_condition(gate),
    )
    if gate is not None:
        condition = sa.and_(SecurityFinding.check_type == gate, condition)
    statement = sa.select(SecurityFinding.id).where(condition)
    dialect = sync_session.get_bind().dialect
    sql = str(statement.compile(dialect=dialect, compile_kwargs={"literal_binds": True}))
    sync_session.execute(sa.text("SET LOCAL enable_seqscan = off"))
    sync_session.execute(sa.text("SET LOCAL enable_bitmapscan = on"))
    plan = "\n".join(sync_session.execute(sa.text("EXPLAIN " + sql)).scalars())
    sync_session.rollback()
    assert "ix_security_findings_open_due" in plan, plan


# ---------------------------------------------------------------------------
# Upgrade from 0109 over stage 2a rows, and from an empty database
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def sync_session_url() -> str:
    from core.config import database_url_sync

    return database_url_sync()


@pytest.fixture(scope="module")
def scratch_database(
    sync_session_url: str,
) -> Iterator[Callable[[str], tuple[sa.Engine, Callable[[str], None]]]]:
    """Throwaway databases, dropped afterwards. Each call makes one and
    migrates it to the given revision."""
    url = make_url(sync_session_url)
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    made: list[tuple[str, sa.Engine]] = []

    def make(revision: str) -> tuple[sa.Engine, Callable[[str], None]]:
        name = f"bp_mig0110_{uuid.uuid4().hex[:10]}"
        with admin.connect() as conn:
            conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
        target = url.set(database=name)
        env_url = target.set(drivername="postgresql+asyncpg").render_as_string(
            hide_password=False
        )

        def upgrade(to: str) -> None:
            env = {**os.environ, "DATABASE_URL": env_url}
            env.pop("DATABASE_URL_OWNER", None)
            env.pop("DATABASE_URL_APP", None)
            result = subprocess.run(
                ["alembic", "upgrade", to],
                cwd=BACKEND_ROOT,
                capture_output=True,
                text=True,
                check=False,
                env=env,
                timeout=600,
            )
            assert result.returncode == 0, result.stderr[-2000:]

        engine = sa.create_engine(target)
        made.append((name, engine))
        upgrade(revision)
        return engine, upgrade

    try:
        yield make
    finally:
        for name, engine in made:
            engine.dispose()
            with admin.connect() as conn:
                conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


_SEED_2A = """
WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
g AS (INSERT INTO groups (organization_id, name, slug)
      SELECT id, 'G', 'g' FROM o RETURNING id),
p AS (INSERT INTO projects (group_id, name, slug)
      SELECT id, 'P', 'p' FROM g RETURNING id),
s AS (INSERT INTO scans (project_id, kind) SELECT id, 'source' FROM p RETURNING id),
c AS (INSERT INTO components (package_type, name, purl)
      VALUES ('npm', 'left-pad', 'pkg:npm/left-pad') RETURNING id),
cv AS (INSERT INTO component_versions (component_id, version, purl_with_version)
       SELECT id, '1.0.0', 'pkg:npm/left-pad@1.0.0' FROM c RETURNING id),
v AS (INSERT INTO vulnerabilities (external_id, source, severity)
      VALUES ('CVE-2026-0001', 'nvd', 'high') RETURNING id),
vf AS (INSERT INTO vulnerability_findings
         (scan_id, component_version_id, vulnerability_id, status, due_on)
       SELECT s.id, cv.id, v.id, 'suppressed', DATE '2027-01-31' FROM s, cv, v RETURNING id),
sast AS (INSERT INTO security_findings
           (project_id, check_type, fingerprint, fingerprint_version, tool_family, rule_id,
            fingerprint_basis, severity, first_seen_at, last_seen_at,
            first_seen_baseline_at, last_seen_baseline_at, status, due_on, sla_started_at)
         SELECT id, 'sast', repeat('c', 64), 1, 'semgrep', 'r', 'line', 'high', now(), now(),
                now(), now(), 'new', DATE '2027-01-01', now() FROM p RETURNING id),
sca AS (INSERT INTO security_findings
          (project_id, check_type, fingerprint, fingerprint_version, rule_id,
           fingerprint_basis, severity, first_seen_at, last_seen_at,
           status, resolved_at, resolution_context, due_on)
        SELECT id, 'sca', repeat('d', 64), 1, 'CVE-2026-0001', 'package', 'high', now(),
               now(), 'fixed', now(), 'superseded', NULL FROM p RETURNING id),
js AS (INSERT INTO security_check_judgment_states (project_id, check_type,
                                                   initial_calc_completed_at)
       SELECT id, 'sca', now() FROM p RETURNING project_id)
SELECT (SELECT id FROM sast), (SELECT id FROM sca), (SELECT id FROM vf)
"""


def test_upgrade_from_0109_keeps_stage_2a_rows_valid(
    scratch_database: Callable[[str], tuple[sa.Engine, Callable[[str], None]]],
) -> None:
    engine, upgrade = scratch_database("0109")
    with engine.begin() as conn:
        sast, sca, snapshot = conn.execute(sa.text(_SEED_2A)).one()

    upgrade("0110")

    with engine.begin() as conn:
        for finding, gate in ((sast, "sast"), (sca, "sca")):
            row = conn.execute(
                sa.text(
                    "SELECT check_type, observed_by, verdict_status, analysis_state, "
                    "analysis_source, vex_origin, committed_due_on, portal_last_seen_at, "
                    "portal_last_seen_scan_id FROM security_findings WHERE id = :id"
                ),
                {"id": finding},
            ).one()
            assert tuple(row) == (gate, ["sarif"], None, None, None, None, None, None, None)
        assert conn.execute(
            sa.text("SELECT status::text, resolution_context FROM security_findings WHERE id = :i"),
            {"i": sca},
        ).one() == ("fixed", "superseded")
        assert conn.execute(
            sa.text(
                "SELECT security_finding_id, status::text, due_on "
                "FROM vulnerability_findings WHERE id = :i"
            ),
            {"i": snapshot},
        ).one() == (None, "suppressed", date(2027, 1, 31))
        assert (
            conn.execute(
                sa.text("SELECT sca_verdict_cutover_at FROM security_check_judgment_states")
            ).scalar_one()
            is None
        )
        validated: dict[str, Any] = dict(
            conn.execute(
                sa.text("SELECT conname, convalidated FROM pg_constraint WHERE conname = ANY(:n)"),
                {"n": list(NEW_CONSTRAINTS)},
            ).all()
        )
        assert validated == dict.fromkeys(NEW_CONSTRAINTS, True)
        # The open-due index now holds the stage 2a finding it held before.
        indexdef = conn.execute(
            sa.text(
                "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_security_findings_open_due'"
            )
        ).scalar_one()
        assert "resolved_at IS NULL" in indexdef
        # The new rules apply to the old rows: linking the old snapshot row
        # to the old SCA finding works, to the SAST one does not.
        conn.execute(
            sa.text("UPDATE vulnerability_findings SET security_finding_id = :f WHERE id = :i"),
            {"f": sca, "i": snapshot},
        )
    with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE vulnerability_findings SET security_finding_id = :f WHERE id = :i"),
            {"f": sast, "i": snapshot},
        )


def test_an_empty_database_upgrades_to_head(
    scratch_database: Callable[[str], tuple[sa.Engine, Callable[[str], None]]],
) -> None:
    engine, _ = scratch_database("head")
    with engine.begin() as conn:
        version = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
        assert version >= "0110"
        functions = set(
            conn.execute(
                sa.text(
                    "SELECT proname FROM pg_proc WHERE proname IN ("
                    "'security_check_type_of_scan_kind', "
                    "'vulnerability_findings_check_security_finding', "
                    "'security_findings_check_portal_scan', "
                    "'security_findings_keep_linked_scope', 'scans_keep_linked_scope', "
                    "'vulnerability_findings_refuse_cutover_verdict_write')"
                )
            ).scalars()
        )
    assert len(functions) == 6


# ---------------------------------------------------------------------------
# Concurrency: a link and a move of the other side (READ COMMITTED)
# ---------------------------------------------------------------------------


class _Blocked:
    """Runs ``work`` on its own connection in a thread; reports whether it is
    still waiting and what it raised."""

    def __init__(self, engine: sa.Engine, work: Callable[[sa.Connection], object]) -> None:
        self.error: BaseException | None = None

        def run() -> None:
            try:
                with engine.begin() as conn:
                    conn.execute(sa.text("SET LOCAL lock_timeout = '20s'"))
                    work(conn)
            except BaseException as exc:  # noqa: BLE001 - reported to the test
                self.error = exc

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def waiting(self) -> bool:
        self.thread.join(timeout=1.5)
        return self.thread.is_alive()

    def finish(self) -> BaseException | None:
        self.thread.join(timeout=30)
        assert not self.thread.is_alive()
        return self.error


@pytest.fixture
def engine() -> Iterator[sa.Engine]:
    from core.config import database_url_sync

    e = sa.create_engine(database_url_sync())
    yield e
    e.dispose()


def _constraint_of(error: BaseException | None) -> str | None:
    orig = getattr(error, "orig", None)
    return getattr(getattr(orig, "diag", None), "constraint_name", None)


def _link_sql(
    world: World, scan: uuid.UUID, finding: uuid.UUID
) -> Callable[[sa.Connection], object]:
    """Insert a snapshot row of ``scan`` linked to ``finding`` (parents made
    and committed beforehand)."""
    probe = world.snapshot(scan)
    row = world.s.execute(
        sa.select(VulnerabilityFinding.component_version_id, VulnerabilityFinding.vulnerability_id)
        .where(VulnerabilityFinding.id == probe)
    ).one()
    world.s.execute(sa.delete(VulnerabilityFinding).where(VulnerabilityFinding.id == probe))
    world.s.commit()

    def link(conn: sa.Connection) -> None:
        conn.execute(
            sa.text(
                "INSERT INTO vulnerability_findings "
                "(scan_id, component_version_id, vulnerability_id, security_finding_id) "
                "VALUES (:s, :c, :v, :f)"
            ),
            {"s": scan, "c": row[0], "v": row[1], "f": finding},
        )

    return link


@pytest.mark.parametrize(
    "move",
    [
        "UPDATE scans SET project_id = :other WHERE id = :scan",
        "UPDATE scans SET kind = 'container' WHERE id = :scan",
        "UPDATE security_findings SET project_id = :other WHERE id = :finding",
    ],
    ids=["scan-project", "scan-kind", "finding-project"],
)
def test_a_link_waits_for_an_uncommitted_move_and_sees_it(
    world: World, engine: sa.Engine, move: str
) -> None:
    """Session 1 moves the scan or the identity row and has not committed;
    session 2 links. Without ``FOR SHARE`` the link reads the old committed
    row, passes, and both commit into a cross-project link."""
    scan, finding = world.scan(), world.finding()
    world.s.commit()
    link = _link_sql(world, scan, finding)
    params = {"other": world.other_project.id, "scan": scan, "finding": finding}
    with engine.connect() as mover:
        tx = mover.begin()
        mover.execute(sa.text(move), params)
        linker = _Blocked(engine, link)
        assert linker.waiting(), "the link did not wait for the move"
        tx.commit()
    assert _constraint_of(linker.finish()) == LINK
    linked = world.s.execute(
        sa.select(sa.func.count()).where(VulnerabilityFinding.security_finding_id == finding)
    ).scalar_one()
    assert linked == 0


@pytest.mark.parametrize(
    "move",
    [
        "UPDATE scans SET project_id = :other WHERE id = :scan",
        "UPDATE security_findings SET project_id = :other WHERE id = :finding",
    ],
    ids=["scan-project", "finding-project"],
)
def test_a_move_waits_for_an_uncommitted_link_and_sees_it(
    world: World, engine: sa.Engine, move: str
) -> None:
    """Session 1 links and has not committed; session 2 moves the other
    side. Without ``FOR SHARE`` the move does not wait, its check cannot see
    the uncommitted link, and both commit."""
    scan, finding = world.scan(), world.finding()
    world.s.commit()
    link = _link_sql(world, scan, finding)
    params = {"other": world.other_project.id, "scan": scan, "finding": finding}
    with engine.connect() as linker_conn:
        tx = linker_conn.begin()
        link(linker_conn)
        mover = _Blocked(engine, lambda conn: conn.execute(sa.text(move), params))
        assert mover.waiting(), "the move did not wait for the link"
        tx.commit()
    assert _constraint_of(mover.finish()) == LINK
    project = world.s.execute(
        sa.text("SELECT project_id FROM scans WHERE id = :s"), {"s": scan}
    ).scalar_one()
    assert project == world.project.id


def test_a_portal_observation_waits_for_an_uncommitted_scan_move(
    world: World, engine: sa.Engine
) -> None:
    scan, finding = world.scan(), world.finding()
    world.s.commit()
    with engine.connect() as mover:
        tx = mover.begin()
        mover.execute(
            sa.text("UPDATE scans SET project_id = :o WHERE id = :s"),
            {"o": world.other_project.id, "s": scan},
        )
        observer = _Blocked(
            engine,
            lambda conn: conn.execute(
                sa.text(
                    "UPDATE security_findings SET portal_last_seen_at = now(), "
                    "portal_last_seen_scan_id = :s WHERE id = :f"
                ),
                {"s": scan, "f": finding},
            ),
        )
        assert observer.waiting(), "the observation did not wait for the move"
        tx.commit()
    assert _constraint_of(observer.finish()) == PORTAL
