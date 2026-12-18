# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0119 (services, stage 3 unit 3-04) against a real database.

What this pins:

* The live vocabulary CHECKs carry exactly the tuples in
  ``models.security_finding_vocab`` (hardening rule 2), each value is
  accepted, an unknown one is refused by its own CHECK, and the three
  attributes start as ``unknown``.
* The tenancy boundary at write time, by the database alone (nothing in the
  application writes these tables yet, so every row here is a plain INSERT
  or UPDATE). A link to a project outside the owner group's tree is refused
  by the subtree check; a link to a project of another organization is
  refused by the organization check, in a shape where the subtree check
  would have passed, so each check is shown to work on its own (rule 8). A
  service's organization is its owner group's (composite FK), and moving a
  service is refused while a link would leave the new owner's tree.
* Lifecycle (rule 5, stage 3 revision 1): a group reparent or project move
  after linking is not re-checked and leaves the link in place; with
  ``GROUP_CASCADE_ENABLED`` off the read filter no longer reaches a linked
  project of a child group. Both are why unit 3-05 filters every read with
  ``subtree_scope_filter``. A link survives archiving and restoring.
* Delete rules, FK indexes, model/migration agreement, and an upgrade from
  0117 over existing groups.

Each refusal names the constraint that fired (rule 7).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from models import Base, Organization, Project, Service, ServiceProject, Team
from models import security_finding_vocab as vocab
from services.group_service import project_subtree_predicate
from tests._db_required import BACKEND_ROOT, migrate_to_head

pytestmark = pytest.mark.integration

TABLES = ("services", "service_projects")

ORG_CHECK = "trg_service_projects_scope_organization"
SUBTREE_CHECK = "trg_service_projects_scope_subtree"
OWNER_CHECK = "trg_services_owner_scope"

VOCAB_CASES: dict[str, tuple[str, tuple[str, ...]]] = {
    "ck_services_exposure": ("exposure", vocab.SERVICE_EXPOSURE_VALUES),
    "ck_services_environment": ("environment", vocab.SERVICE_ENVIRONMENT_VALUES),
    "ck_services_data_classification": (
        "data_classification",
        vocab.SERVICE_DATA_CLASSIFICATION_VALUES,
    ),
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


class World:
    """An organization with a tree ``root > child > grandchild`` and a
    sibling of ``child``, a project in each, and a second organization."""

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
        self.p_sibling = self.project(self.sibling)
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

    def service(self, owner: uuid.UUID | None = None, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "organization_id": self.org,
            "owner_group_id": owner or self.root,
            "name": f"svc-{uuid.uuid4().hex[:8]}",
        }
        row.update(over)
        return self.s.execute(  # type: ignore[no-any-return]
            sa.insert(Service.__table__).values(**row).returning(Service.__table__.c.id)
        ).scalar_one()

    def link(self, service: uuid.UUID, project: uuid.UUID) -> uuid.UUID:
        table = ServiceProject.__table__
        return self.s.execute(  # type: ignore[no-any-return]
            sa.insert(table).values(service_id=service, project_id=project).returning(table.c.id)
        ).scalar_one()

    def links(self, service: uuid.UUID) -> set[uuid.UUID]:
        table = ServiceProject.__table__
        rows = self.s.execute(sa.select(table.c.project_id).where(table.c.service_id == service))
        return set(rows.scalars())


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    w = World(sync_session)
    yield w
    sync_session.rollback()
    sync_session.execute(sa.delete(Organization).where(Organization.id.in_(w.orgs)))
    sync_session.commit()


def _fired(excinfo: pytest.ExceptionInfo[IntegrityError]) -> str | None:
    return getattr(getattr(excinfo.value.orig, "diag", None), "constraint_name", None)


def _violates(world: World, constraint: str, action: Callable[[], object]) -> None:
    """Run ``action`` and require that exactly ``constraint`` refused it."""
    with pytest.raises(IntegrityError) as excinfo:
        action()
        world.s.flush()
    world.s.rollback()
    fired = _fired(excinfo)
    assert fired == constraint, f"expected {constraint}, got {fired}: {excinfo.value.orig}"


def _constraint_defs(session: Session, tables: tuple[str, ...]) -> dict[str, str]:
    rows = session.execute(
        sa.text(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE contype = 'c' AND conrelid::regclass::text = ANY(:tables)"
        ),
        {"tables": list(tables)},
    ).all()
    return {name: definition for name, definition in rows}


# ---------------------------------------------------------------------------
# Vocabularies and shape
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_live_check_lists_exactly_the_vocabulary(sync_session: Session, name: str) -> None:
    definition = _constraint_defs(sync_session, TABLES)[name]
    literals = set(re.findall(r"'([^']*)'::(?:character varying|text)", definition))
    assert literals == set(VOCAB_CASES[name][1]), definition


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_every_vocabulary_value_is_accepted(world: World, name: str) -> None:
    column, values = VOCAB_CASES[name]
    for value in values:
        world.service(**{column: value})
    world.s.flush()
    world.s.rollback()


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_unknown_value_is_refused_by_its_check(world: World, name: str) -> None:
    column, _ = VOCAB_CASES[name]
    _violates(world, name, lambda: world.service(**{column: "bogus"}))


def test_attributes_start_unknown(world: World) -> None:
    service = world.service()
    row = world.s.execute(
        sa.text("SELECT exposure, environment, data_classification FROM services WHERE id = :id"),
        {"id": service},
    ).one()
    assert tuple(row) == (vocab.SERVICE_ATTRIBUTE_UNKNOWN,) * 3
    world.s.rollback()


@pytest.mark.parametrize(
    ("constraint", "row"),
    [
        ("ck_services_name_not_blank", {"name": "  "}),
        ("ck_services_owner_team_not_blank", {"owner_team": " "}),
    ],
)
def test_blank_text_is_refused(world: World, constraint: str, row: dict[str, Any]) -> None:
    _violates(world, constraint, lambda: world.service(**row))


def test_name_is_unique_per_owner_group(world: World) -> None:
    world.service(name="api")
    world.service(owner=world.child, name="api")
    _violates(world, "uq_services_owner_group_name", lambda: world.service(name="api"))


def test_service_organization_is_its_owner_groups(world: World) -> None:
    _violates(
        world,
        "fk_services_owner_group",
        lambda: world.service(organization_id=world.other_org),
    )


@pytest.mark.parametrize("table", TABLES)
def test_check_constraint_names_match_the_models(sync_session: Session, table: str) -> None:
    declared = {
        c.name for c in Base.metadata.tables[table].constraints if isinstance(c, sa.CheckConstraint)
    }
    assert set(_constraint_defs(sync_session, (table,))) == declared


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


def test_every_foreign_key_has_a_leading_index(sync_session: Session) -> None:
    inspector = sa.inspect(sync_session.connection())
    unindexed: list[str] = []
    checked = 0
    for table in TABLES:
        leading = {tuple(i["column_names"][:1]) for i in inspector.get_indexes(table)}
        leading |= {tuple(u["column_names"][:1]) for u in inspector.get_unique_constraints(table)}
        for fk in inspector.get_foreign_keys(table):
            checked += 1
            if (fk["constrained_columns"][0],) not in leading:
                unindexed.append(f"{table}.{fk['constrained_columns'][0]}")
    assert checked == 4, f"expected four foreign keys, read {checked}"
    assert not unindexed, unindexed


def test_trigger_functions_pin_search_path(sync_session: Session) -> None:
    rows = sync_session.execute(
        sa.text(
            "SELECT proname, proconfig FROM pg_proc WHERE proname IN "
            "('service_projects_check_scope', 'services_check_owner_scope')"
        )
    ).all()
    assert {name: config for name, config in rows} == {
        name: ["search_path=pg_catalog, public, pg_temp"]
        for name in ("service_projects_check_scope", "services_check_owner_scope")
    }


# ---------------------------------------------------------------------------
# The tenancy boundary at write time (the database alone)
# ---------------------------------------------------------------------------


def test_links_inside_the_owner_groups_tree_are_accepted(world: World) -> None:
    service = world.service()
    for project in (world.p_root, world.p_child, world.p_grandchild, world.p_sibling):
        world.link(service, project)
    world.s.flush()
    assert world.links(service) == {
        world.p_root,
        world.p_child,
        world.p_grandchild,
        world.p_sibling,
    }
    world.s.rollback()


def test_a_project_may_belong_to_several_services(world: World) -> None:
    first, second = world.service(), world.service(owner=world.child)
    world.link(first, world.p_grandchild)
    world.link(second, world.p_grandchild)
    world.s.flush()
    world.s.rollback()


def test_a_pair_is_linked_once(world: World) -> None:
    service = world.service()
    world.link(service, world.p_root)
    _violates(
        world,
        "uq_service_projects_service_project",
        lambda: world.link(service, world.p_root),
    )


@pytest.mark.parametrize("target", ["root", "sibling"])
def test_link_outside_the_owner_groups_tree_is_refused(world: World, target: str) -> None:
    """Same organization, so only the subtree check can refuse: a parent
    group's project and a sibling group's project of the owner ``child``."""
    service = world.service(owner=world.child)
    project = world.p_root if target == "root" else world.p_sibling
    _violates(world, SUBTREE_CHECK, lambda: world.link(service, project))


def test_link_to_another_organizations_project_is_refused(world: World) -> None:
    service = world.service()
    _violates(world, ORG_CHECK, lambda: world.link(service, world.p_foreign))


def test_organization_check_refuses_when_the_tree_would_allow(world: World) -> None:
    """The database lets a group's parent be in another organization. A
    project of such a group has the owner group in its ``path``, so the
    subtree check passes and only the organization check is left to refuse."""
    stray = world.group(world.other_org, parent=world.root)
    project = world.project(stray)
    service = world.service()
    _violates(world, ORG_CHECK, lambda: world.link(service, project))


def test_moving_a_link_to_a_project_outside_is_refused(world: World) -> None:
    service = world.service(owner=world.child)
    link = world.link(service, world.p_grandchild)
    table = ServiceProject.__table__

    def move() -> None:
        world.s.execute(
            sa.update(table).where(table.c.id == link).values(project_id=world.p_sibling)
        )

    _violates(world, SUBTREE_CHECK, move)


def _move_service(world: World, service: uuid.UUID, **values: Any) -> Callable[[], None]:
    table = Service.__table__

    def move() -> None:
        world.s.execute(sa.update(table).where(table.c.id == service).values(**values))

    return move


def test_moving_a_service_below_a_linked_project_is_refused(world: World) -> None:
    service = world.service()
    world.link(service, world.p_sibling)
    _violates(world, OWNER_CHECK, _move_service(world, service, owner_group_id=world.child))


def test_moving_a_service_to_another_organization_is_refused_when_the_tree_would_allow(
    world: World,
) -> None:
    """A group of the other organization placed under ``root``, with a group
    of this organization below it: the linked project's ``path`` names the
    new owner, so only the organization half of the owner check refuses."""
    stray = world.group(world.other_org, parent=world.root)
    below = world.group(world.org, parent=stray)
    project = world.project(below)
    service = world.service()
    world.link(service, project)
    world.s.flush()
    _violates(
        world,
        OWNER_CHECK,
        _move_service(world, service, owner_group_id=stray, organization_id=world.other_org),
    )


def test_moving_a_service_up_the_tree_is_accepted(world: World) -> None:
    service = world.service(owner=world.child)
    world.link(service, world.p_grandchild)
    _move_service(world, service, owner_group_id=world.root)()
    world.s.flush()
    world.s.rollback()


def test_moving_a_service_with_no_links_is_accepted(world: World) -> None:
    service = world.service()
    _move_service(world, service, owner_group_id=world.sibling)()
    world.s.flush()
    world.s.rollback()


# ---------------------------------------------------------------------------
# Concurrency: a link insert and an owner move in two transactions
# ---------------------------------------------------------------------------


@pytest.fixture
def engine() -> Iterator[sa.Engine]:
    from core.config import database_url_sync

    eng = sa.create_engine(database_url_sync(), pool_size=4)
    yield eng
    eng.dispose()


def _wait_until_blocked(engine: sa.Engine, pid: int, future: Future[Any]) -> None:
    """Return once backend ``pid`` waits on a lock; fail if it never does."""
    deadline = time.monotonic() + 10
    with engine.connect() as watcher:
        while time.monotonic() < deadline:
            assert not future.done(), "the second transaction did not wait for the first"
            waiting = watcher.execute(
                sa.text("SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = :pid"),
                {"pid": pid},
            ).scalar()
            if waiting:
                return
            time.sleep(0.05)
    pytest.fail(f"backend {pid} never waited on a lock")


def _in_thread(
    engine: sa.Engine, statement: sa.Executable
) -> tuple[ThreadPoolExecutor, Future[Any], int]:
    """Open a connection, then run ``statement`` and commit it in a thread."""
    conn = engine.connect()
    pid = int(conn.execute(sa.text("SELECT pg_backend_pid()")).scalar_one())
    conn.commit()

    def run() -> None:
        try:
            conn.execute(statement)
            conn.commit()
        finally:
            conn.close()

    pool = ThreadPoolExecutor(max_workers=1)
    return pool, pool.submit(run), pid


def _fired_in(future: Future[Any]) -> str | None:
    error = future.exception(timeout=10)
    assert isinstance(error, IntegrityError), repr(error)
    return getattr(getattr(error.orig, "diag", None), "constraint_name", None)


def test_a_link_waits_for_an_uncommitted_owner_move(world: World, engine: sa.Engine) -> None:
    """T2 moves the owner from ``root`` down to ``child`` and has not
    committed; T1 links the sibling's project, which is inside the old owner's
    tree only. T1 must wait for T2 and then be refused against the new owner.
    The BEFORE trigger runs before the FK check, so without its ``FOR SHARE``
    it reads the old owner, passes, and both commit."""
    service = world.service()
    world.s.commit()
    services, links = Service.__table__, ServiceProject.__table__
    with engine.connect() as mover:
        mover.execute(
            sa.update(services).where(services.c.id == service).values(owner_group_id=world.child)
        )
        pool, future, pid = _in_thread(
            engine, sa.insert(links).values(service_id=service, project_id=world.p_sibling)
        )
        try:
            _wait_until_blocked(engine, pid, future)
            mover.commit()
            assert _fired_in(future) == SUBTREE_CHECK
        finally:
            pool.shutdown(wait=True)
    assert world.links(service) == set()


def test_an_owner_move_waits_for_an_uncommitted_link(world: World, engine: sa.Engine) -> None:
    """The other order: T1 links the sibling's project and has not committed;
    T2's move of the owner to ``child`` waits and then sees the link. Two
    layers each make it wait on their own (measured by removing one at a
    time): the trigger's ``FOR SHARE``, and the FK check's key share lock,
    which conflicts with the move because ``owner_group_id`` is in the
    unique index ``uq_services_owner_group_name``."""
    service = world.service()
    world.s.commit()
    services, links = Service.__table__, ServiceProject.__table__
    with engine.connect() as linker:
        linker.execute(sa.insert(links).values(service_id=service, project_id=world.p_sibling))
        pool, future, pid = _in_thread(
            engine,
            sa.update(services).where(services.c.id == service).values(owner_group_id=world.child),
        )
        try:
            _wait_until_blocked(engine, pid, future)
            linker.commit()
            assert _fired_in(future) == OWNER_CHECK
        finally:
            pool.shutdown(wait=True)
    world.s.rollback()
    owner = world.s.execute(
        sa.select(services.c.owner_group_id).where(services.c.id == service)
    ).scalar_one()
    assert owner == world.root


# ---------------------------------------------------------------------------
# Lifecycle: what the write-time check does not see
# ---------------------------------------------------------------------------


def _readable(world: World, member_of: uuid.UUID, service: uuid.UUID) -> set[uuid.UUID]:
    """The linked projects a direct member of ``member_of`` can see: the
    filter unit 3-05 applies on every read."""
    table = ServiceProject.__table__
    rows = world.s.execute(
        sa.select(Project.id)
        .join(table, table.c.project_id == Project.id)
        .where(table.c.service_id == service, project_subtree_predicate([member_of]))
    )
    return set(rows.scalars())


def test_reparenting_a_group_after_linking_keeps_the_link(world: World) -> None:
    service = world.service(owner=world.child)
    world.link(service, world.p_grandchild)
    world.s.commit()
    # Move the grandchild group out of the owner's tree, under the sibling.
    world.s.execute(
        sa.update(Team.__table__)
        .where(Team.__table__.c.id == world.grandchild)
        .values(parent_group_id=world.sibling)
    )
    world.s.commit()
    assert world.links(service) == {world.p_grandchild}
    assert _readable(world, world.child, service) == set()
    # A new link to the same project is refused now.
    other = world.service(owner=world.child)
    _violates(world, SUBTREE_CHECK, lambda: world.link(other, world.p_grandchild))


def test_moving_a_project_after_linking_keeps_the_link(world: World) -> None:
    service = world.service(owner=world.child)
    world.link(service, world.p_child)
    world.s.commit()
    world.s.execute(
        sa.update(Project.__table__)
        .where(Project.__table__.c.id == world.p_child)
        .values(group_id=world.sibling)
    )
    world.s.commit()
    assert world.links(service) == {world.p_child}
    assert _readable(world, world.child, service) == set()


@pytest.mark.parametrize("cascade", ["true", "false"])
def test_cascade_setting_changes_what_a_read_reaches(
    world: World, monkeypatch: pytest.MonkeyPatch, cascade: str
) -> None:
    """The trigger allows a child group's project either way; the database
    cannot see ``GROUP_CASCADE_ENABLED``. With it off, a direct member of
    the owner group no longer reaches that project through the read filter."""
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", cascade)
    service = world.service()
    world.link(service, world.p_root)
    world.link(service, world.p_child)
    world.s.flush()
    expected = {world.p_root, world.p_child} if cascade == "true" else {world.p_root}
    assert _readable(world, world.root, service) == expected
    world.s.rollback()


def test_a_link_survives_archiving_and_restoring(world: World) -> None:
    service = world.service()
    world.link(service, world.p_child)
    world.s.commit()
    projects = Project.__table__
    for archived_at in (datetime.now(tz=UTC), None):
        world.s.execute(
            sa.update(projects)
            .where(projects.c.id == world.p_child)
            .values(archived_at=archived_at)
        )
        world.s.commit()
        assert world.links(service) == {world.p_child}


def test_the_database_accepts_a_link_to_an_archived_project(world: World) -> None:
    """Refusing it is the API's check (3-05); reads leave it out."""
    projects = Project.__table__
    world.s.execute(
        sa.update(projects)
        .where(projects.c.id == world.p_child)
        .values(archived_at=datetime.now(tz=UTC))
    )
    world.link(world.service(), world.p_child)
    world.s.flush()
    world.s.rollback()


# ---------------------------------------------------------------------------
# Delete rules
# ---------------------------------------------------------------------------


def _count(session: Session, table: str, column: str, value: uuid.UUID) -> int:
    statement = sa.text(f"SELECT count(*) FROM {table} WHERE {column} = :v")  # noqa: S608
    return int(session.execute(statement, {"v": value}).scalar_one())


def test_deleting_a_project_removes_its_links(world: World) -> None:
    service = world.service()
    world.link(service, world.p_child)
    world.s.execute(sa.delete(Project.__table__).where(Project.__table__.c.id == world.p_child))
    assert _count(world.s, "service_projects", "service_id", service) == 0
    assert _count(world.s, "services", "id", service) == 1
    world.s.rollback()


def test_deleting_the_owner_group_removes_its_services(world: World) -> None:
    service = world.service(owner=world.sibling)
    world.link(service, world.p_sibling)
    world.s.execute(sa.delete(Team.__table__).where(Team.__table__.c.id == world.sibling))
    assert _count(world.s, "services", "id", service) == 0
    assert _count(world.s, "service_projects", "service_id", service) == 0
    world.s.rollback()


def test_deleting_the_organization_removes_everything(world: World) -> None:
    service = world.service()
    world.link(service, world.p_grandchild)
    world.s.execute(sa.delete(Organization).where(Organization.id == world.org))
    assert _count(world.s, "services", "id", service) == 0
    assert _count(world.s, "service_projects", "service_id", service) == 0
    world.s.rollback()


# ---------------------------------------------------------------------------
# Upgrade from 0117 over existing rows
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def database_at_0117() -> Iterator[tuple[sa.Engine, Callable[[str], None]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    name = f"bp_mig0119_{uuid.uuid4().hex[:10]}"
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    env_url = target.set(drivername="postgresql+asyncpg").render_as_string(hide_password=False)

    def upgrade(revision: str) -> None:
        env = {**os.environ, "DATABASE_URL": env_url}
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
        upgrade("0117")
        yield engine, upgrade
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_upgrade_from_0117_over_existing_groups(
    database_at_0117: tuple[sa.Engine, Callable[[str], None]],
) -> None:
    engine, upgrade = database_at_0117
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                """
                WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
                r AS (INSERT INTO groups (organization_id, name, slug)
                      SELECT id, 'R', 'r' FROM o RETURNING id, organization_id),
                c AS (INSERT INTO groups (organization_id, name, slug, parent_group_id)
                      SELECT organization_id, 'C', 'c', id FROM r RETURNING id)
                INSERT INTO projects (group_id, name, slug) SELECT id, 'P', 'p' FROM c
                """
            )
        )

    upgrade("0119")

    with engine.begin() as conn:
        assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0119"
        )
        project, root = conn.execute(
            sa.text(
                "SELECT p.id, g.parent_group_id FROM projects p "
                "JOIN groups g ON g.id = p.group_id"
            )
        ).one()
        org = conn.execute(sa.text("SELECT id FROM organizations")).scalar_one()
        service = conn.execute(
            sa.text(
                "INSERT INTO services (organization_id, owner_group_id, name) "
                "VALUES (:o, :g, 'svc') RETURNING id"
            ),
            {"o": org, "g": root},
        ).scalar_one()
        conn.execute(
            sa.text("INSERT INTO service_projects (service_id, project_id) VALUES (:s, :p)"),
            {"s": service, "p": project},
        )
