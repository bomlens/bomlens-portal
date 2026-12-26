# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which preserved archives the sweep leaves, on real Postgres.

The re-match reads the SBOM in the archive, so the archive of what the default
branch holds has to outlive a later scan of anything else.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update
from sqlalchemy.orm import Session

from models import Organization, Project, Scan, Team
from services.source_preservation_service import scan_source_tarball_path
from tasks import scan_source_cleaner
from tasks.scan_source_cleaner import scan_source_cleaner_task
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

A, B = "a" * 40, "b" * 40


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))


class World:
    def __init__(self, session: Session, default_branch: str | None = None) -> None:
        self.s = session
        name = uuid.uuid4().hex[:10]
        org = Organization(name=name, slug=name)
        session.add(org)
        session.flush()
        team = Team(organization_id=org.id, name=name, slug=name)
        session.add(team)
        session.flush()
        self.project = Project(
            team_id=team.id, name=name, slug=name, default_branch=default_branch
        )
        session.add(self.project)
        session.commit()
        self.age = timedelta(hours=9)

    def scan(
        self,
        ref: str | None,
        *,
        status: str = "succeeded",
        pin: tuple[str, str] | None = None,
        source_type: str = "git",
    ) -> Path:
        """The project's next scan, which becomes its latest, and its archive."""
        self.age -= timedelta(hours=1)
        scan = Scan(
            project_id=self.project.id,
            kind="source",
            status=status,
            progress_percent=100,
            ref=ref,
            scan_metadata={"source_type": source_type, **({"ref": ref} if ref else {})},
            created_at=datetime.now(UTC) - self.age,
        )
        if pin is not None:
            scan.requested_sha = scan.scanned_sha = pin[0]
            scan.sha_source, scan.ref_tip_sha = "pinned", pin[1]
        self.s.add(scan)
        self.s.flush()
        self.project.latest_scan_id = scan.id
        self.s.commit()
        path = scan_source_tarball_path(self.project.id, scan.id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"archive")
        return path


@pytest.mark.parametrize("main", ["main", None])
@pytest.mark.parametrize("later", ["branch", "older commit", "upload"])
def test_a_later_scan_of_something_else_leaves_the_default_branch_archive(
    sync_session: Session, main: str | None, later: str
) -> None:
    world = World(sync_session)
    first = world.scan(main)
    current = world.scan(main)
    if later == "branch":
        latest = world.scan("feature/x")
    elif later == "older commit":
        latest = world.scan("main", pin=(A, B))
    else:
        latest = world.scan(None, source_type="upload")

    assert scan_source_cleaner_task()["deleted"] == 1
    assert (first.exists(), current.exists(), latest.exists()) == (False, True, True)


def test_the_projects_own_default_branch_decides(sync_session: Session) -> None:
    world = World(sync_session, default_branch="develop")
    main = world.scan("main")
    develop = world.scan("develop")
    latest = world.scan("feature/x")

    scan_source_cleaner_task()
    assert (main.exists(), develop.exists(), latest.exists()) == (False, True, True)


def test_one_archive_is_left_when_the_default_branch_was_scanned_last(
    sync_session: Session,
) -> None:
    world = World(sync_session)
    branch = world.scan("feature/x")
    current = world.scan("main", pin=(A, A))

    scan_source_cleaner_task()
    assert (branch.exists(), current.exists()) == (False, True)


def test_a_default_branch_scan_that_succeeds_during_the_sweep_keeps_its_archive(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It ends between the sweep's reads, after another branch's scan became
    the project's latest."""
    world = World(sync_session)
    current = world.scan("main", status="running")
    scan_id = world.project.latest_scan_id
    latest = world.scan("feature/x")
    ended: list[bool] = []

    def after(name: str) -> None:
        real = getattr(scan_source_cleaner, name)

        def read(*args: Any) -> Any:
            result = real(*args)
            if not ended:
                ended.append(True)
                sync_session.execute(
                    update(Scan).where(Scan.id == scan_id).values(status="succeeded")
                )
                sync_session.commit()
            return result

        monkeypatch.setattr(scan_source_cleaner, name, read)

    # Whichever of the two the sweep reads first.
    after("_default_branch_scan_id")
    after("_active_scan_ids")

    scan_source_cleaner_task()
    assert ended == [True]
    assert (current.exists(), latest.exists()) == (True, True)


def test_a_failed_scan_of_the_default_branch_does_not_take_its_place(
    sync_session: Session,
) -> None:
    world = World(sync_session)
    current = world.scan("main")
    branch = world.scan("feature/x")
    world.scan("main", status="failed").unlink()

    scan_source_cleaner_task()
    assert (current.exists(), branch.exists()) == (True, True)
