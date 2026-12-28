# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The weekly malicious-package refresh, run whole against PostgreSQL.

The task re-evaluates the catalog against the shipped snapshot, finds the
projects whose current scan holds a newly flagged package and hands one alert
per team member to the notify task. Nothing between the beat's entry point and
the ``notifications`` row is replaced; ``delay`` runs the notify task in-line
because there is no worker here.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from models import Component, ComponentVersion, Notification, ScanComponent
from services.malicious import malicious_catalog
from tasks.malicious_catalog_refresh import refresh_malicious_catalog
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _inline_notify(monkeypatch: pytest.MonkeyPatch) -> None:
    import tasks.notify as notify_module

    def _inline(*args: Any, **kwargs: Any) -> None:
        notify_module.send_notification_task.apply(args=args, kwargs=kwargs)

    monkeypatch.setattr(notify_module.send_notification_task, "delay", _inline)


@dataclass
class _Seeded:
    project_id: uuid.UUID
    project_name: str
    #: Oldest first.
    scan_ids: list[uuid.UUID]
    members: list[uuid.UUID]
    robot: uuid.UUID


def _seed_project(*, scans: int = 1, archived: bool = False) -> _Seeded:
    """A project with two members, a service account and succeeded scans."""
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from core.config import database_url
    from tests._helpers import (
        make_membership,
        make_organization,
        make_project,
        make_scan,
        make_team,
        make_user,
    )

    async def _build() -> _Seeded:
        engine = create_async_engine(database_url(), future=True)
        factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
        async with factory() as s:
            team = await make_team(s, organization=await make_organization(s))
            users = [await make_user(s) for _ in range(3)]
            users[2].is_service_account = True
            await s.commit()
            for user in users:
                await make_membership(s, user=user, team=team)
            project = await make_project(s, team=team, archived=archived)
            now = datetime.now(UTC)
            rows = [
                await make_scan(
                    s,
                    project=project,
                    status="succeeded",
                    ref="main",
                    created_at=now - timedelta(hours=scans - n),
                )
                for n in range(scans)
            ]
            seeded = _Seeded(
                project_id=project.id,
                project_name=project.name,
                scan_ids=[scan.id for scan in rows],
                members=[users[0].id, users[1].id],
                robot=users[2].id,
            )
        await engine.dispose()
        return seeded

    return asyncio.run(_build())


def _flagged_purl(session: Session) -> str:
    """A package the shipped snapshot flags at any version, not in the catalog."""
    index = malicious_catalog.load_index()
    assert index is not None
    known = set(session.scalars(select(Component.purl)))
    base = next(
        purl
        for purl in index.packages
        if purl.startswith("pkg:npm/")
        and purl not in index.versions
        and purl not in index.fixed_before
        and purl not in known
    )
    return f"{base}@1.0.0"


def _add_package(session: Session, purl: str, scan_ids: list[uuid.UUID]) -> ComponentVersion:
    """The package on these scans, last evaluated before its advisory."""
    base = purl.rsplit("@", 1)[0]
    component = Component(purl=base, name=base.split("/", 1)[1], package_type="npm")
    session.add(component)
    session.flush()
    version = ComponentVersion(
        component_id=component.id,
        version="1.0.0",
        purl_with_version=purl,
        malicious_state="clear",
    )
    session.add(version)
    session.flush()
    session.add_all(
        ScanComponent(scan_id=scan_id, component_version_id=version.id, direct=True)
        for scan_id in scan_ids
    )
    session.commit()
    return version


def _alerts(session: Session, user_ids: list[uuid.UUID]) -> list[Notification]:
    session.expire_all()
    return list(
        session.scalars(
            select(Notification).where(
                Notification.user_id.in_(user_ids), Notification.kind == "malicious_detected"
            )
        )
    )


def test_each_member_of_a_project_using_the_package_gets_one_alert(
    sync_session: Session,
) -> None:
    # Packages other tests left in the catalog get their verdict here, so the
    # run below flags one package only.
    assert refresh_malicious_catalog.apply().successful()

    using = _seed_project()
    archived = _seed_project(archived=True)
    removed = _seed_project(scans=2)
    purl = _flagged_purl(sync_session)
    version = _add_package(
        sync_session, purl, [using.scan_ids[0], archived.scan_ids[0], removed.scan_ids[0]]
    )

    summary = refresh_malicious_catalog.apply().get()

    assert summary["skipped_reason"] == "refresh_disabled"
    assert summary["newly_flagged"] == 1
    assert summary["notifications_enqueued"] == 2
    sync_session.refresh(version)
    assert version.malicious_state == "flagged"

    alerts = _alerts(sync_session, [*using.members, using.robot])
    assert sorted(a.user_id for a in alerts) == sorted(using.members)
    for alert in alerts:
        assert alert.target_id == using.project_id
        assert alert.link == f"/projects/{using.project_id}?tab=components&malicious=true"
        assert purl in alert.body
        assert using.project_name in alert.title
    assert _alerts(sync_session, archived.members + removed.members) == []

    # The package is known now: the next run has nothing to say.
    again = refresh_malicious_catalog.apply().get()
    assert again["newly_flagged"] == 0
    assert len(_alerts(sync_session, using.members)) == 2
