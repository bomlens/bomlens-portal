# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The open-findings gauge counts findings of succeeded scans only.

A re-run that fails before its Trivy stage leaves the earlier attempt's
findings on a ``failed`` scan (issue #565). They are not the project's
current result, so the gauge must not count them.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session

from models import Scan
from services.metrics_service import render_metrics
from tests.integration.test_sca_verdict_vex_import import NPM, World, _migrate_once, load

pytestmark = pytest.mark.integration

__all__ = ["_migrate_once"]  # the module's autouse migration fixture


@pytest.fixture
def world(sync_session: Session) -> Any:
    yield World(sync_session)
    sync_session.rollback()


async def _open_by_severity(db_factory: Any) -> dict[str, int]:
    async with db_factory() as session:
        text = await render_metrics(session)
    found = re.findall(
        r'^bomlens_portal_vulnerability_findings_open\{severity="([^"]+)"\} (\d+)', text, re.M
    )
    assert found, text
    return {severity: int(count) for severity, count in found}


async def test_a_failed_rerun_s_leftover_findings_are_not_counted(
    world: World, db_factory: Any
) -> None:
    before = await _open_by_severity(db_factory)
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")

    counted = await _open_by_severity(db_factory)
    assert sum(counted.values()) > sum(before.values())  # a succeeded scan counts

    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(status="failed"))
    world.s.commit()

    assert await _open_by_severity(db_factory) == before
