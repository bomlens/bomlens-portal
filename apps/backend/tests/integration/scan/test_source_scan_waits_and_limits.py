# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A source scan that is cancelled while it waits for ``worker-build``, and one
whose npm lockfile is over a limit. Both against the real scan row."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from integrations import npm_lockfile
from integrations.build_worker import client
from models import Scan
from tests._db_required import migrate_to_head
from tests.integration.scan.test_scan_source_trivy import _seed_queued_scan

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _scan(session: Session, scan_id: uuid.UUID) -> Scan:
    session.expire_all()
    return session.execute(select(Scan).where(Scan.id == scan_id)).scalar_one()


def test_a_scan_cancelled_while_it_waits_stops_and_stays_cancelled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    from tasks.scan_source import scan_source_task

    scan_id, _ = _seed_queued_scan(sync_session)
    looks = 0

    def look() -> tuple[list[client.Status], bool]:
        nonlocal looks
        looks += 1
        assert looks < 10, "the wait did not end"
        if looks == 3:
            with sync_session_scope() as session:
                session.execute(update(Scan).where(Scan.id == scan_id).values(status="cancelled"))
                session.commit()
        return [client.Status("192.0.2.1", 1, "a", busy=True, key=None, preset=False)], False

    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "mock")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setattr(client, "_look", look)
    monkeypatch.setattr(client, "_BUSY_POLL_SECONDS", 0.01)
    monkeypatch.setattr(
        "tasks.scan_source.scan_executor.get_executor", client.BuildWorkerExecutor
    )
    scan_source_task.apply(args=[str(scan_id)])
    assert looks == 3
    scan = _scan(sync_session, scan_id)
    assert (scan.status, scan.error_message) == ("cancelled", None)


@pytest.mark.parametrize("engine_result", [False, True])
@pytest.mark.parametrize(
    ("limit", "value", "over"),
    [
        ("MAX_LOCKFILE_BYTES", 40, True),
        ("MAX_LOCKFILE_MARKS", 3, True),
        ("MAX_PACKAGES", 1, True),
        ("MAX_PACKAGES", 3, False),
    ],
)
def test_a_lockfile_over_a_limit_is_recorded_with_the_scan(
    limit: str,
    value: int,
    over: bool,
    engine_result: bool,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    sync_session: Session,
) -> None:
    from tasks.scan_source import persist_sbom_components

    packages: dict[str, Any] = {
        "": {"devDependencies": {"b": "1"}},
        "node_modules/a": {"version": "1.0.0"},
        "node_modules/b": {"version": "1.0.0", "dev": True},
    }
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": packages}))
    monkeypatch.setattr(npm_lockfile, limit, value)
    scan_id, _ = _seed_queued_scan(sync_session)
    persist_sbom_components(
        sync_session,
        scan_uuid=scan_id,
        sbom={"components": [{"purl": "pkg:npm/a@1.0.0", "name": "a", "version": "1.0.0"}]},
        source_dir=tmp_path,
        engine_result=engine_result,
    )
    sync_session.commit()
    outcomes = (_scan(sync_session, scan_id).scan_metadata or {}).get("stage_outcomes")
    assert outcomes == ({"scope_filter": {"reason": "too_large"}} if over else None)
