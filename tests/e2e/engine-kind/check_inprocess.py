# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One in-process source scan through the queue, inside the scan worker pod.

Not a unit test: the ``inprocess-kind`` job of ``engine-kind.yml`` runs it in
the worker-scan pod of a kind cluster that has the chart installed. The scan is
a row in the bundled Postgres and a message in the bundled Redis; the pod's own
Celery worker clones the repository and has worker-build list its packages.

Exit code 0 means the scan succeeded and has components.
"""

from __future__ import annotations

import sys
import time
import uuid

from sqlalchemy import func, select

from core.db import sync_session_scope
from models import Organization, Project, Scan, ScanComponent, Team
from tasks.celery_app import celery_app

REPOSITORY = "https://github.com/expressjs/express.git"
WAIT_SECONDS = 900


def _queued_scan() -> uuid.UUID:
    mark = uuid.uuid4().hex[:8]
    with sync_session_scope() as session:
        organization = Organization(name=f"kind {mark}", slug=f"kind-{mark}")
        session.add(organization)
        session.flush()
        team = Team(organization_id=organization.id, name=f"kind {mark}", slug=f"kind-{mark}")
        session.add(team)
        session.flush()
        project = Project(
            team_id=team.id, name=f"kind {mark}", slug=f"kind-{mark}", git_url=REPOSITORY
        )
        session.add(project)
        session.flush()
        scan = Scan(
            project_id=project.id,
            kind="source",
            status="queued",
            progress_percent=0,
            scan_metadata={"engine": "inprocess"},
        )
        session.add(scan)
        session.flush()
        scan_id = scan.id
        session.commit()
    return scan_id


def main() -> int:
    scan_id = _queued_scan()
    celery_app.send_task("trustedoss.scan_source", args=[str(scan_id)])
    deadline = time.monotonic() + WAIT_SECONDS
    while True:
        with sync_session_scope() as session:
            scan = session.execute(select(Scan).where(Scan.id == scan_id)).scalar_one()
            status, error = scan.status, scan.error_message
            components = session.execute(
                select(func.count())
                .select_from(ScanComponent)
                .where(ScanComponent.scan_id == scan_id)
            ).scalar_one()
        if status not in ("queued", "running"):
            break
        if time.monotonic() > deadline:
            print(f"FAIL the scan is still {status} after {WAIT_SECONDS} s")
            return 1
        time.sleep(5)
    print(f"scan {status}, {components} components, error {error!r}")
    return 0 if status == "succeeded" and components > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
