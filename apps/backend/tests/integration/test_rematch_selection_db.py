"""Which scans the rematch beat picks, run against real Postgres.

The beat (``enqueue_due_rematches``) and the single-scan task
(``rematch_scan_findings``) are both executed; only the broker and the Trivy
binary are replaced. The Trivy report is recorded output
(``tests/fixtures/trivy/centos7-rpm-sbom-report.json``) for the uploaded
document next to it (``tests/fixtures/sbom_ingest/centos7-rpm-no-os.cdx.json``),
which Trivy matches only once the operating system has been added to its copy.
"""

from __future__ import annotations

import asyncio
import copy
import json
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from core.config import database_url
from core.db import sync_session_scope
from integrations.trivy import TrivyFailed, TrivyResult
from models import Project, Scan, Vulnerability, VulnerabilityFinding
from services.source_preservation_service import preserve_scan_source, scan_source_tarball_path
from tasks import vulnerability_rematch as rematch
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_scan, make_team

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
UPLOAD = FIXTURES / "sbom_ingest" / "centos7-rpm-no-os.cdx.json"
REPORT = FIXTURES / "trivy" / "centos7-rpm-sbom-report.json"
BATCH = 3
OLD = datetime.now(UTC) - timedelta(days=30)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setenv("VULN_REMATCH_BATCH_SIZE", str(BATCH))
    # Scans other tests left in this database are not part of the queue here.
    _elapse(None, datetime.now(UTC) + timedelta(days=365))
    yield
    _elapse(None, datetime.now(UTC) + timedelta(days=365))


def _elapse(ids: list[uuid.UUID] | None, moment: datetime | None) -> None:
    """Set when the scans (all of them for ``None``) were last tried."""
    values: dict[str, Any] = {"last_rematched_at": moment}
    if hasattr(Scan, "rematch_attempted_at"):
        values["rematch_attempted_at"] = moment
    with sync_session_scope() as session:
        stmt = sa.update(Scan).values(**values)
        session.execute(stmt if ids is None else stmt.where(Scan.id.in_(ids)))
        session.commit()


def _seed(build: Callable[[AsyncSession], Any]) -> Any:
    async def _run() -> Any:
        engine = create_async_engine(database_url())
        try:
            factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
            async with factory() as session:
                return await build(session)
        finally:
            await engine.dispose()

    return asyncio.run(_run())


def _project() -> Project:
    async def build(session: AsyncSession) -> Project:
        org = await make_organization(session)
        return await make_project(session, team=await make_team(session, organization=org))

    return _seed(build)


def _scan(project: Project, *, age: timedelta = timedelta(), **kwargs: Any) -> uuid.UUID:
    """A succeeded scan created ``age`` before :data:`OLD`."""

    async def build(session: AsyncSession) -> uuid.UUID:
        scan = await make_scan(
            session,
            project=project,
            **{"status": "succeeded", "created_at": OLD - age, **kwargs},
        )
        return scan.id

    return _seed(build)


def _keep_source(project: Project, scan_id: uuid.UUID, tmp_path: Path) -> None:
    source = tmp_path / f"src-{scan_id}"
    source.mkdir()
    (source / "README.md").write_text("fixture\n")
    kept = preserve_scan_source(
        scan_id=scan_id,
        project_id=project.id,
        source_dir=source,
        scancode_json_path=None,
        sbom_path=UPLOAD,
    )
    assert kept is not None


def _source_scan(tmp_path: Path, *, age: timedelta = timedelta()) -> uuid.UUID:
    project = _project()
    scan_id = _scan(project, age=age)
    _keep_source(project, scan_id, tmp_path)
    return scan_id


def _upload_file(project: Project, scan_id: uuid.UUID, tmp_path: Path) -> Path:
    path = tmp_path / "sbom-ingest" / str(project.id) / f"{scan_id}.cdx.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(UPLOAD.read_bytes())
    return path


def _upload(project: Project, tmp_path: Path, **kwargs: Any) -> uuid.UUID:
    scan_id = _scan(project, kind="sbom", **kwargs)
    _upload_file(project, scan_id, tmp_path)
    return scan_id


@pytest.fixture
def queued(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr(rematch.rematch_scan_findings, "delay", sent.append)
    return sent


def _tick(queued: list[str]) -> list[uuid.UUID]:
    queued.clear()
    rematch.enqueue_due_rematches.run()
    return [uuid.UUID(scan_id) for scan_id in queued]


def _row(scan_id: uuid.UUID) -> Scan:
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        session.expunge(scan)
        return scan


# ---------------------------------------------------------------------------
# Scans that cannot be matched, and scans that keep failing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["container", "source", "sbom"])
def test_scans_without_a_stored_sbom_do_not_hold_the_batch(
    kind: str, tmp_path: Path, queued: list[str]
) -> None:
    """More of them than one batch, all older than the scan that can be matched."""
    without = [_scan(_project(), kind=kind, age=timedelta(days=i + 1)) for i in range(BATCH + 2)]
    matchable = _source_scan(tmp_path)
    # Matched before: a scan never tried sorts ahead of it.
    _elapse([matchable], OLD)

    assert _tick(queued) == [matchable]
    for scan_id in without:
        assert _row(scan_id).last_rematched_at is None, "an unmatched scan reads as matched"


def _tamper(project_id: uuid.UUID, scan_id: uuid.UUID) -> None:
    scan_source_tarball_path(project_id, scan_id).write_bytes(b"\x1f\x8b not an archive")


@pytest.mark.parametrize("failure", ["damaged_archive", "trivy_failed"])
def test_scans_that_keep_failing_do_not_hold_the_batch(
    failure: str, tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    failing = [_source_scan(tmp_path, age=timedelta(days=i + 1)) for i in range(BATCH)]
    healthy = _source_scan(tmp_path)
    _elapse([healthy], OLD)

    def _trivy(*, sbom_path: Path, output_dir: Path) -> TrivyResult:
        raise TrivyFailed("trivy exited 1")

    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy)
    if failure == "damaged_archive":
        for scan_id in failing:
            _tamper(_row(scan_id).project_id, scan_id)

    first = _tick(queued)
    assert set(first) == set(failing)
    for scan_id in first:
        assert rematch.rematch_scan_findings.run(str(scan_id))["skipped"] is True
        assert _row(scan_id).last_rematched_at is None

    assert healthy in _tick(queued)


# ---------------------------------------------------------------------------
# Uploaded SBOMs
# ---------------------------------------------------------------------------


def _trivy_like(report: dict[str, Any]) -> Callable[..., TrivyResult]:
    """Trivy, as far as this document goes: no operating system, no match."""

    def run(sbom_path: Path, output_dir: Path, **_kwargs: Any) -> TrivyResult:
        types = [c.get("type") for c in json.loads(sbom_path.read_bytes())["components"]]
        found = copy.deepcopy(report)
        if "operating-system" not in types:
            found["Results"] = []
        return TrivyResult(report_path=output_dir / "trivy.json", report=found)

    return run


def _ids(session: Session, scan_id: uuid.UUID) -> set[str]:
    return set(
        session.scalars(
            sa.select(Vulnerability.external_id)
            .join(VulnerabilityFinding, VulnerabilityFinding.vulnerability_id == Vulnerability.id)
            .where(VulnerabilityFinding.scan_id == scan_id)
        )
    )


def test_an_uploaded_sbom_gets_the_cves_published_after_its_upload(
    tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    today = json.loads(REPORT.read_text())
    vulnerabilities = today["Results"][0]["Vulnerabilities"]
    new = next(v for v in vulnerabilities if v["Severity"] == "HIGH")
    before = copy.deepcopy(today)
    before["Results"][0]["Vulnerabilities"] = [
        v for v in vulnerabilities if v["VulnerabilityID"] != new["VulnerabilityID"]
    ]

    from tasks import ingest_sbom
    from tasks.notify import send_notification_task

    project = _project()
    scan_id = _scan(project, kind="sbom", status="queued")
    path = _upload_file(project, scan_id, tmp_path)
    with sync_session_scope() as session:
        session.execute(
            sa.update(Scan)
            .where(Scan.id == scan_id)
            .values(scan_metadata={"source_type": "sbom", "sbom_path": str(path)})
        )
        session.commit()
    monkeypatch.setattr(ingest_sbom, "run_trivy_sbom", _trivy_like(before))
    ingest_sbom.ingest_sbom_task.apply(args=[str(scan_id)])
    assert _row(scan_id).status == "succeeded", _row(scan_id).error_message
    with sync_session_scope() as session:
        first = _ids(session, scan_id)
    assert first and new["VulnerabilityID"] not in first

    sent: list[tuple[Any, ...]] = []
    monkeypatch.setattr(send_notification_task, "delay", lambda *args: sent.append(args))
    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy_like(today))
    assert _tick(queued) == [scan_id]
    summary = rematch.rematch_scan_findings.run(str(scan_id))

    assert summary["skipped"] is False, summary
    with sync_session_scope() as session:
        assert _ids(session, scan_id) == first | {new["VulnerabilityID"]}
    assert _row(scan_id).last_rematched_at is not None
    assert {(args[0], args[1]["cve_id"]) for args in sent} == {
        ("new_critical_cve", new["VulnerabilityID"])
    }
    assert path.read_bytes() == UPLOAD.read_bytes(), "the stored upload was changed"


@pytest.mark.parametrize("why", ["archived", "superseded", "older_without_ref", "older_release"])
def test_a_scan_that_is_not_a_current_result_is_left_alone(
    why: str, tmp_path: Path, queued: list[str]
) -> None:
    project = _project()
    older: dict[str, Any] = {"age": timedelta(days=1)}
    if why == "superseded":
        older |= {"ref": "main", "superseded_at": OLD}
    if why == "older_release":
        older |= {"ref": "main", "scan_metadata": {"release": "1.0"}}
    left = _upload(project, tmp_path, **older)
    if why == "archived":
        with sync_session_scope() as session:
            session.execute(
                sa.update(Project).where(Project.id == project.id).values(archived_at=OLD)
            )
            session.commit()
        assert _tick(queued) == []
        return
    current = _upload(project, tmp_path, ref=None if why == "older_without_ref" else "main")

    assert _tick(queued) == [current]
    assert left != current


def test_an_archived_projects_source_scan_is_left_alone(
    tmp_path: Path, queued: list[str]
) -> None:
    scan_id = _source_scan(tmp_path)
    with sync_session_scope() as session:
        session.execute(
            sa.update(Project)
            .where(Project.id == _row(scan_id).project_id)
            .values(archived_at=OLD)
        )
        session.commit()

    assert _tick(queued) == []
