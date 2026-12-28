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
import os
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from core.config import database_url
from core.db import sync_session_scope
from integrations.trivy import TrivyFailed, TrivyResult, trivy_db_downloaded_at
from models import Project, Scan, TransitionApproval, Vulnerability, VulnerabilityFinding
from schemas.admin_ops import HealthComponent
from services import rematch_queue
from services.source_preservation_service import preserve_scan_source, scan_source_tarball_path
from tasks import vulnerability_rematch as rematch
from tasks.scan_source_cleaner import scan_source_cleaner_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_scan, make_team

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
UPLOAD = FIXTURES / "sbom_ingest" / "centos7-rpm-no-os.cdx.json"
REPORT = FIXTURES / "trivy" / "centos7-rpm-sbom-report.json"
LOCALES = Path(__file__).resolve().parents[3] / "frontend" / "src" / "locales"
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
    """Set when the scans (all of them for ``None``) were last matched."""
    with sync_session_scope() as session:
        stmt = sa.update(Scan).values(last_rematched_at=moment, rematch_attempted_at=moment)
        session.execute(stmt if ids is None else stmt.where(Scan.id.in_(ids)))
        session.commit()


def _seed[T](build: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def _run() -> T:
        engine = create_async_engine(database_url())
        try:
            factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
            async with factory() as session:
                return await build(session)
        finally:
            await engine.dispose()

    return asyncio.run(_run())


def _skipped(scan_id: uuid.UUID, reason: str | None) -> uuid.UUID:
    with sync_session_scope() as session:
        session.execute(
            sa.update(Scan).where(Scan.id == scan_id).values(rematch_skip_reason=reason)
        )
        session.commit()
    return scan_id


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


def _source_scan(tmp_path: Path, **kwargs: Any) -> uuid.UUID:
    project = _project()
    scan_id = _scan(project, **kwargs)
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
        # Its turn is on record, or every tick would look at it again first.
        assert (_row(scan_id).rematch_attempted_at is None) is (kind == "container")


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


# ---------------------------------------------------------------------------
# Turns
# ---------------------------------------------------------------------------


def _long_ago(scan_id: uuid.UUID) -> None:
    """The scan had its last turn a while ago, whatever came of it."""
    with sync_session_scope() as session:
        session.execute(
            sa.update(Scan).where(Scan.id == scan_id).values(rematch_attempted_at=OLD)
        )
        session.commit()


def test_a_scan_whose_task_never_reports_back_is_not_first_in_line_again(
    tmp_path: Path, queued: list[str]
) -> None:
    """A worker killed for memory writes nothing. The turn is on record before
    the task is sent, so the next tick goes on to the next scan."""
    lost = [_source_scan(tmp_path, age=timedelta(days=i + 1)) for i in range(BATCH)]
    waiting = _source_scan(tmp_path)

    assert set(_tick(queued)) == set(lost)
    assert _tick(queued) == [waiting]


def test_new_scans_do_not_go_ahead_of_older_ones(tmp_path: Path, queued: list[str]) -> None:
    """A scan never matched again is as old as its own match, not first."""
    waiting = _source_scan(tmp_path)
    _elapse([waiting], OLD)
    for _ in range(BATCH):
        project = _project()
        _keep_source(project, _scan(project, created_at=datetime.now(UTC)), tmp_path)

    assert _tick(queued)[0] == waiting


def test_a_task_that_could_not_be_sent_keeps_its_turn(
    tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    unsent, sent = _source_scan(tmp_path, age=timedelta(days=1)), _source_scan(tmp_path)

    def _flaky(scan_id: str) -> None:
        if scan_id == str(unsent):
            raise RuntimeError("broker gone")
        queued.append(scan_id)

    with monkeypatch.context() as patched:
        patched.setattr(rematch.rematch_scan_findings, "delay", _flaky)
        summary = rematch.enqueue_due_rematches.run()
    assert summary == {"checked": 2, "enqueued": 1, "ineligible": 0}
    assert queued == [str(sent)]

    assert _tick(queued) == [unsent]


def test_the_beat_does_not_wait_for_a_scan_being_matched(
    tmp_path: Path, queued: list[str]
) -> None:
    busy, free = _source_scan(tmp_path, age=timedelta(days=1)), _source_scan(tmp_path)
    with sync_session_scope() as other:
        other.execute(sa.select(Scan.id).where(Scan.id == busy).with_for_update())
        assert _tick(queued) == [free]
        other.rollback()


def test_an_sbom_file_that_comes_back_is_matched_on_the_next_turn(
    tmp_path: Path, queued: list[str]
) -> None:
    """A restored backup or a remounted volume."""
    project = _project()
    scan_id = _scan(project, kind="sbom")
    assert _tick(queued) == []
    assert _row(scan_id).rematch_skip_reason == "no_stored_sbom"

    _upload_file(project, scan_id, tmp_path)
    _long_ago(scan_id)
    assert _tick(queued) == [scan_id]


def test_an_archive_without_an_sbom_is_tried_once(tmp_path: Path, queued: list[str]) -> None:
    project = _project()
    scan_id = _scan(project)
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.txt").write_text("a")
    preserve_scan_source(
        scan_id=scan_id, project_id=project.id, source_dir=source, scancode_json_path=None
    )
    assert _tick(queued) == [scan_id]
    rematch.rematch_scan_findings.run(str(scan_id))
    assert _row(scan_id).rematch_skip_reason == "no_sbom_in_archive"

    _long_ago(scan_id)
    assert _tick(queued) == []


def test_a_match_clears_the_reason_of_the_failure_before_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = _source_scan(tmp_path)

    def _fails(**_kwargs: Any) -> TrivyResult:
        raise TrivyFailed("trivy exited 1")

    monkeypatch.setattr(rematch, "run_trivy_sbom", _fails)
    rematch.rematch_scan_findings.run(str(scan_id))
    assert _row(scan_id).rematch_skip_reason == "trivy_failed"

    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy_like(json.loads(REPORT.read_text())))
    assert rematch.rematch_scan_findings.run(str(scan_id))["skipped"] is False
    row = _row(scan_id)
    assert row.rematch_skip_reason is None
    assert row.last_rematched_at == row.rematch_attempted_at is not None


# ---------------------------------------------------------------------------
# Reading the stored upload
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["link", "fifo", "directory"])
def test_only_a_regular_file_is_read_as_an_upload(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Other scans' builds write to the same workspace."""
    project = _project()
    scan_id = _scan(project, kind="sbom")
    path = _upload_file(project, scan_id, tmp_path)
    path.unlink()
    if kind == "link":
        path.symlink_to(UPLOAD)
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path.mkdir()
    calls: list[Any] = []
    monkeypatch.setattr(rematch, "run_trivy_sbom", lambda **kwargs: calls.append(kwargs))

    assert rematch.rematch_scan_findings.run(str(scan_id))["skipped"] is True
    assert calls == []
    assert _row(scan_id).rematch_skip_reason == "IngestedSbomUnreadable"


@pytest.mark.parametrize("renamed", [1, 0])
def test_trivy_reads_the_names_the_upload_was_stored_under(
    renamed: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Go standard library of a BomLens upload is renamed for Trivy only if
    the ingest stored it renamed (``BOMLENS_FORMAT_COMPAT_ENABLED``)."""
    project = _project()
    record = {"bomlens_format_compat": {"scan_targets_removed": 0, "stdlib_renamed": renamed}}
    scan_id = _scan(project, kind="sbom", scan_metadata=record if renamed else {})
    new_name = "pkg:github/golang/go@go1.25.5"
    _upload_file(project, scan_id, tmp_path).write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"tools": {"components": [{"name": "BomLens"}]}},
                "components": [{"type": "library", "name": "stdlib", "purl": new_name}],
            }
        )
    )
    read: list[str] = []

    def _trivy(*, sbom_path: Path, output_dir: Path) -> TrivyResult:
        read.extend(c["purl"] for c in json.loads(sbom_path.read_bytes())["components"])
        return TrivyResult(report_path=output_dir / "t.json", report={"Results": []})

    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy)
    assert rematch.rematch_scan_findings.run(str(scan_id))["skipped"] is False
    assert read == ["pkg:golang/stdlib@1.25.5" if renamed else new_name]


# ---------------------------------------------------------------------------
# How long an upload is kept
# ---------------------------------------------------------------------------


def test_an_uploads_original_goes_with_its_scan(tmp_path: Path) -> None:
    project = _project()
    current, deleted = _upload(project, tmp_path), _upload(project, tmp_path, ref="old")
    failed = _scan(project, kind="sbom", status="failed", ref="other")
    paths = {
        scan_id: _upload_file(project, scan_id, tmp_path) for scan_id in (current, deleted, failed)
    }
    # Written before its scan row is committed: not a leftover yet.
    being_uploaded = _upload_file(project, uuid.uuid4(), tmp_path)
    foreign = being_uploaded.with_name("notes.txt")
    foreign.write_text("not ours")
    gone_project = tmp_path / "sbom-ingest" / str(uuid.uuid4()) / f"{uuid.uuid4()}.cdx.json"
    gone_project.parent.mkdir()
    gone_project.write_text("{}")
    two_days_ago = time.time() - 2 * 24 * 3600
    for path in (*paths.values(), foreign, gone_project):
        os.utime(path, (two_days_ago, two_days_ago))
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.id == deleted))
        session.commit()

    scan_source_cleaner_task.run()

    assert {i for i, path in paths.items() if path.exists()} == {current, failed}
    assert being_uploaded.exists() and foreign.exists()
    assert not gone_project.parent.exists()


# ---------------------------------------------------------------------------
# What an administrator sees
# ---------------------------------------------------------------------------


def _states() -> dict[str, int]:
    return _seed(rematch_queue.rematch_state_counts)


def test_the_state_counts_follow_the_queue(
    tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _states()

    def added() -> dict[str, int]:
        return {k: v - before[k] for k, v in _states().items() if v != before[k]}

    project = _project()
    _upload(project, tmp_path, age=timedelta(days=1))  # replaced by the next
    good = _upload(project, tmp_path)
    broken = _source_scan(tmp_path)
    _tamper(_row(broken).project_id, broken)
    _scan(_project(), kind="container")
    _scan(_project())  # nothing stored
    assert added() == {"overdue": 3, "container": 1}, "nothing has been tried yet"

    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy_like(json.loads(REPORT.read_text())))
    for scan_id in _tick(queued):
        rematch.rematch_scan_findings.run(str(scan_id))

    assert added() == {"current": 1, "failing": 1, "no_sbom": 1, "container": 1}
    assert _row(good).last_rematched_at is not None


def test_the_health_row_and_the_metric_report_the_scans_behind(tmp_path: Path) -> None:
    from services.admin_health_service import _probe_vulnerability_rematch
    from services.metrics_service import render_metrics

    _source_scan(tmp_path)
    failing = _source_scan(tmp_path)
    _tamper(_row(failing).project_id, failing)
    rematch.rematch_scan_findings.run(str(failing))
    counts = _states()
    row = _seed(_probe_vulnerability_rematch)
    assert counts["overdue"] >= 1 and counts["failing"] >= 1
    behind = counts["overdue"] + counts["failing"]
    assert (row.status, row.value) == ("degraded", behind)
    assert row.detail_params == {
        "count": behind + counts["current"],
        "overdue": counts["overdue"],
        "failing": counts["failing"],
        "no_sbom": counts["no_sbom"],
    }
    document = _seed(lambda _session: render_metrics())
    for state, count in counts.items():
        assert f'bomlens_portal_rematch_scans{{state="{state}"}} {count}' in document


@pytest.mark.parametrize(
    ("requested", "scanned", "tip", "superseded", "live"),
    [
        (None, None, None, False, True),  # unpinned
        ("a" * 40, "a" * 40, "a" * 40, False, True),  # the tip's scan
        ("a" * 40, "a" * 40, "b" * 40, False, False),  # an older commit
        ("a" * 40, None, None, False, False),  # neither commit known
        ("a" * 40, None, "a" * 40, False, False),
        (None, None, None, True, False),  # superseded
    ],
)
def test_only_a_live_result_is_announced(
    requested: str | None, scanned: str | None, tip: str | None, superseded: bool, live: bool
) -> None:
    scan_id = _scan(_project(), superseded_at=OLD if superseded else None)
    with sync_session_scope() as session:
        session.execute(
            sa.update(Scan)
            .where(Scan.id == scan_id)
            .values(requested_sha=requested, scanned_sha=scanned, ref_tip_sha=tip)
        )
        assert session.scalar(rematch_queue.is_live_result_stmt(scan_id)) is live


def test_a_container_scan_takes_no_turn(queued: list[str]) -> None:
    """Nothing of it can be matched again, so the beat does not even look."""
    scan_id = _scan(_project(), kind="container")
    with sync_session_scope() as session:
        claim = rematch_queue.claim_due(
            session, cutoff=datetime.now(UTC), batch_size=BATCH, now=datetime.now(UTC)
        )
        session.commit()
    assert claim.checked == 0
    row = _row(scan_id)
    assert row.rematch_attempted_at is None and row.rematch_skip_reason is None


def test_a_replaced_source_scan_is_left_alone(tmp_path: Path, queued: list[str]) -> None:
    """Its archive is still there when the newer scan could not keep its own."""
    replaced = _source_scan(tmp_path, superseded_at=OLD)
    assert _tick(queued) == []
    assert _row(replaced).rematch_attempted_at is None


@pytest.mark.parametrize("since_the_beat", ["nothing", "superseded", "archived"])
def test_a_result_replaced_while_its_task_waited_is_not_announced(
    since_the_beat: str, tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its findings are still brought up to date."""
    from tasks.notify import send_notification_task

    sent: list[Any] = []
    monkeypatch.setattr(send_notification_task, "delay", lambda *args: sent.append(args))
    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy_like(json.loads(REPORT.read_text())))
    project = _project()
    scan_id = _scan(project, kind="sbom", status="queued")
    path = _upload_file(project, scan_id, tmp_path)
    _ingest_without_findings(scan_id, path, monkeypatch)
    assert _tick(queued) == [scan_id]
    with sync_session_scope() as session:
        if since_the_beat == "superseded":
            session.execute(sa.update(Scan).where(Scan.id == scan_id).values(superseded_at=OLD))
        elif since_the_beat == "archived":
            session.execute(
                sa.update(Project).where(Project.id == project.id).values(archived_at=OLD)
            )
        session.commit()

    assert rematch.rematch_scan_findings.run(str(scan_id))["skipped"] is False
    with sync_session_scope() as session:
        assert _ids(session, scan_id)
    assert bool(sent) is (since_the_beat == "nothing")


def _link_upload(scan_id: uuid.UUID, path: Path) -> None:
    with sync_session_scope() as session:
        session.execute(
            sa.update(Scan)
            .where(Scan.id == scan_id)
            .values(scan_metadata={"source_type": "sbom", "sbom_path": str(path)})
        )
        session.commit()


def _ingest_without_findings(
    scan_id: uuid.UUID, path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run the upload's own scan against a database that knows no CVE."""
    from tasks import ingest_sbom

    _link_upload(scan_id, path)
    monkeypatch.setattr(
        ingest_sbom,
        "run_trivy_sbom",
        lambda *, output_dir, **_: TrivyResult(
            report_path=output_dir / "t.json", report={"Results": []}
        ),
    )
    ingest_sbom.ingest_sbom_task.apply(args=[str(scan_id)])
    assert _row(scan_id).status == "succeeded"


# ---------------------------------------------------------------------------
# Overlapping ticks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("stored", [True, False])
def test_two_overlapping_ticks_do_not_take_the_same_scan(
    stored: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second tick runs, and commits, after the first has read the queue
    and before it records its turns: two sessions, two transactions."""
    scan_id = _source_scan(tmp_path) if stored else _scan(_project())
    looked = rematch_queue._has_stored_sbom
    inner: list[rematch_queue.Claim] = []

    def _claim(session: Session, now: datetime) -> rematch_queue.Claim:
        return rematch_queue.claim_due(
            session, cutoff=now - timedelta(hours=6), batch_size=BATCH, now=now
        )

    first_now = datetime.now(UTC)
    second_now = first_now + timedelta(seconds=1)

    def _overlap(kind: str, project_id: uuid.UUID, found: uuid.UUID) -> bool:
        if not inner:
            monkeypatch.setattr(rematch_queue, "_has_stored_sbom", looked)
            with sync_session_scope() as other:
                inner.append(_claim(other, second_now))
                other.commit()
        return looked(kind, project_id, found)

    monkeypatch.setattr(rematch_queue, "_has_stored_sbom", _overlap)
    with sync_session_scope() as session:
        outer = _claim(session, first_now)
        session.commit()

    assert [i for i, _ in inner[0].scans] == ([scan_id] if stored else [])
    assert outer.scans == []
    assert _row(scan_id).rematch_attempted_at == second_now, "the first tick took it again"


# ---------------------------------------------------------------------------
# What stands in the way of an upload, and what does not
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("ref", "hidden"), [(None, True), ("main", False)])
def test_a_newer_container_scan_without_a_ref_replaces_an_upload_without_one(
    ref: str | None, hidden: bool, tmp_path: Path, queued: list[str]
) -> None:
    """The guide says so: scans without a ref are one group, whatever their kind."""
    project = _project()
    upload = _upload(project, tmp_path)
    _scan(project, kind="container", ref=ref, created_at=OLD + timedelta(days=1))
    assert _tick(queued) == ([] if hidden else [upload])


# ---------------------------------------------------------------------------
# The sweep, continued
# ---------------------------------------------------------------------------


def _age(*paths: Path) -> None:
    two_days_ago = time.time() - 2 * 24 * 3600
    for path in paths:
        os.utime(path, (two_days_ago, two_days_ago))


def test_a_directory_named_like_an_upload_does_not_end_the_sweep(tmp_path: Path) -> None:
    """Several leftovers, so that some come after the directory in any order."""
    project_dir = tmp_path / "sbom-ingest" / str(uuid.uuid4())
    project_dir.mkdir(parents=True)
    odd = [project_dir / f"{uuid.uuid4()}.cdx.json" for _ in range(3)]
    leftovers = [project_dir / f"{uuid.uuid4()}.cdx.json" for _ in range(6)]
    for path in odd:
        path.mkdir()
        (path / "inside.txt").write_text("not ours")
    for path in leftovers:
        path.write_text("{}")
    _age(*odd, *leftovers)

    with structlog.testing.capture_logs() as logs:
        scan_source_cleaner_task.run()

    assert not any(path.exists() for path in leftovers)
    assert all((path / "inside.txt").exists() for path in odd)
    events = [entry["event"] for entry in logs]
    assert events.count("uploaded_sbom_is_a_directory") == len(odd)
    assert "uploaded_sbom_sweep_failed" not in events


def test_the_sweep_does_not_follow_a_linked_project_directory(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    kept = elsewhere / f"{uuid.uuid4()}.cdx.json"
    kept.write_text("{}")
    _age(kept)
    root = tmp_path / "sbom-ingest"
    root.mkdir()
    link = root / str(uuid.uuid4())
    link.symlink_to(elsewhere, target_is_directory=True)

    scan_source_cleaner_task.run()

    assert kept.exists() and link.is_symlink()


# ---------------------------------------------------------------------------
# Two-person approvals
# ---------------------------------------------------------------------------


def test_a_pending_approval_outlives_an_uploads_first_rematch(
    tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks import ingest_sbom
    from tasks.notify import send_notification_task

    today = json.loads(REPORT.read_text())
    vulnerabilities = today["Results"][0]["Vulnerabilities"]
    before = copy.deepcopy(today)
    before["Results"][0]["Vulnerabilities"] = vulnerabilities[:1]
    monkeypatch.setattr(send_notification_task, "delay", lambda *args: None)

    project = _project()
    scan_id = _scan(project, kind="sbom", status="queued", ref="main")
    path = _upload_file(project, scan_id, tmp_path)
    _link_upload(scan_id, path)
    monkeypatch.setattr(ingest_sbom, "run_trivy_sbom", _trivy_like(before))
    ingest_sbom.ingest_sbom_task.apply(args=[str(scan_id)])

    def _asked(session: Session) -> tuple[uuid.UUID, uuid.UUID | None]:
        row = session.execute(
            sa.select(VulnerabilityFinding.id, VulnerabilityFinding.security_finding_id)
            .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
            .where(
                VulnerabilityFinding.scan_id == scan_id,
                Vulnerability.external_id == vulnerabilities[0]["VulnerabilityID"],
            )
        ).one()
        return row[0], row[1]

    with sync_session_scope() as session:
        finding = _asked(session)
        assert finding[1] is not None
        approval = TransitionApproval(
            security_finding_id=finding[1],
            team_id=project.team_id,
            target_status="not_affected",
            justification="not reachable",
        )
        session.add(approval)
        session.commit()
        approval_id = approval.id

    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy_like(today))
    assert _tick(queued) == [scan_id]
    assert rematch.rematch_scan_findings.run(str(scan_id))["skipped"] is False

    with sync_session_scope() as session:
        assert len(_ids(session, scan_id)) > 1, "the rematch added nothing"
        assert _asked(session) == finding
        kept = session.get(TransitionApproval, approval_id)
        assert kept is not None
        assert (kept.state, kept.security_finding_id) == ("pending", finding[1])


# ---------------------------------------------------------------------------
# When a scan counts as behind
# ---------------------------------------------------------------------------

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)


def _hours(count: float) -> timedelta:
    return timedelta(hours=count)


@pytest.mark.parametrize(
    ("downloaded_ago", "self_refresh", "limit_ago"),
    [
        (100, "true", 100),  # past the catch-up time: the database's arrival
        (72, "true", 72),
        (71, "true", 96),  # not yet: one refresh plus the catch-up time
        (1, "true", 96),
        (1, "false", 72 + 168),  # only the weekly refresh brings a new one
        (500, "false", 500),
        (None, "true", 96),  # unknown: by age
        (None, "false", 72 + 168),
        (-5, "true", 96),  # a clock ahead of ours
    ],
)
def test_a_scan_is_behind_a_database_not_a_clock(
    downloaded_ago: float | None,
    self_refresh: str,
    limit_ago: float,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRIVY_DB_BOOTSTRAP_ON_START", self_refresh)
    monkeypatch.delenv("TRIVY_DB_REFRESH_HOURS", raising=False)
    downloaded = None if downloaded_ago is None else NOW - _hours(downloaded_ago)
    assert rematch_queue.behind_before(NOW, downloaded) == NOW - _hours(limit_ago)


def test_a_weekly_interval_is_given_its_week(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULN_REMATCH_INTERVAL_HOURS", "168")
    assert rematch_queue.catch_up_hours() == 192


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        (
            {"UpdatedAt": "2026-11-01T00:00:00Z", "DownloadedAt": "2026-12-20T00:00:00Z"},
            datetime(2026, 12, 20, tzinfo=UTC),
        ),
        ({"UpdatedAt": "2026-11-01T00:00:00Z"}, datetime(2026, 11, 1, tzinfo=UTC)),
        ({"UpdatedAt": "2026-11-01T00:00:00Z", "DownloadedAt": "0001-01-01T00:00:00Z"}, None),
        (None, None),
    ],
)
def test_the_databases_arrival_is_read_from_its_metadata(
    metadata: dict[str, str] | None,
    expected: datetime | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy"))
    if metadata is not None:
        (tmp_path / "trivy" / "db").mkdir(parents=True)
        (tmp_path / "trivy" / "db" / "metadata.json").write_text(json.dumps(metadata))
    assert trivy_db_downloaded_at() == expected


def test_the_counts_use_the_databases_arrival(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Matched 200 hours ago: fine while no newer database came, behind once
    one has been here longer than the catch-up time."""
    before = _states()
    now = datetime.now(UTC)
    _elapse([_source_scan(tmp_path)], now - _hours(200))

    def added(arrived_ago: float) -> dict[str, int]:
        monkeypatch.setattr(
            rematch_queue, "trivy_db_downloaded_at", lambda: now - _hours(arrived_ago)
        )
        counts = _states()
        return {k: counts[k] - before[k] for k in ("current", "overdue")}

    # Every other scan in the database is far in the future (see _alone).
    assert added(300) == {"current": 1, "overdue": 0}
    assert added(100) == {"current": 0, "overdue": 1}


@pytest.mark.parametrize(
    ("current", "overdue", "failing", "attention"),
    [
        (0, 0, 0, False),
        (900, 0, 0, False),
        (900, 1, 0, True),
        (3, 0, 1, False),
        (0, 0, 1, False),  # the only scan there is
        (3, 0, 2, False),
        (2, 0, 2, True),
        (0, 0, 5, True),
    ],
)
def test_one_failing_scan_does_not_hold_the_health_row(
    current: int, overdue: int, failing: int, attention: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import admin_health_service

    counts = dict.fromkeys(rematch_queue.REMATCH_STATES, 0) | {
        "current": current,
        "overdue": overdue,
        "failing": failing,
        "container": 9,
    }

    async def _counts(_session: AsyncSession) -> dict[str, int]:
        return counts

    monkeypatch.setattr(rematch_queue, "rematch_state_counts", _counts)
    row = _seed(admin_health_service._probe_vulnerability_rematch)
    assert row.status == ("degraded" if attention else "ok")
    assert row.value == overdue + failing
    if failing:
        assert f"{failing} of" in (row.detail or "")
        assert "failing" in (row.detail_code or "")


def test_a_worker_that_dies_on_a_scan_makes_it_failing_not_overdue(
    tmp_path: Path, queued: list[str]
) -> None:
    """Nothing is written then but the turn. As overdue it would hold the
    health row for good."""
    before = _states()
    scan_id = _source_scan(tmp_path)
    assert _tick(queued) == [scan_id]
    after = _states()
    assert (after["failing"] - before["failing"], after["overdue"] - before["overdue"]) == (1, 0)


def test_an_upload_with_types_trivy_cannot_read_is_matched_again(
    tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The upgrade guide says such an upload need not be uploaded again."""
    document = json.loads((FIXTURES / "sbom" / "bomlens-firmware-root.cdx.json").read_text())
    assert document["metadata"]["component"]["type"] == "firmware"
    document["components"][1]["type"] = "firmware"
    project = _project()
    scan_id = _scan(project, kind="sbom")
    _upload_file(project, scan_id, tmp_path).write_text(json.dumps(document))

    seen: list[str] = []

    def _trivy(*, sbom_path: Path, output_dir: Path) -> TrivyResult:
        given = json.loads(sbom_path.read_text())
        seen.append(given["metadata"]["component"]["type"])
        seen.append(given["components"][1]["type"])
        return TrivyResult(report_path=output_dir / "r.json", report={"Results": []})

    monkeypatch.setattr(rematch, "run_trivy_sbom", _trivy)
    assert _tick(queued) == [scan_id]
    assert rematch.rematch_scan_findings.run(str(scan_id))["skipped"] is False
    assert seen == ["application", "library"]


# ---------------------------------------------------------------------------
# Stored SBOMs that are gone
# ---------------------------------------------------------------------------


def _health_of_only(scan_ids: list[uuid.UUID]) -> HealthComponent:
    """The row of an installation with these scans alone. Not committed."""
    from services.admin_health_service import _probe_vulnerability_rematch

    async def build(session: AsyncSession) -> HealthComponent:
        mine = sa.select(Scan.project_id).where(Scan.id.in_(scan_ids))
        await session.execute(
            sa.update(Project)
            .where(Project.id.not_in(mine), Project.archived_at.is_(None))
            .values(archived_at=sa.func.now()),
            execution_options={"synchronize_session": False},
        )
        return await _probe_vulnerability_rematch(session)

    return _seed(build)


def test_scans_whose_files_are_all_gone_do_not_read_as_up_to_date(
    tmp_path: Path, queued: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    source, upload = _source_scan(tmp_path), _upload(_project(), tmp_path)
    container = _scan(_project(), kind="container")
    everything = [source, upload, container]
    _elapse([source, upload], datetime.now(UTC) - _hours(7))
    assert _health_of_only(everything).detail_code == "vulnerability_rematch.up_to_date"

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "not-mounted"))
    assert _tick(queued) == []

    row = _health_of_only(everything)
    assert (row.status, row.value) == ("degraded", 2)
    assert row.detail_code == "vulnerability_rematch.no_sbom"
    assert row.detail_params == {"count": 0, "overdue": 0, "failing": 0, "no_sbom": 2}


@pytest.mark.parametrize(
    ("kind", "reason", "retention", "status", "code"),
    [
        ("source", "no_stored_sbom", "latest", "degraded", "no_sbom"),
        ("source", "no_stored_sbom", "sbom-only", "degraded", "no_sbom"),
        # Never kept, by the operator's choice.
        ("source", "no_stored_sbom", "none", "ok", "up_to_date_and_no_sbom"),
        ("sbom", "no_stored_sbom", "none", "degraded", "no_sbom"),
        # The file is there and never held an SBOM.
        ("source", "no_sbom_in_archive", "latest", "ok", "up_to_date_and_no_sbom"),
        ("container", None, "latest", "ok", "up_to_date"),
    ],
)
def test_only_an_sbom_that_should_be_stored_counts_as_lost(
    kind: str,
    reason: str | None,
    retention: str,
    status: str,
    code: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCAN_SOURCE_RETENTION", retention)
    scan_id = _skipped(_scan(_project(), kind=kind), reason)
    row = _health_of_only([scan_id])
    assert (row.status, row.detail_code) == (status, f"vulnerability_rematch.{code}")


def test_one_scan_without_its_file_is_only_counted(tmp_path: Path) -> None:
    """A project keeps one archive for all of its branches."""
    matched = _source_scan(tmp_path)
    _elapse([matched], datetime.now(UTC))
    row = _health_of_only([matched, _skipped(_scan(_project()), "no_stored_sbom")])
    assert (row.status, row.value) == ("ok", 0)
    assert row.detail == "1 scan up to date, 1 without a stored SBOM"


def test_a_lost_upload_is_said_while_other_scans_still_match(tmp_path: Path) -> None:
    """One newer scan used to be enough to read as healthy again."""
    matched = _source_scan(tmp_path)
    _elapse([matched], datetime.now(UTC))
    lost = _skipped(_scan(_project(), kind="sbom"), "no_stored_sbom")

    row = _health_of_only([matched, lost])

    assert (row.status, row.detail_code) == ("degraded", "vulnerability_rematch.upload_lost")
    assert (row.value, row.detail_params) == (1, {"count": 1})


def test_an_upload_replaced_by_a_newer_one_is_not_lost(tmp_path: Path) -> None:
    project = _project()
    old = _skipped(_scan(project, kind="sbom", age=timedelta(days=1)), "no_stored_sbom")
    newest = _upload(project, tmp_path)
    _elapse([newest], datetime.now(UTC))
    # Some other scan without an SBOM, so that uploads are looked at at all.
    other = _skipped(_scan(_project()), "no_stored_sbom")

    row = _health_of_only([old, newest, other])

    assert (row.status, row.detail_code) == ("ok", "vulnerability_rematch.up_to_date_and_no_sbom")


def test_a_queue_that_is_behind_is_said_before_a_lost_upload(tmp_path: Path) -> None:
    behind = _source_scan(tmp_path)
    _long_ago(behind)
    lost = _skipped(_scan(_project(), kind="sbom"), "no_stored_sbom")

    row = _health_of_only([behind, lost])

    assert row.status == "degraded"
    assert row.detail_code == "vulnerability_rematch.overdue_and_no_sbom"


@pytest.mark.parametrize("overdue", [0, 2])
@pytest.mark.parametrize("failing", [0, 1])
@pytest.mark.parametrize("no_sbom", [0, 3])
@pytest.mark.parametrize("current", [0, 4])
def test_every_state_of_the_health_row_is_translated(
    overdue: int, failing: int, no_sbom: int, current: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.admin_health_service import _probe_vulnerability_rematch

    counts = dict.fromkeys(rematch_queue.REMATCH_STATES, 0) | {
        "current": current,
        "overdue": overdue,
        "failing": failing,
        "no_sbom": no_sbom,
    }

    async def _counts(_session: AsyncSession) -> dict[str, int]:
        return counts

    async def _no_lost_upload(_session: AsyncSession) -> int:
        return 0

    monkeypatch.setattr(rematch_queue, "rematch_state_counts", _counts)
    monkeypatch.setattr(rematch_queue, "lost_uploads", _no_lost_upload)
    row = _seed(_probe_vulnerability_rematch)
    group, _, state = (row.detail_code or "").partition(".")
    shown = {"overdue": overdue, "failing": failing, "no_sbom": no_sbom}
    for language in ("en", "ko"):
        path = LOCALES / language / "admin.json"
        text = json.loads(path.read_text())["admin"]["health"]["detail"][group][state]
        for name, count in shown.items():
            assert (f"{{{{{name}}}}}" in text) is (count > 0), (language, state, name)
        assert ("VULN_REMATCH_BATCH_SIZE" in text) is (overdue > 0)
    assert ("VULN_REMATCH_BATCH_SIZE" in (row.detail or "")) is (overdue > 0)
