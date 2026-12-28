# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``scans.fetched_branch``: a scan that named no ref and read the default branch.

What changes is one layout: in a project with a result of a source scan that
named the main line, a newer scan that received the main line without naming it becomes
the current one, for every reader at once. In a project without such a result
the newest scan of any kind is current, whatever was received. Nothing changes
for the exact ``?ref=`` read, retention, supersession and the baseline rule.
"""

from __future__ import annotations

import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import sync_session_scope
from models import Project, Scan
from tests._helpers import make_scan
from tests.integration.test_current_scan_counts import (  # noqa: F401
    NOW,
    _migrate_once,
    _packages,
    _project,
    db_session,
)

pytestmark = pytest.mark.integration


async def _add(
    session: AsyncSession,
    project: Project,
    *,
    days: float,
    findings: int,
    ref: str | None = None,
    fetched: str | None = None,
    metadata: dict[str, object] | None = None,
    kind: str = "source",
    status: str = "succeeded",
    **values: Any,
) -> uuid.UUID:
    if metadata is None:
        metadata = {"ref": ref} if ref is not None else {}
    scan = await make_scan(
        session,
        project=project,
        kind=kind,
        status=status,
        ref=ref,
        scan_metadata=metadata,
        created_at=NOW - timedelta(days=days),
    )
    await session.execute(
        update(Scan).where(Scan.id == scan.id).values(fetched_branch=fetched, **values)
    )
    await session.commit()
    await _packages(session, scan.id, findings)
    return scan.id


async def _critical_everywhere(session: AsyncSession, actor: Any, project: Project) -> int:
    """The critical count of the current scan, after checking that every reader
    of it names the same scan."""
    from services.dashboard_service import get_dashboard_summary
    from services.dashboard_trends_service import get_dashboard_trends
    from services.policy_gate import evaluate_gate
    from services.scan_resolution import (
        current_scans,
        latest_succeeded_scan_id,
        latest_succeeded_scan_select,
    )

    current = await latest_succeeded_scan_id(session, project.id)
    assert await current_scans(session, [project.id]) == {project.id: current}
    rows = (await session.execute(latest_succeeded_scan_select(Project.id == project.id))).all()
    assert [row.scan_id for row in rows] == [current]
    gate = await evaluate_gate(session, project.id)
    assert gate.scan_id == current
    summary = await get_dashboard_summary(session, actor=actor)
    assert summary.vulnerability_severity_counts.critical == gate.critical_cve_count
    # Once with the scans inside the window, once with all of them before it.
    for now in (NOW, NOW + timedelta(days=30)):
        trends = await get_dashboard_trends(session, actor=actor, days=30, now=now)
        assert trends.points[-1].critical_open == gate.critical_cve_count
    return gate.critical_cve_count


MAIN: dict[str, Any] = {"ref": "main"}
BUTTON: dict[str, Any] = {"fetched": "main"}
DEV: dict[str, Any] = {"ref": "dev"}
LABELLED: dict[str, Any] = {"fetched": "main", "metadata": {"release": "2.0"}}
UPLOAD: dict[str, Any] = {"metadata": {"source_type": "upload"}}
CONTAINER: dict[str, Any] = {"kind": "container"}
SBOM: dict[str, Any] = {"kind": "sbom"}
#: The repository's default branch was renamed; the portal's field was not.
RENAMED: dict[str, Any] = {"fetched": "trunk"}


async def _current_of(
    session: AsyncSession, layout: list[dict[str, Any]], default_branch: str | None = None
) -> int:
    """The position in *layout* (oldest first) of the current scan."""
    actor, project = await _project(session, [], default_branch=default_branch)
    for position, scan in enumerate(layout):
        # Each scan carries its own number of findings, so a count names it.
        await _add(session, project, days=len(layout) - position, findings=position + 1, **scan)
    return await _critical_everywhere(session, actor, project) - 1


@pytest.mark.parametrize(
    ("default_branch", "layout", "current"),
    [
        pytest.param(None, [MAIN, BUTTON], 1, id="same-as-main"),
        pytest.param("trunk", [{"ref": "trunk"}, {"fetched": "trunk"}], 1, id="same-as-set"),
        pytest.param(" trunk ", [{"ref": "trunk"}, {"fetched": "trunk"}], 1, id="padded"),
        pytest.param("", [MAIN, BUTTON], 1, id="blank-is-main"),
        pytest.param(None, [MAIN, {"fetched": None}], 0, id="name-not-known"),
        pytest.param(None, [MAIN, {"fetched": "master"}], 0, id="remote-differs"),
        pytest.param("develop", [{"ref": "develop"}, BUTTON], 0, id="set-differs"),
        pytest.param(None, [MAIN, BUTTON, MAIN], 2, id="ci-takes-it-back"),
        pytest.param(None, [BUTTON, MAIN], 1, id="ci-comes-later"),
        pytest.param(None, [MAIN, BUTTON, DEV], 1, id="stays-over-newer-dev"),
        # A scan that named something never counts by what was received.
        pytest.param(None, [MAIN, {"ref": "v1.0", "fetched": "main"}], 0, id="named-a-tag"),
        # A label changes nothing, as for a scan that named the branch.
        pytest.param(None, [MAIN, LABELLED], 1, id="labelled-button"),
        pytest.param(
            None, [MAIN, {"ref": "main", "metadata": {"release": "2.0"}}], 1, id="labelled-ci"
        ),
    ],
)
async def test_which_scan_is_current(
    db_session: AsyncSession,  # noqa: F811
    default_branch: str | None,
    layout: list[dict[str, Any]],
    current: int,
) -> None:
    assert await _current_of(db_session, layout, default_branch) == current


@pytest.mark.parametrize(
    ("newest", "over_the_button"),
    [
        pytest.param(LABELLED, True, id="labelled"),
        pytest.param(UPLOAD, False, id="upload"),
        pytest.param(CONTAINER, False, id="container"),
        pytest.param(SBOM, False, id="sbom"),
        pytest.param(RENAMED, False, id="renamed-remote"),
        pytest.param(DEV, False, id="other-branch"),
    ],
)
@pytest.mark.parametrize("named", [True, False], ids=["with-a-main-scan", "without"])
async def test_a_button_scan_hides_newer_scans_only_where_the_main_line_was_named(
    db_session: AsyncSession,  # noqa: F811
    named: bool,
    newest: dict[str, Any],
    over_the_button: bool,
) -> None:
    """Without a scan that named the main line, the newest scan is current: one
    button run does not leave the gate on its result for good."""
    if named:
        assert await _current_of(db_session, [MAIN, BUTTON, newest]) == (
            2 if over_the_button else 1
        )
    else:
        assert await _current_of(db_session, [BUTTON, newest]) == 1


@pytest.mark.parametrize(
    "main_scan",
    [
        pytest.param({"status": "failed"}, id="failed"),
        pytest.param(
            {"requested_sha": "a" * 40, "scanned_sha": "a" * 40, "ref_tip_sha": "b" * 40},
            id="older-commit",
        ),
    ],
)
async def test_a_main_scan_that_is_no_result_does_not_count(
    db_session: AsyncSession,  # noqa: F811
    main_scan: dict[str, Any],
) -> None:
    """It could not be the current scan before, so the newest one still is."""
    assert await _current_of(db_session, [{**MAIN, **main_scan}, BUTTON, DEV]) == 2


@pytest.mark.parametrize("sent", [CONTAINER, SBOM], ids=["container", "sbom"])
async def test_a_project_judged_on_images_or_uploads_keeps_them(
    db_session: AsyncSession,  # noqa: F811
    sent: dict[str, Any],
) -> None:
    """CI names the main line on its image scans or SBOMs only: a button scan of
    the source does not take their place. Once a source scan named it, it does."""
    main_sent = {**MAIN, **sent}
    assert await _current_of(db_session, [main_sent, BUTTON]) == 0
    assert await _current_of(db_session, [main_sent, BUTTON, DEV]) == 0
    assert await _current_of(db_session, [MAIN, main_sent, BUTTON]) == 2


async def test_another_projects_main_scan_does_not_count(
    db_session: AsyncSession,  # noqa: F811
) -> None:
    from services.scan_resolution import current_scans

    _, other = await _project(db_session, [])
    named = await _add(db_session, other, days=3, findings=0, ref="main")
    _, project = await _project(db_session, [])
    await _add(db_session, project, days=2, findings=0, fetched="main")
    newest = await _add(db_session, project, days=1, findings=0, ref="dev")

    assert await current_scans(db_session, [other.id, project.id]) == {
        other.id: named,
        project.id: newest,
    }


@pytest.mark.parametrize(
    ("end", "days"), [(0, 30), (0, 7), (7, 7), (13, 7)], ids=["all", "after", "across", "before"]
)
@pytest.mark.parametrize(
    ("layout", "steps"),
    [
        pytest.param(
            [(20, 5, BUTTON), (15, 2, DEV), (10, 3, MAIN), (5, 1, BUTTON), (3, 4, DEV)],
            [(5, 1), (10, 3), (15, 2), (20, 5)],
            id="none-named-it-before",
        ),
        # An image scan named it first: until the source scan of day 10, the
        # button scans change nothing.
        pytest.param(
            [
                (25, 5, {**MAIN, **CONTAINER}),
                (17, 2, BUTTON),
                (12, 6, BUTTON),
                (10, 3, MAIN),
                (5, 1, BUTTON),
                (3, 4, DEV),
            ],
            [(5, 1), (10, 3), (25, 5)],
            id="an-image-scan-named-it-before",
        ),
    ],
)
async def test_a_past_day_follows_the_scans_there_were_by_then(
    db_session: AsyncSession,  # noqa: F811
    layout: list[tuple[int, int, dict[str, Any]]],
    steps: list[tuple[int, int]],
    end: int,
    days: int,
) -> None:
    """The first source scan that named the main line came on day 10: button
    scans count as the main line's after it, not before. The windows open
    before, on both sides of and after that day."""
    from services.dashboard_trends_service import get_dashboard_trends

    actor, project = await _project(db_session, [])
    for ago, findings, scan in layout:
        await _add(db_session, project, days=ago, findings=findings, **scan)

    def level(ago: int) -> int:
        for since, count in steps:
            if ago <= since:
                return count
        return 0

    trends = await get_dashboard_trends(
        db_session,
        actor=actor,
        days=days,  # type: ignore[arg-type]
        now=NOW - timedelta(days=end),
    )
    assert [point.critical_open for point in trends.points] == [
        level(ago) for ago in range(end + days - 1, end - 1, -1)
    ]


@pytest.mark.parametrize("finished_last", ["button", "ci"])
async def test_the_scan_started_last_is_current_whichever_finishes_last(
    db_session: AsyncSession,  # noqa: F811
    finished_last: str,
) -> None:
    """A Scan button scan and a CI scan of ``main`` may run together. The one
    created last is current, and neither supersedes the other."""
    from tasks.scan_retention import supersede_prior_ref_scans

    late, early = NOW - timedelta(hours=1), NOW - timedelta(hours=3)
    actor, project = await _project(db_session, [])
    await _add(db_session, project, days=2, findings=3, ref="main")
    button = await _add(
        db_session,
        project,
        days=1.1,
        findings=5,
        fetched="main",
        completed_at=late if finished_last == "button" else early,
    )
    ci = await _add(
        db_session,
        project,
        days=1,
        findings=1,
        ref="main",
        completed_at=early if finished_last == "button" else late,
    )
    with sync_session_scope() as session:
        for winner, ref in ((button, None), (ci, "main")):
            supersede_prior_ref_scans(
                session, project_id=project.id, winner_scan_id=winner, ref=ref
            )
        session.commit()

    assert await _critical_everywhere(db_session, actor, project) == 1
    superseded = await db_session.execute(
        select(Scan.id).where(Scan.id.in_([button, ci]), Scan.superseded_at.is_not(None))
    )
    assert superseded.all() == []


async def test_what_does_not_read_the_fetched_branch(
    db_session: AsyncSession,  # noqa: F811
) -> None:
    """The exact ``?ref=`` read, the pinned-commit fallback, reuse, the baseline
    rule and the rematch order answer the same with and without the name."""
    from services.baseline_scan import baseline_scan_condition
    from services.policy_gate import evaluate_gate
    from services.rematch_queue import _newest_of_its_branch
    from services.scan_resolution import gate_fallback_scan_id, latest_succeeded_scan_id
    from tasks.scan_source import _find_reusable_prior_scan

    _, project = await _project(db_session, [])
    ci = await _add(
        db_session, project, days=4, findings=5, ref="main", dependency_fingerprint="a" * 64
    )
    button = await _add(db_session, project, days=1, findings=1, dependency_fingerprint="b" * 64)
    other = await _add(db_session, project, days=2, findings=1)

    async def answers() -> dict[str, Any]:
        def reusable(ref: str | None, fingerprint: str) -> uuid.UUID | None:
            return _find_reusable_prior_scan(
                project_id=project.id, ref=ref, scan_uuid=uuid.uuid4(), fingerprint=fingerprint
            )

        baseline = baseline_scan_condition(
            kind=Scan.kind,
            metadata=Scan.scan_metadata,
            scan_ref=Scan.ref,
            default_branch=Project.default_branch,
            pins=Scan,
        )
        return {
            "ref": await latest_succeeded_scan_id(db_session, project.id, ref="main"),
            "gate": (await evaluate_gate(db_session, project.id, ref="main")).critical_cve_count,
            "pinned": await gate_fallback_scan_id(db_session, project.id, "main"),
            "reuse": [
                reusable("main", "a" * 64),
                reusable("main", "b" * 64),
                reusable(None, "b" * 64),
            ],
            "baseline": set(
                (
                    await db_session.execute(
                        select(Scan.id)
                        .join(Project, Project.id == Scan.project_id)
                        .where(Scan.project_id == project.id, baseline)
                    )
                ).scalars()
            ),
            "newest": set(
                (
                    await db_session.execute(
                        select(Scan.id).where(
                            Scan.project_id == project.id, _newest_of_its_branch()
                        )
                    )
                ).scalars()
            ),
        }

    before = await answers()
    assert before["ref"] == ci
    assert before["gate"] == 5
    assert before["reuse"] == [ci, None, button]
    assert before["baseline"] == {ci, button, other}
    assert before["newest"] == {ci, button}
    await db_session.execute(
        update(Scan).where(Scan.id.in_([button, other])).values(fetched_branch="main")
    )
    await db_session.commit()

    assert await answers() == before
    assert await latest_succeeded_scan_id(db_session, project.id) == button


async def test_a_pinned_scan_keeps_its_rule(db_session: AsyncSession) -> None:  # noqa: F811
    """An older commit is never current, whatever branch is written beside it."""
    actor, project = await _project(db_session, [])
    await _add(db_session, project, days=4, findings=5, ref="main")
    await _add(
        db_session,
        project,
        days=1,
        findings=1,
        fetched="main",
        requested_sha="a" * 40,
        scanned_sha="a" * 40,
        ref_tip_sha="b" * 40,
    )

    assert await _critical_everywhere(db_session, actor, project) == 5


# --- what the worker records -------------------------------------------------


@pytest.mark.parametrize(
    ("ref", "metadata", "recorded"),
    [
        pytest.param(None, {}, "main", id="button"),
        pytest.param(None, {"trigger": "schedule"}, "main", id="schedule"),
        pytest.param(None, {"release": "1.0"}, "main", id="labelled"),
        pytest.param(None, {"trigger": "push", "ref": None}, None, id="webhook-without-ref"),
        pytest.param(None, {"ref": "fix#1"}, None, id="refused-ref"),
        pytest.param("main", {"ref": "refs/heads/main"}, None, id="named-branch"),
        pytest.param("v1", {"ref": "refs/tags/v1"}, None, id="named-tag"),
    ],
)
async def test_the_name_is_kept_only_when_the_request_named_no_ref(
    db_session: AsyncSession,  # noqa: F811
    ref: str | None,
    metadata: dict[str, object],
    recorded: str | None,
) -> None:
    from tasks import scan_source

    _, project = await _project(db_session, [])
    scan = await make_scan(
        db_session, project=project, status="running", ref=ref, scan_metadata=metadata
    )
    scan_source._record_scanned_sha(
        scan_uuid=scan.id,
        scanned_sha="a" * 40,
        sha_source="default_branch",
        required=False,
        fetched_ref="HEAD",
        fetched_branch="main",
    )
    await db_session.refresh(scan)

    assert scan.scanned_sha == "a" * 40
    assert scan.fetched_branch == recorded
    assert scan.ref == ref
    assert scan.scan_metadata == {**metadata, "fetched_ref": "HEAD"}

    # A second run reads the repository again and starts from nothing.
    with sync_session_scope() as session:
        row = session.get(Scan, scan.id)
        assert row is not None
        scan_source._reset_scan_for_rerun(session, row)
        session.commit()
    await db_session.refresh(scan)
    assert scan.fetched_branch is None


_ENV = {
    "GIT_AUTHOR_NAME": "BomLens Portal test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "BomLens Portal test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
}


def _git(*args: str, cwd: Path) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=_ENV, capture_output=True, text=True, check=True
    ).stdout.strip()


def _remote(tmp_path: Path, branch: str) -> Path:
    work = tmp_path / "work"
    work.mkdir()
    _git("init", "-q", "-b", branch, ".", cwd=work)
    _git("commit", "-q", "--allow-empty", "-m", "one", cwd=work)
    _git("branch", "other", cwd=work)
    bare = tmp_path / "remote.git"
    _git("clone", "-q", "--bare", str(work), str(bare), cwd=tmp_path)
    return bare


def _fetched_branch(
    remote: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ref: str | None
) -> str | None:
    """What the fetch hands to the recorder, with real git."""
    from tasks import scan_source

    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(scan_source, "_record_scanned_sha", lambda **kw: calls.append(kw))
    monkeypatch.setattr(scan_source, "_record_ref_fallback", lambda **kw: None)
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    target = source_dir / "repo"
    scan_source.run_git_fetch_commands(
        scan_source.build_git_fetch_commands(
            clone_url=str(remote), target=target, ref=ref, resolve_option=None
        ),
        scan_uuid=uuid.uuid4(),
        clone_url=str(remote),
        target=target,
        ref=ref,
        resolve_option=None,
        credential=None,
        source_dir=source_dir,
    )
    assert len(calls) == 1
    name: str | None = calls[0]["fetched_branch"]
    return name


@pytest.mark.parametrize(
    ("branch", "expected"),
    [
        ("main", "main"),
        ("master", "master"),
        ("release/2.x", "release/2.x"),
        # Not a name the portal accepts as a ref, or one it would rewrite.
        ("fix#1", None),
        ("한글", None),
        ("refs/pull/7/head", None),
        ("/".join(["a" * 100] * 3), None),
    ],
)
def test_the_remote_names_the_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, branch: str, expected: str | None
) -> None:
    assert _fetched_branch(_remote(tmp_path, branch), tmp_path, monkeypatch, None) == expected


@pytest.mark.parametrize("ref", ["refs/heads/other", "refs/heads/gone"])
def test_a_named_ref_records_no_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ref: str
) -> None:
    """Also when the ref is gone and the default branch is scanned instead."""
    assert _fetched_branch(_remote(tmp_path, "main"), tmp_path, monkeypatch, ref) is None


def test_a_detached_checkout_has_no_branch(tmp_path: Path) -> None:
    from tasks.scan_source import read_checked_out_branch

    clone = tmp_path / "clone"
    _git("clone", "-q", str(_remote(tmp_path, "main")), str(clone), cwd=tmp_path)
    assert read_checked_out_branch(clone) == "main"
    _git("checkout", "-q", "--detach", cwd=clone)
    assert read_checked_out_branch(clone) is None
    assert read_checked_out_branch(tmp_path / "missing") is None


def test_the_api_returns_the_name_beside_the_ref() -> None:
    from schemas.scan import ScanPublic

    now = datetime.now(UTC)
    scan = Scan(
        id=uuid.uuid4(),
        project_id=uuid.uuid4(),
        kind="source",
        status="succeeded",
        progress_percent=100,
        scan_metadata={},
        fetched_branch="main",
        created_at=now,
        updated_at=now,
    )
    body = ScanPublic.model_validate(scan).model_dump()
    assert (body["ref"], body["fetched_branch"]) == (None, "main")
