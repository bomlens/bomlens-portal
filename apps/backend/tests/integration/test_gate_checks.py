# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-08: per-gate results for a commit or a scan (``services.gate_checks``).

The SCA world is captured Trivy output persisted through the real path
(``_sca_verdict_world``); the upload gates read recorded Semgrep, Checkov,
Gitleaks and ZAP output run through the real ingest task
(``tests/fixtures/sarif``, hardening rule 3). Semgrep's base document gives
the SAST gate three ``high`` findings and one the tool suppressed.

Every read goes through ``evaluate_checks`` on a session that wrote nothing;
the writes are committed first from a sync session.
"""

from __future__ import annotations

import dataclasses
import hashlib
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from models import (
    FindingException,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckPolicy,
    SecurityFinding,
)
from services import gate_checks, security_check_policy
from services.gate_checks import (
    ChecksEvaluation,
    ChecksScanNotFound,
    SnapshotNotFresh,
    evaluate_checks,
)
from services.policy_gate import evaluate_gate
from tests._db_required import migrate_to_head
from tests._security_check_ingest import (
    findings_of,
    get_run,
    ingest_run,
    results_of,
    seed_upload,
)
from tests.integration._sca_verdict_world import AXIOS, MINIMIST, World, keys_of
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

F = SecurityFinding
SHA = hashlib.sha1(b"4-08 commit").hexdigest()
OTHER_SHA = hashlib.sha1(b"4-08 other commit").hexdigest()
T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=1)
SEMGREP = fx.encode(fx.load(fx.SEMGREP))
CHECKOV = fx.encode(fx.load(fx.CHECKOV))
UPLOAD_GATES = ("secret_detection", "sast", "container", "iac", "dast")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "100000")
    for name in (
        "GATE_EPSS_THRESHOLD",
        "GATE_EPSS_ON_MISSING_DATA",
        "GATE_KEV_ENABLED",
        "GATE_KEV_ON_MISSING_DATA",
        "GATE_REACHABLE_CRITICAL_ONLY",
        "GATE_EOL_ENABLED",
        "GATE_INCOMPLETE_SCAN_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def checks(
    factory: async_sessionmaker[Any],
    project_id: uuid.UUID,
    *,
    commit_sha: str | None = None,
    scan_id: uuid.UUID | None = None,
) -> ChecksEvaluation:
    async with factory() as session:
        result = await evaluate_checks(session, project_id, commit_sha=commit_sha, scan_id=scan_id)
    return dataclasses.replace(
        result,
        evaluated_at=T0,
        checks=tuple(
            dataclasses.replace(
                c,
                gate_result=(
                    dataclasses.replace(c.gate_result, evaluated_at=T0) if c.gate_result else None
                ),
            )
            for c in result.checks
        ),
    )


def upload(
    world: World,
    data: bytes,
    *,
    check_type: str = "sast",
    commit_sha: str | None = SHA,
    hours: float = 0,
    ingest: bool = True,
    **columns: Any,
) -> uuid.UUID:
    run_id = seed_upload(
        world.project.id,
        data,
        check_type=check_type,
        commit_sha=commit_sha,
        received_at=T0 + timedelta(hours=hours),
        **columns,
    )
    if ingest:
        assert ingest_run(run_id)["status"] == "completed"
    return run_id


def policy(world: World, check_type: str, *, group: bool = False, **values: Any) -> None:
    world.s.add(
        SecurityCheckPolicy(
            organization_id=world.group.organization_id,
            group_id=world.group.id if group else None,
            check_type=check_type,
            **values,
        )
    )
    world.s.commit()


def exception(
    world: World, *, days: int, check_type: str, status: str = "approved", **scope: Any
) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    row = FindingException(
        project_id=world.project.id,
        check_type=check_type,
        justification="Accepted while the handler is rewritten",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=world.stranger.id,
        approved_at=now,
        status=status,
        expires_on=now.date() + timedelta(days=days),
        **(
            {"closed_at": now, "closed_by_user_id": world.stranger.id, "revoke_reason": "Ended"}
            if status == "revoked"
            else {}
        ),
        requested_at=min(now, now + timedelta(days=days - 1)),
        **scope,
    )
    world.s.add(row)
    world.s.commit()
    return row.id


def record_exception(world: World, finding_id: uuid.UUID, exception_id: uuid.UUID) -> None:
    """What the apply step leaves on a finding, and what the expiry sweep
    would clear: the column is set whatever the exception's last day."""
    world.set_finding(finding_id, active_exception_id=exception_id)


def scan_with_sha(world: World, sha: str | None, **values: Any) -> uuid.UUID:
    scan_id = world.scan(ref="main")
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(scanned_sha=sha, sha_source="ref_head" if sha else None, **values)
    )
    world.s.commit()
    return scan_id


def counted_sast(world: World) -> list[SecurityFinding]:
    """The SAST findings an occurrence counts for (the tool suppressed one
    of Semgrep's four)."""
    counted = {
        r.finding_id
        for f in findings_of(world.project.id)
        if f.check_type == "sast" and f.last_seen_run_id is not None
        for r in results_of(f.last_seen_run_id)
        if not r.tool_suppressed
    }
    return [f for f in findings_of(world.project.id) if f.id in counted]


# ---------------------------------------------------------------------------
# States
# ---------------------------------------------------------------------------


async def test_nothing_for_the_commit_is_no_run_and_fails_by_default(world, db_factory) -> None:
    result = await checks(db_factory, world.project.id, commit_sha=SHA.upper())
    assert result.commit_sha == SHA
    assert [(c.check_type, c.state, c.verdict) for c in result.checks] == [
        ("secret_detection", "no_run", "fail"),
        ("sast", "no_run", "fail"),
        ("sca", "no_run", "fail"),
        ("container", "no_run", "fail"),
        ("iac", "no_run", "fail"),
        ("dast", "no_run", "fail"),
    ]
    # Upload gates read the caller's commit (D4-1).
    assert {c.sha_source for c in result.checks if c.check_type != "sca"} == {"caller"}
    assert result.check("sca").gate_result is None


async def test_no_scan_at_all_is_no_run_not_the_legacy_pass(world, db_factory) -> None:
    result = await checks(db_factory, world.project.id)
    async with db_factory() as session:
        legacy = await evaluate_gate(session, world.project.id)
    assert legacy.gate == "pass" and legacy.scan_id is None
    assert result.check("sca").state == "no_run"
    # Without a commit the upload gates have nothing to read.
    assert {c.reason for c in result.checks if c.check_type != "sca"} == {"commit_unknown"}


async def test_missing_run_mode_pending_makes_no_run_pending(world, db_factory) -> None:
    policy(world, "sast", missing_run_mode="pending")
    policy(world, "sca", missing_run_mode="pending")
    result = await checks(db_factory, world.project.id, commit_sha=SHA)
    assert (result.check("sast").state, result.check("sast").verdict) == ("no_run", "pending")
    assert (result.check("sca").state, result.check("sca").verdict) == ("no_run", "pending")
    assert result.check("iac").verdict == "fail"


async def test_a_queued_upload_and_a_queued_pinned_scan_are_processing(world, db_factory) -> None:
    upload(world, SEMGREP, ingest=False)
    queued = Scan(
        project_id=world.project.id,
        kind="source",
        status="queued",
        progress_percent=0,
        ref="main",
        requested_sha=SHA,
    )
    world.s.add(queued)
    world.s.commit()
    result = await checks(db_factory, world.project.id, commit_sha=SHA)
    assert (result.check("sast").state, result.check("sast").verdict) == ("processing", "pending")
    assert (result.check("sca").state, result.check("sca").verdict) == ("processing", "pending")


async def test_an_upload_passes_below_the_block_severity_and_fails_at_it(world, db_factory) -> None:
    run_id = upload(world, SEMGREP)
    passed = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (passed.state, passed.verdict) == ("pass", "pass")
    # Three high findings; the fourth was suppressed by the tool.
    assert passed.counts.high == 3 and passed.counts.total == 3
    assert passed.blocking_count == 0
    assert passed.run_ids == (run_id,)
    assert passed.policy.block_severity == "critical"
    assert passed.policy.enforcement_mode == "observe"
    assert passed.observe_only_for_commit_status

    policy(world, "sast", group=True, block_severity="high", enforcement_mode="block")
    failed = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (failed.state, failed.verdict, failed.blocking_count) == ("violation", "fail", 3)
    assert failed.policy.sources["block_severity"].origin == "group"
    assert failed.policy.sources["block_severity"].group_id == world.group.id
    # The commit status stays observe for an upload gate (revision 1, D4-1).
    assert failed.policy.enforcement_mode == "block"
    assert failed.policy.commit_status_enforcement_mode == "observe"


async def test_another_commit_and_unknown_commit_read_nothing(world, db_factory) -> None:
    upload(world, SEMGREP, commit_sha=OTHER_SHA)
    upload(world, SEMGREP, commit_sha=None, hours=1)
    result = await checks(db_factory, world.project.id, commit_sha=SHA)
    assert result.check("sast").state == "no_run"
    assert result.check("sast").run_ids == ()


async def test_the_newest_completed_run_per_target_counts(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    older = upload(world, SEMGREP, hours=0)
    document = fx.load(fx.SEMGREP)
    document["runs"][0]["results"] = document["runs"][0]["results"][:1]
    newer = upload(world, fx.encode(document), hours=1)
    # A later run whose tool failed is no evidence and does not hide the newer.
    broken = fx.load(fx.SEMGREP)
    broken["runs"][0].setdefault("invocations", [{}])[0]["executionSuccessful"] = False
    failed = upload(world, fx.encode(broken), hours=2)
    assert get_run(failed).tool_execution_failed
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert older != newer
    assert sast.run_ids == (newer,)
    assert sast.counts.total == 1


async def test_only_failed_runs_is_no_run_with_the_reason(world, db_factory) -> None:
    run_id = upload(world, b'{"version": "2.1.0", "runs": "not a list"}', ingest=False)
    assert ingest_run(run_id)["status"] == "failed"
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.state, sast.reason, sast.verdict) == ("no_run", "runs_failed", "fail")


async def test_a_not_applicable_declaration_wins_over_its_runs(world, db_factory) -> None:
    upload(world, CHECKOV, check_type="iac")
    policy(world, "iac", block_severity="high")
    before = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("iac")
    assert (before.state, before.blocking_count) == ("violation", 20)
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id,
            check_type="iac",
            not_applicable=True,
            reason="No infrastructure code in this repository",
        )
    )
    world.s.commit()
    result = await checks(db_factory, world.project.id, commit_sha=SHA)
    iac = result.check("iac")
    assert (iac.state, iac.verdict, iac.run_ids, iac.counts.total) == (
        "not_applicable",
        "pass",
        (),
        0,
    )
    assert result.check("dast").state == "no_run"


async def test_container_and_dast_are_computed_and_observe_only(world, db_factory) -> None:
    upload(world, fx.encode(fx.load(fx.ZAP)), check_type="dast")
    policy(world, "dast", block_severity="low", enforcement_mode="block")
    dast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("dast")
    assert (dast.state, dast.counts.low, dast.counts.medium) == ("violation", 9, 7)
    assert dast.policy.commit_status_observe_reason == "not_run_per_commit"
    assert dast.observe_only_for_commit_status


# ---------------------------------------------------------------------------
# Closed rows and exceptions
# ---------------------------------------------------------------------------


async def test_rows_a_person_closed_are_not_counted(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    rows = [f for f in counted_sast(world) if f.status == "new"]
    world.set_finding(rows[0].id, status="false_positive")
    world.set_finding(rows[1].id, status="not_affected")
    # A run resolving it is not a person: the commit still carries it.
    world.set_finding(rows[2].id, status="fixed", resolved_at=datetime.now(tz=UTC))
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert sast.counts.total == 1 and sast.state == "violation"


async def test_an_exception_releases_until_its_last_day_not_after(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    a, b, c = [f for f in counted_sast(world) if f.status == "new"]
    in_force = exception(
        world, days=10, check_type="sast", scope_kind="finding", security_finding_id=a.id
    )
    record_exception(world, a.id, in_force)
    # Past its last day; the sweep has not run, so the column is still set.
    record_exception(
        world,
        b.id,
        exception(
            world, days=-1, check_type="sast", scope_kind="finding", security_finding_id=b.id
        ),
    )
    # Revoked, but nothing recomputed the finding yet.
    record_exception(
        world,
        c.id,
        exception(
            world,
            days=10,
            check_type="sast",
            status="revoked",
            scope_kind="finding",
            security_finding_id=c.id,
        ),
    )
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert sast.excepted_count == 1 and sast.excepted_counts.high == 1
    assert sast.counts.high == 2 and sast.state == "violation"
    # Unit 4-13: only the exception in force is the one that released.
    assert sast.exception_ids == (in_force,)


async def test_every_finding_excepted_passes_and_says_how_many(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    for finding in counted_sast(world):
        record_exception(
            world,
            finding.id,
            exception(
                world,
                days=5,
                check_type="sast",
                scope_kind="finding",
                security_finding_id=finding.id,
            ),
        )
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.state, sast.counts.total, sast.excepted_count) == ("pass", 0, 3)


async def test_a_path_exception_does_not_release_a_pull_request_only_row(world, db_factory) -> None:
    """2a-15: the location of a row no baseline run saw comes from the
    uploader. A finding exception still releases it (D4-14)."""
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP, reasons=("pull_request_trigger",), trigger="pull_request")
    rows = counted_sast(world)
    assert rows and all(f.status is None and f.first_seen_baseline_at is None for f in rows)
    path = exception(
        world, days=10, check_type="sast", scope_kind="path_pattern", path_pattern="app/**"
    )
    scoped = exception(
        world, days=10, check_type="sast", scope_kind="finding", security_finding_id=rows[0].id
    )
    record_exception(world, rows[0].id, scoped)
    for finding in rows[1:]:
        record_exception(world, finding.id, path)
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert sast.excepted_count == 1
    assert sast.counts.total == 2
    assert sast.exception_ids == (scoped,)  # the path exception released nothing


async def test_a_path_exception_releases_a_baseline_row(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    path = exception(
        world, days=10, check_type="sast", scope_kind="path_pattern", path_pattern="app/**"
    )
    for finding in counted_sast(world):
        record_exception(world, finding.id, path)
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.excepted_count, sast.counts.total, sast.state) == (3, 0, "pass")


# ---------------------------------------------------------------------------
# SCA
# ---------------------------------------------------------------------------


def _sca_world(world: World, sha: str | None = SHA) -> tuple[uuid.UUID, dict[Any, uuid.UUID]]:
    scan_id = scan_with_sha(world, sha)
    rows = world.persist(scan_id)
    identities = world.link(rows)
    world.cut_over()
    return scan_id, identities


async def test_sca_with_no_exception_and_the_default_policy_is_the_gate(world, db_factory) -> None:
    scan_id, _ = _sca_world(world)
    sca = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    gate = sca.gate_result
    assert gate is not None and gate.scan_id == scan_id
    assert (gate.gate, gate.critical_cve_count) == ("fail", 1)
    assert (sca.state, sca.blocking_count, sca.blocked_by) == ("violation", 1, ())
    assert sca.counts.critical == 1 and sca.counts.total > 1
    assert (sca.scan_id, sca.commit_sha, sca.sha_source) == (scan_id, SHA, "ref_head")
    assert sca.policy.enforcement_mode == "block"
    assert not sca.observe_only_for_commit_status


async def test_sca_block_severity_high_counts_highs(world, db_factory) -> None:
    _sca_world(world)
    policy(world, "sca", block_severity="high")
    sca = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert sca.blocking_count == sca.counts.critical + sca.counts.high > 1


async def test_an_sca_exception_releases_the_check_not_the_gate(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    fid = identities[critical]
    record_exception(
        world,
        fid,
        exception(world, days=10, check_type="sca", scope_kind="finding", security_finding_id=fid),
    )
    sca = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (sca.state, sca.blocking_count, sca.excepted_counts.critical) == ("pass", 0, 1)
    # D4-10: the legacy gate does not read exceptions during the patch releases.
    assert sca.gate_result is not None and sca.gate_result.gate == "fail"


async def test_an_exception_never_releases_the_other_sca_blockers(
    world, db_factory, monkeypatch
) -> None:
    """4-04: the policy adds conditions; it never replaces the EPSS, KEV,
    licence or malicious package blocks."""
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    scan_id, identities = _sca_world(world)
    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    world.set_vulnerability(critical[0], epss_score=0.9)
    fid = identities[critical]
    record_exception(
        world,
        fid,
        exception(world, days=10, check_type="sca", scope_kind="finding", security_finding_id=fid),
    )
    sca = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (sca.state, sca.blocking_count, sca.blocked_by) == ("violation", 0, ("epss",))


async def test_a_scan_of_another_commit_is_baseline_sha_mismatch(world, db_factory) -> None:
    scan_id, _ = _sca_world(world, sha=OTHER_SHA)
    unknown = scan_with_sha(world, None)
    upload(world, SEMGREP)
    mismatch = await checks(db_factory, world.project.id, commit_sha=SHA, scan_id=scan_id)
    sca = mismatch.check("sca")
    assert (sca.state, sca.verdict, sca.scan_id, sca.commit_sha) == (
        "baseline_sha_mismatch",
        "fail",
        scan_id,
        OTHER_SHA,
    )
    assert sca.gate_result is None
    # The upload gates still read the commit asked for.
    assert mismatch.check("sast").state == "pass"
    unverified = await checks(db_factory, world.project.id, commit_sha=SHA, scan_id=unknown)
    assert unverified.check("sca").state == "baseline_sha_mismatch"
    # Only a commit makes a scan's commit matter.
    alone = await checks(db_factory, world.project.id, scan_id=scan_id)
    assert alone.check("sca").state == "violation"
    assert alone.check("sast").state == "no_run"  # the scan's commit has no upload


async def test_a_scan_without_a_commit_reads_its_scanned_sha_for_uploads(world, db_factory) -> None:
    scan_id, _ = _sca_world(world)
    upload(world, SEMGREP)
    result = await checks(db_factory, world.project.id, scan_id=scan_id)
    assert result.check("sast").state == "pass"
    assert result.check("sast").commit_sha == SHA


async def test_a_scan_of_another_project_is_not_found(world, db_factory, sync_session) -> None:
    other = World(sync_session)
    foreign = other.scan(ref="main")
    with pytest.raises(ChecksScanNotFound):
        await checks(db_factory, world.project.id, scan_id=foreign)


async def test_a_bad_commit_is_refused(world, db_factory) -> None:
    with pytest.raises(ValueError, match="commit_sha"):
        await checks(db_factory, world.project.id, commit_sha="main")


# ---------------------------------------------------------------------------
# One read-only snapshot
# ---------------------------------------------------------------------------


async def test_it_refuses_a_session_with_a_transaction_open(world, db_factory) -> None:
    async with db_factory() as session:
        await session.execute(select(Scan.id).limit(1))
        with pytest.raises(SnapshotNotFresh):
            await evaluate_checks(session, world.project.id)


async def test_the_reads_run_repeatable_read_and_read_only(world, db_factory, monkeypatch) -> None:
    seen: dict[str, str] = {}
    real = security_check_policy.resolve_check_policies

    async def spy(session: Any, project_id: uuid.UUID, *args: Any) -> Any:
        for name in ("transaction_isolation", "transaction_read_only"):
            seen[name] = (await session.execute(text(f"SHOW {name}"))).scalar_one()
        return await real(session, project_id, *args)

    monkeypatch.setattr(gate_checks, "resolve_check_policies", spy)
    async with db_factory() as session:
        await evaluate_checks(session, world.project.id)
        assert not session.in_transaction()
    assert seen == {"transaction_isolation": "repeatable read", "transaction_read_only": "on"}


@contextmanager
def commit_after_first(marker: str, writer: Callable[[], None]) -> Iterator[dict[str, int]]:
    """Run ``writer`` (committing on its own connection) right after the
    first statement that contains ``marker``."""
    seen = {"fired": 0}

    def after(conn: Any, cursor: Any, statement: str, *_: Any) -> None:
        if marker in statement and not seen["fired"]:
            seen["fired"] = 1
            writer()

    event.listen(Engine, "after_cursor_execute", after)
    try:
        yield seen
    finally:
        event.remove(Engine, "after_cursor_execute", after)


async def test_a_rematch_committing_mid_evaluation_cannot_mix_sca_states(
    world, db_factory, monkeypatch
) -> None:
    """2b-13a, over the whole evaluation: before the rematch no critical and
    one EPSS finding, after it one critical and none. Half of each passes."""
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    scan_id = scan_with_sha(world, SHA)
    rows = world.persist(scan_id, drop={MINIMIST})
    world.set_vulnerability(keys_of(rows, AXIOS)[0][0], epss_score=0.9)
    world.cut_over()

    before = await checks(db_factory, world.project.id, commit_sha=SHA)
    sca = before.check("sca")
    assert (sca.state, sca.blocking_count, sca.blocked_by) == ("violation", 0, ("epss",))

    with commit_after_first("gate_verdict", lambda: world.persist(scan_id, drop={AXIOS})) as seen:
        during = await checks(db_factory, world.project.id, commit_sha=SHA)
    after = await checks(db_factory, world.project.id, commit_sha=SHA)

    assert seen["fired"]
    assert (after.check("sca").blocking_count, after.check("sca").blocked_by) == (1, ())
    assert during == before


async def test_a_verdict_committing_mid_evaluation_cannot_reach_the_upload_counts(
    world, db_factory
) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    rows = [f.id for f in counted_sast(world) if f.status == "new"]
    before = await checks(db_factory, world.project.id, commit_sha=SHA)
    assert before.check("sast").state == "violation"

    def close_all() -> None:
        world.s.execute(sa.update(F).where(F.id.in_(rows)).values(status="false_positive"))
        world.s.commit()

    # After the run list is read and before the occurrences are counted.
    with commit_after_first("FROM security_check_runs", close_all) as seen:
        during = await checks(db_factory, world.project.id, commit_sha=SHA)
    after = await checks(db_factory, world.project.id, commit_sha=SHA)

    assert seen["fired"]
    assert after.check("sast").state == "pass"
    assert during == before


async def test_neither_commit_nor_scan_reads_the_current_scan(world, db_factory) -> None:
    scan_id, _ = _sca_world(world)
    upload(world, SEMGREP)
    result = await checks(db_factory, world.project.id)
    assert result.check("sca").scan_id == scan_id
    assert result.check("sca").state == "violation"
    # The upload gates read the commit the current scan's worker verified.
    assert (result.check("sast").state, result.check("sast").commit_sha) == ("pass", SHA)


async def test_the_reachable_only_relaxation_applies_as_in_the_gate(
    world, db_factory, monkeypatch
) -> None:
    monkeypatch.setenv("GATE_REACHABLE_CRITICAL_ONLY", "true")
    scan_id, _ = _sca_world(world)
    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    world.set_snapshot(rows[critical], reachable=False)
    sca = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert sca.gate_result is not None and sca.gate_result.reachable_relaxation_applied
    assert (sca.gate_result.critical_cve_count, sca.counts.critical) == (0, 0)
    assert (sca.state, sca.blocking_count) == ("pass", 0)
    # Without the switch the same row blocks again.
    monkeypatch.delenv("GATE_REACHABLE_CRITICAL_ONLY")
    strict = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (strict.state, strict.counts.critical) == ("violation", 1)


# ---------------------------------------------------------------------------
# Review fixes (PR #860)
# ---------------------------------------------------------------------------

GRYPE_MOVED = "p1-0-sample.tar//usr/lib/moved/status"


def _grype(change: Callable[[dict[str, Any]], None] | None = None) -> bytes:
    """The recorded Grype image document, optionally changed."""
    document = fx.load(fx.GRYPE_IMAGE)
    if change is not None:
        before = fx.encode(document)
        change(document)
        assert fx.encode(document) != before, "the change did not apply"
    return fx.encode(document)


def _critical_rules() -> set[str]:
    return {r.rule_id for r in fx.normalize(fx.GRYPE_IMAGE).results if r.severity == "critical"}


def _lower_criticals(document: dict[str, Any]) -> None:
    for rule in document["runs"][0]["tool"]["driver"]["rules"]:
        if rule["id"] in _critical_rules():
            rule["properties"]["security-severity"] = "2.0"


def _move_paths(document: dict[str, Any]) -> None:
    for result in document["runs"][0]["results"]:
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = GRYPE_MOVED


async def test_a_later_commit_lowering_a_finding_leaves_the_earlier_commit_failing(
    world, db_factory
) -> None:
    """Codex High 1: commit B's run updates the finding's severity to low;
    commit A's gate still reads what A's run recorded."""
    assert len(_critical_rules()) == 4
    upload(world, _grype(), check_type="container", hours=0)
    upload(world, _grype(_lower_criticals), check_type="container", commit_sha=OTHER_SHA, hours=1)
    latest = [f for f in findings_of(world.project.id) if f.rule_id in _critical_rules()]
    assert {f.severity for f in latest} == {"low"}

    a = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    b = (await checks(db_factory, world.project.id, commit_sha=OTHER_SHA)).check("container")
    assert (a.state, a.counts.critical, a.blocking_count) == ("violation", 4, 4)
    assert (b.state, b.counts.critical) == ("pass", 0)


async def test_an_exception_on_the_latest_path_does_not_release_an_older_path(
    world, db_factory
) -> None:
    """Codex High 2: a package finding's fingerprint has no path, so B moving
    it under an excepted path must not release A's occurrences elsewhere."""
    upload(world, _grype(), check_type="container", hours=0)
    upload(world, _grype(_move_paths), check_type="container", commit_sha=OTHER_SHA, hours=1)
    assert {f.location_uri for f in findings_of(world.project.id)} == {GRYPE_MOVED}
    moved = exception(
        world,
        days=10,
        check_type="container",
        scope_kind="path_pattern",
        path_pattern="p1-0-sample.tar//usr/lib/moved/**",
    )
    a = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    b = (await checks(db_factory, world.project.id, commit_sha=OTHER_SHA)).check("container")
    assert (a.state, a.counts.critical, a.excepted_count) == ("violation", 4, 0)
    assert (b.state, b.counts.total, b.excepted_count) == ("pass", 0, 110)
    assert (a.exception_ids, b.exception_ids) == ((), (moved,))


async def test_an_exception_releasing_only_some_occurrences_is_not_recorded(
    world, db_factory
) -> None:
    """Unit 4-13: two images of one commit, the second with every result but
    one rule's moved under a path an exception covers. Those findings are
    still counted at their first image's occurrence, so the path exception
    released no result and the verdict does not name it; the finding
    released whole by its own exception is named."""
    kept_rule = sorted(_critical_rules())[0]

    def move_all_but_one_rule(document: dict[str, Any]) -> None:
        for result in document["runs"][0]["results"]:
            if result["ruleId"] != kept_rule:
                result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = GRYPE_MOVED

    upload(world, _grype(), check_type="container", scan_target="images/a", hours=0)
    upload(
        world,
        _grype(move_all_but_one_rule),
        check_type="container",
        scan_target="images/b",
        hours=1,
    )
    exception(
        world,
        days=10,
        check_type="container",
        scope_kind="path_pattern",
        path_pattern="p1-0-sample.tar//usr/lib/moved/**",
    )
    whole = next(f for f in findings_of(world.project.id) if f.rule_id == kept_rule)
    own = exception(
        world, days=10, check_type="container", scope_kind="finding", security_finding_id=whole.id
    )
    container = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert len(container.run_ids) == 2
    assert container.excepted_count == 1
    assert container.exception_ids == (own,)


async def test_an_exception_expiring_today_releases_and_a_revoked_one_does_not(
    world, db_factory
) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    a, b, _ = [f for f in counted_sast(world) if f.status == "new"]
    exception(world, days=0, check_type="sast", scope_kind="finding", security_finding_id=a.id)
    exception(
        world,
        days=10,
        check_type="sast",
        status="revoked",
        scope_kind="finding",
        security_finding_id=b.id,
    )
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.excepted_count, sast.counts.high) == (1, 2)


async def test_a_failed_target_is_not_hidden_by_another_targets_pass(world, db_factory) -> None:
    """Both reviews, Medium 3: a monorepo with two scan targets."""
    upload(world, SEMGREP, scan_target="services/api")
    broken = upload(
        world,
        b'{"version": "2.1.0", "runs": "not a list"}',
        scan_target="services/web",
        ingest=False,
    )
    assert ingest_run(broken)["status"] == "failed"
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.state, sast.reason, sast.verdict) == ("no_run", "runs_failed", "fail")
    assert len(sast.run_ids) == 1
    # A violation found in the target that ran still wins.
    policy(world, "sast", block_severity="high")
    worse = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (worse.state, worse.reason) == ("violation", None)


async def test_a_document_without_results_is_no_evidence(world, db_factory) -> None:
    """Security review, Medium 4: ``results_missing`` is not "nothing found"."""
    document = fx.load(fx.SEMGREP)
    del document["runs"][0]["results"]
    run_id = upload(world, fx.encode(document))
    assert "results_missing" in get_run(run_id).baseline_ineligible_reasons
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.state, sast.reason, sast.run_ids) == ("no_run", "runs_failed", ())


def _truncated_grype(
    world: World, monkeypatch: Any, cap: int, document: bytes | None = None, criticals: int = 4
) -> uuid.UUID:
    """A real ingest of the recorded Grype document under a lowered storage
    cap: the most severe ``cap`` results are stored, the run counts all."""
    from integrations.sarif.normalizer import NormalizerLimits
    from services import security_check_ingest_service as ingest_service

    monkeypatch.setattr(
        ingest_service, "_limits", lambda: NormalizerLimits(max_stored_results_per_run=cap)
    )
    run_id = upload(world, document or _grype(), check_type="container")
    run = get_run(run_id)
    assert run.truncated and run.critical_count == criticals and run.results_stored == cap
    for finding_id in {r.finding_id for r in results_of(run_id)}:
        world.set_finding(finding_id, verdict_status="false_positive")
    return run_id


async def test_a_truncated_run_hiding_blocking_rows_is_not_a_pass(
    world, db_factory, monkeypatch
) -> None:
    """Both reviews, Low 5: the run counted four criticals and stored two,
    so whatever a person did with the two, the gate cannot say pass."""
    _truncated_grype(world, monkeypatch, cap=2)
    container = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert container.evidence_truncated and container.blocking_count == 0
    assert (container.state, container.reason, container.verdict) == (
        "no_run",
        "evidence_truncated",
        "fail",
    )


async def test_a_truncated_run_that_stored_every_blocking_row_is_judged_on_them(
    world, db_factory, monkeypatch
) -> None:
    """Verification A: truncation cut only lower severities. The four stored
    criticals are all marked false positive, so the gate passes, and keeps
    passing (it is not ``evidence_truncated`` forever)."""
    _truncated_grype(world, monkeypatch, cap=4)
    container = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert container.evidence_truncated and container.blocking_count == 0
    assert (container.state, container.reason, container.verdict) == ("pass", None, "pass")
    # At block severity high the cut highs are missing evidence again.
    policy(world, "container", block_severity="high")
    high = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert (high.state, high.reason) == ("no_run", "evidence_truncated")


def _suppress_criticals(document: dict[str, Any]) -> None:
    for result in document["runs"][0]["results"]:
        if result["ruleId"] in _critical_rules():
            result["suppressions"] = [{"kind": "inSource"}]


async def test_tool_suppressed_rows_do_not_stand_in_for_cut_ones(
    world, db_factory, monkeypatch
) -> None:
    """The run's counts leave tool-suppressed results out, so the stored
    side does too: four suppressed criticals stored ahead of the highs do
    not make up for three highs the cap cut."""
    policy(world, "container", block_severity="high")
    run_id = _truncated_grype(
        world, monkeypatch, cap=44, document=_grype(_suppress_criticals), criticals=0
    )
    run = get_run(run_id)
    assert (run.high_count, run.tool_suppressed_count) == (43, 4)
    container = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert (container.state, container.reason) == ("no_run", "evidence_truncated")


async def test_an_sca_exception_expiring_today_releases_and_revoked_does_not(
    world, db_factory
) -> None:
    scan_id, identities = _sca_world(world)
    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    fid = identities[critical]
    today = exception(
        world, days=0, check_type="sca", scope_kind="finding", security_finding_id=fid
    )
    record_exception(world, fid, today)
    released = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (released.state, released.excepted_counts.critical) == ("pass", 1)
    assert released.exception_ids == (today,)
    world.s.execute(
        sa.update(FindingException)
        .where(FindingException.id == today)
        .values(
            status="revoked",
            closed_at=datetime.now(tz=UTC),
            closed_by_user_id=world.stranger.id,
            revoke_reason="Ended",
        )
    )
    world.s.commit()
    revoked = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (revoked.state, revoked.excepted_count, revoked.exception_ids) == ("violation", 0, ())


async def test_rule_exceptions_are_judged_on_the_occurrence_rule(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    rule = counted_sast(world)[0].rule_id
    # Another gate's exception for the same rule id releases nothing here.
    exception(world, days=10, check_type="iac", scope_kind="project_rule", rule_id=rule)
    other = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (other.state, other.excepted_count, other.exception_ids) == ("violation", 0, ())
    sast_rule = exception(
        world, days=10, check_type="sast", scope_kind="project_rule", rule_id=rule
    )
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.state, sast.excepted_count) == ("pass", 3)
    assert sast.exception_ids == (sast_rule,)


async def test_a_path_exception_with_a_rule_needs_both(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    exception(
        world,
        days=10,
        check_type="sast",
        scope_kind="path_pattern",
        path_pattern="app/**",
        rule_id="another.rule",
    )
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.state, sast.excepted_count) == ("violation", 0)


async def test_an_archived_project_takes_no_exception(world, db_factory) -> None:
    """As the apply step records none for it (2a-09)."""
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    exception(world, days=10, check_type="sast", scope_kind="path_pattern", path_pattern="app/**")
    world.project.archived_at = datetime.now(tz=UTC)
    world.s.commit()
    sast = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (sast.state, sast.excepted_count) == ("violation", 0)


async def test_an_sca_exception_past_its_last_day_does_not_release(world, db_factory) -> None:
    """Recorded on the identity row, the sweep not run yet."""
    scan_id, identities = _sca_world(world)
    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    fid = identities[critical]
    expired = exception(
        world, days=-1, check_type="sca", scope_kind="finding", security_finding_id=fid
    )
    record_exception(world, fid, expired)
    sca = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (sca.state, sca.excepted_count) == ("violation", 0)

    # Unit 4-13: another finding's exception in force is the only one named.
    other = next(identities[k] for k in keys_of(rows, MINIMIST) if k != critical)
    in_force = exception(
        world, days=10, check_type="sca", scope_kind="finding", security_finding_id=other
    )
    record_exception(world, other, in_force)
    sca = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (sca.excepted_count, sca.exception_ids) == (1, (in_force,))


async def test_a_finding_in_two_targets_counts_once_at_its_most_severe(world, db_factory) -> None:
    """A package finding has no path, so two images of one commit share it:
    counted once, at the worst severity either run recorded."""
    upload(world, _grype(), check_type="container", scan_target="images/a", hours=0)
    upload(
        world,
        _grype(_lower_criticals),
        check_type="container",
        scan_target="images/b",
        hours=1,
    )
    container = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert len(container.run_ids) == 2
    assert (container.counts.total, container.counts.critical) == (110, 4)
    assert container.state == "violation"


async def test_an_sca_path_exception_releases_only_the_current_scan(world, db_factory) -> None:
    """Verification B: the scan's rows keep no path, and the exception was
    matched on the identity's latest location. An older scan named by id is
    not released by it."""
    old, identities = _sca_world(world)
    rows = world.rows(old)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    path = exception(world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**")
    record_exception(world, identities[critical], path)
    # The portal observed it and its SLA started, so it is not a pull request
    # only row (those a path exception never releases).
    world.set_finding(identities[critical], sla_started_at=datetime.now(tz=UTC))
    current = (await checks(db_factory, world.project.id, scan_id=old)).check("sca")
    assert (current.state, current.excepted_counts.critical) == ("pass", 1)
    assert current.exception_ids == (path,)

    newer = world.scan(ref="main", created_at=datetime.now(tz=UTC) + timedelta(hours=1))
    named = (await checks(db_factory, world.project.id, scan_id=old)).check("sca")
    assert named.scan_id == old != newer
    assert (named.state, named.excepted_count, named.counts.critical) == ("violation", 0, 1)
    assert named.exception_ids == ()


# ---------------------------------------------------------------------------
# The findings named behind the counts (unit 4-19)
# ---------------------------------------------------------------------------


async def listed(
    factory: async_sessionmaker[Any], project_id: uuid.UUID, limit: int = 1000
) -> tuple[ChecksEvaluation, tuple[gate_checks.Violation, ...], int]:
    async with factory() as session:
        evaluation = await evaluate_checks(session, project_id, commit_sha=SHA)
        found, remaining = await gate_checks.top_violations(
            session, project_id, evaluation.checks, limit=limit
        )
    return evaluation, found, remaining


def assert_list_agrees_with_counts(
    evaluation: ChecksEvaluation, found: tuple[gate_checks.Violation, ...], check_type: str
) -> None:
    check = evaluation.check(check_type)
    by_severity = Counter(v.severity for v in found if v.check_type == check_type)
    counted = {
        severity: getattr(check.counts, severity)
        for severity in gate_checks.WORST_FIRST
        if gate_checks.counts_against(severity, check.policy.block_severity)
    }
    assert by_severity == {s: n for s, n in counted.items() if n}
    assert sum(by_severity.values()) == check.blocking_count


async def test_the_listed_upload_findings_are_the_counted_ones(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    evaluation, found, remaining = await listed(db_factory, world.project.id)
    assert evaluation.check("sast").state == "violation"
    assert len(found) == 3 and remaining == 0
    assert all(v.title and ":" in v.title for v in found)
    assert_list_agrees_with_counts(evaluation, found, "sast")

    _, first, rest = await listed(db_factory, world.project.id, limit=2)
    assert first == found[:2] and rest == 1


async def test_an_excepted_upload_finding_is_not_listed(world, db_factory) -> None:
    policy(world, "sast", block_severity="high")
    upload(world, SEMGREP)
    _, before, _ = await listed(db_factory, world.project.id)
    released = next(f for f in counted_sast(world) if f.status == "new")
    record_exception(
        world,
        released.id,
        exception(
            world,
            days=10,
            check_type="sast",
            scope_kind="finding",
            security_finding_id=released.id,
        ),
    )
    evaluation, found, remaining = await listed(db_factory, world.project.id)
    assert evaluation.check("sast").excepted_count == 1
    assert len(found) == len(before) - 1 and remaining == 0
    assert set(found) < set(before)
    assert_list_agrees_with_counts(evaluation, found, "sast")


async def test_an_excepted_sca_finding_is_not_listed(world, db_factory) -> None:
    policy(world, "sca", block_severity="high")
    scan_id, identities = _sca_world(world)
    evaluation, before, _ = await listed(db_factory, world.project.id)
    assert_list_agrees_with_counts(evaluation, before, "sca")
    worst = f"{world.cve('CVE-2021-44906')} "
    assert any(v.title.startswith(worst) for v in before)

    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    fid = identities[critical]
    record_exception(
        world,
        fid,
        exception(world, days=10, check_type="sca", scope_kind="finding", security_finding_id=fid),
    )
    evaluation, found, _ = await listed(db_factory, world.project.id)
    assert evaluation.check("sca").excepted_count == 1
    assert len(found) == len(before) - 1
    assert not any(v.title.startswith(worst) and "minimist" in v.title for v in found)
    assert_list_agrees_with_counts(evaluation, found, "sca")
