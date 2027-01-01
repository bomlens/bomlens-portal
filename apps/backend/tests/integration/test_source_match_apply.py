# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Confirmed source match decisions in the scans that follow.

The scans run through the real save and success steps on output of the published
engine, and the engine's answers about the decisions are recorded ones
(``test_source_match_preview``)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import uuid
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.v1 import policy_gate
from core.db import sync_session_scope
from integrations.bomlens.engine import BomLensEngineError
from models import (
    AuditLog,
    ComponentVersion,
    GateVerdict,
    License,
    LicenseFinding,
    Organization,
    Project,
    Scan,
    ScanArtifact,
    ScanComponent,
    SecurityCheckPolicy,
    SecurityFinding,
    Team,
)
from models.source_match import (
    SourceMatchBundle,
    SourceMatchEvidence,
    SourceMatchItem,
    SourceMatchResult,
)
from models.source_match_registration import SourceMatchProject, SourceMatchRegistration
from services import gate_checks, gate_verdict_refs, source_match
from services.gate_verdict_posting import (
    EVIDENCE_REMOVED_DESCRIPTION,
    Reevaluation,
    VerdictCommitMismatch,
    VerdictScanNotFound,
    VerdictScanNotSelectable,
    VerdictSuperseded,
    reevaluate_head,
    submit_verdict,
)
from services.gate_verdict_refs import listed_with_others
from services.gate_verdict_service import AskedEntry, asked_entries, asked_more, asked_of
from services.policy_gate import evaluate_gate
from services.purl_build import purl_without_version
from services.scan_service import normalize_ref
from services.source_match_decisions import decisions_tag
from services.source_match_files import repository_digest
from services.source_match_gate import origin_named
from services.source_match_items import digests_of
from services.source_match_preview import end_bundles_of_deleted_ref
from services.stated_gate import stated_verdict
from services.vulnerability_matching import persist_trivy_findings
from tasks import source_match_apply, source_match_compute
from tasks._scan_pipeline import mark_succeeded, run_save_step
from tasks.bomlens_result import AppliedBomLensResult, apply_bomlens_result
from tasks.scan_source import _reset_scan_for_rerun
from tests._db_required import migrate_to_head
from tests._source_match_settings import one_registration  # noqa: F401
from tests._source_match_world import MatchWorld, remove_worlds, unverified, verified
from tests.integration.test_gate_verdict_endpoint import engine_of, no_publisher
from tests.integration.test_source_match_decisions import JUDGE, MATCH, _register, _review
from tests.integration.test_source_match_preview import (
    CASES,
    Engine,
    Entry,
    _bundle,
    _decide,
    _request,
    _run,
    _set,
    recorded,  # noqa: F401
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

MAIN = "refs/heads/main"
ALPHA = "pkg:github/example/alpha@1.0.0"
OPENSSL = "pkg:github/openssl/openssl@1.1.1w"
#: What ends the matching of a project.
_SWITCHES: dict[str, Callable[[uuid.UUID], Any]] = {
    "registration": lambda _id: sa.update(SourceMatchRegistration).values(
        generation=SourceMatchRegistration.generation + 1
    ),
    "paused": lambda _id: sa.update(SourceMatchRegistration).values(enabled=False),
    "project": lambda project_id: sa.insert(SourceMatchProject).values(
        project_id=project_id,
        generation=select(SourceMatchRegistration.generation).scalar_subquery(),
        state="excluded",
    ),
}
GROUP = [("alpha", "ours", None), ("src/shared/x.c", "ours", None)]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session
) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    yield MatchWorld(sync_session, tmp_path, default_branch="main")
    remove_worlds()


def _start(
    world: MatchWorld,
    case: str,
    ref: str | None = "main",
    *,
    cve: tuple[str, str] | None = None,
    severity: str = "CRITICAL",
    alone: bool = False,
    undeclared: bool = False,
    **scan: Any,
) -> tuple[uuid.UUID, Path]:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCH / case, folder)
    if cve is not None:
        _report_cve(folder, *cve, severity, alone)
    if undeclared:
        _without_lodash(folder)
    return world.start_scan(ref, **scan), folder


def _change(folder: Path, role: str, edit: Callable[[dict[str, Any]], None]) -> None:
    """Edit a file of the engine's output and what its manifest says of it."""
    manifest = json.loads((folder / "bomlens-result.json").read_bytes())
    [path] = {x["path"] for x in manifest["outputs"] if x["role"] == role}
    document = json.loads((folder / path).read_bytes())
    edit(document)
    data = json.dumps(document).encode()
    (folder / path).write_bytes(data)
    for output in manifest["outputs"]:
        if output["path"] == path:
            output |= {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    (folder / "bomlens-result.json").write_text(json.dumps(manifest), encoding="utf-8")


def _report_cve(folder: Path, purl: str, cve: str, severity: str, alone: bool) -> None:
    """Let the engine's vulnerability report have one of ``purl``, or
    nothing else."""
    # The SBOM has its address without the version.
    address, _, version = purl.partition("@")
    name = address.rpartition("/")[2]
    identifier = {"PURL": address}
    found = {
        "Target": "",
        "Class": "lang-pkgs",
        "Type": "github",
        "Packages": [{"Name": name, "Identifier": identifier, "Version": version}],
        "Vulnerabilities": [
            {
                "VulnerabilityID": cve,
                "PkgName": name,
                "PkgIdentifier": identifier,
                "InstalledVersion": version,
                "Severity": severity,
            }
        ],
    }

    def edit(report: dict[str, Any]) -> None:
        report["Results"] = [*([] if alone else report["Results"]), found]

    _change(folder, "vulnerabilities.trivy", edit)


def _without_lodash(folder: Path) -> None:
    """Nothing declares lodash any more."""

    def edit(sbom: dict[str, Any]) -> None:
        sbom["components"] = [
            x for x in sbom["components"] if x.get("purl") != "pkg:npm/lodash@4.17.21"
        ]

    _change(folder, "sbom.cyclonedx", edit)


def _save(scan_id: uuid.UUID, folder: Path) -> AppliedBomLensResult:
    applied = apply_bomlens_result(
        scan_uuid=scan_id,
        output_dir=folder,
        judge_source_match=JUDGE,
        repository_sha256=repository_digest(None),
    )
    # What it says it saved.
    assert applied.findings_persisted == len(_stored(scan_id)["findings"])
    # What the scan signs and keeps with the source next.
    assert applied.sbom_path.read_bytes() == _files(scan_id)["sbom_cyclonedx"]
    return applied


async def _scan(
    world: MatchWorld,
    case: str,
    ref: str | None = "main",
    *,
    between: Callable[[], None] = lambda: None,
    **scan: Any,
) -> uuid.UUID:
    """A scan as a worker does it, which has no event loop of its own."""

    def run() -> uuid.UUID:
        scan_id, folder = _start(world, case, ref, **scan)
        _save(scan_id, folder)
        between()
        mark_succeeded(scan_id)
        return scan_id

    return await asyncio.to_thread(run)


async def _confirmed(
    db_factory: Any,
    world: MatchWorld,
    scan_id: uuid.UUID,
    *entries: Entry,
    tag: str = "1.0",
    **values: Any,
) -> uuid.UUID:
    """The decisions, previewed and in force."""
    review_id = _review(world, scan_id)
    tag = await _decide(db_factory, world, review_id, *entries, tag=tag)
    bundle_id = await _request(db_factory, world, review_id, tag)
    assert await _run(bundle_id) == "ready", _bundle(bundle_id).failure_reason
    with sync_session_scope() as session:
        session.execute(
            sa.update(SourceMatchBundle)
            .where(
                SourceMatchBundle.project_id == world.project_id,
                SourceMatchBundle.state == "effective",
                SourceMatchBundle.ref == _bundle(bundle_id).ref,
            )
            .values(state="superseded")
        )
        session.commit()
    values = {"state": "effective", "approval_settings": {}, "approved": True, **values}
    _set(bundle_id, **values)
    return bundle_id


def _organization(world: MatchWorld, mode: str) -> None:
    with sync_session_scope() as session:
        session.execute(
            sa.update(Organization)
            .where(
                Organization.id
                == select(Team.organization_id)
                .join(Project, Project.team_id == Team.id)
                .where(Project.id == world.project_id)
                .scalar_subquery()
            )
            .values(policy_change_approval=mode)
        )
        session.commit()


def _stored(scan_id: uuid.UUID) -> dict[str, Any]:
    """What a scan has, without anything of the scan itself."""
    with sync_session_scope() as session:
        components = session.execute(
            select(
                ComponentVersion.purl_with_version,
                ScanComponent.dependency_scope,
                ScanComponent.raw_data,
            )
            .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
            .where(ScanComponent.scan_id == scan_id)
        ).all()
        licenses = session.execute(
            select(
                ComponentVersion.purl_with_version,
                sa.func.coalesce(License.spdx_id, License.name),
                LicenseFinding.source_path,
                LicenseFinding.raw_data["source"].astext,
            )
            .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
            .join(License, License.id == LicenseFinding.license_id)
            .where(LicenseFinding.scan_id == scan_id)
        ).all()
        findings = session.execute(
            sa.text(
                "SELECT v.purl_with_version, x.external_id FROM vulnerability_findings f"
                " JOIN component_versions v ON v.id = f.component_version_id"
                " JOIN vulnerabilities x ON x.id = f.vulnerability_id WHERE f.scan_id = :scan"
            ),
            {"scan": scan_id},
        ).all()
        scan = session.get(Scan, scan_id)
        assert scan is not None
        return {
            "components": sorted(
                (a, b or "", json.dumps(c, sort_keys=True)) for a, b, c in components
            ),
            "licenses": sorted((a, b, c or "", d or "") for a, b, c, d in licenses),
            "findings": sorted(map(tuple, findings)),
        }


def _files(scan_id: uuid.UUID) -> dict[str, bytes]:
    """The kept files, which have to be those their rows describe."""
    with sync_session_scope() as session:
        rows = session.scalars(select(ScanArtifact).where(ScanArtifact.scan_id == scan_id)).all()
        found = {}
        for row in rows:
            data = Path(row.storage_path).read_bytes()
            assert (row.byte_size, row.sha256) == (len(data), hashlib.sha256(data).hexdigest())
            found[row.kind] = data
        return found


def _purls(scan_id: uuid.UUID) -> set[str]:
    return {row[0] for row in _stored(scan_id)["components"]}


def _states(
    world: MatchWorld, scan_id: uuid.UUID, tier: str | None = None
) -> dict[str, str | None]:
    """The state each item starts with, by its number."""
    with sync_session_scope() as session:
        return {
            row.item_number: row.first_state
            for row in session.scalars(
                select(SourceMatchItem).where(SourceMatchItem.review_id == _review(world, scan_id))
            )
            if tier in (None, row.tier)
        }


def _evidence(world: MatchWorld, scan_id: uuid.UUID) -> dict[str, Any]:
    result = world.result(scan_id)
    assert result is not None
    return result.evidence or {}


def _excluded_names(world: MatchWorld, scan_id: uuid.UUID) -> set[str]:
    result = world.result(scan_id)
    assert result is not None
    return {
        part["name"]
        for item in (result.evidence or {}).get("excluded") or ()
        for part in (item, *item.get("also", ()))
    }


async def _gate(db_factory: Any, world: MatchWorld, scan_id: uuid.UUID, **more: Any) -> Any:
    async with db_factory() as session:
        return await evaluate_gate(session, world.project_id, scan_id=scan_id, **more)


@pytest.fixture
async def registered(db_factory: Any) -> None:
    async with db_factory() as session:
        await _register(session)


# ---------------------------------------------------------------------------
# What a scan becomes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", CASES)
async def test_a_scan_is_what_the_preview_said(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None, name: str  # noqa: F811
) -> None:
    case, entries, gone = CASES[name]
    first = await _scan(world, case)
    bundle_id = await _confirmed(db_factory, world, first, *entries)
    second = await _scan(world, case, hour=1)

    bundle, result = _bundle(bundle_id), world.result(second)
    assert result is not None
    assert (result.status, result.review_outcome, result.review_detail) == (
        "verified",
        "applied",
        None,
    )
    assert result.bundle_id == bundle_id
    assert bundle.after_libraries is not None
    before, after = _stored(first), _stored(second)
    # The licences the match gave, and nothing else is different.
    counted = [x for x in bundle.after_libraries if "carried" not in x and x["counts"]]
    assert {x[:2] for x in after["licenses"] if x[3] == "scanoss"} == {
        (x["purl"], name) for x in counted for name in x["licenses"]
    }
    others = [x for x in before["licenses"] if x[3] != "scanoss"]
    assert [x for x in after["licenses"] if x[3] != "scanoss"] == others
    assert after["findings"] == before["findings"]
    if case == "same-name":
        # A declared name hid it, so that it was not judged as a component.
        assert after == before
        shown = world.result(first)
        assert shown is not None and shown.evidence is not None
        assert [x["name"] for x in shown.evidence["left_out"]] == ["Lodash"]
        assert "left_out" not in (result.evidence or {})
    assert result.included_count == sum(
        "carried" not in x and not x.get("declared")
        for x in world.evidence()["main"].components
    )
    names = _excluded_names(world, second)
    assert names == (set() if case == "same-name" else gone)
    # The kept files are of what the scan has.
    files = _files(second)
    listed = json.loads(files["sbom_cyclonedx"])["components"]
    assert {purl_without_version(purl) for purl in _purls(second)} - {"pkg:generic/nopurl"} == {
        purl_without_version(x["purl"]) for x in listed if x.get("purl")
    }
    if not gone:
        assert after == before and files == _files(first)
    states = _states(world, second)
    decided = {x["item_number"] for x in bundle.premises["decisions"]}
    assert {number for number, state in states.items() if state == "decided"} == decided
    assert result.review_count == sum(
        state != "decided" for state in _states(world, second, tier="decide").values()
    )


# ---------------------------------------------------------------------------
# When they are not applied
# ---------------------------------------------------------------------------


async def test_without_an_approval_that_is_needed_now(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "contest")
    await _confirmed(db_factory, world, first, *GROUP, approved=False)
    _organization(world, "loosening_only")
    second = await _scan(world, "contest", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "held"
    assert result.review_detail is not None
    assert result.review_detail["reason"] == "needs_approval"
    assert [(x["rule"], x["purl"]) for x in result.review_detail["beyond"]] == [
        ("forbidden_license", ALPHA)
    ]
    assert _stored(second) == _stored(first) and _files(second) == _files(first)
    assert _excluded_names(world, second) == set()
    assert "decided" not in _states(world, second).values()
    assert list(_states(world, second).values()).count("recheck") == 2
    assert result.review_count == len(_states(world, second, tier="decide"))
    assert (await _gate(db_factory, world, second)).gate == "fail"

    _organization(world, "off")
    third = await _scan(world, "contest", hour=2)
    applied = world.result(third)
    assert applied is not None and applied.review_outcome == "applied"
    assert ALPHA not in _purls(third)


async def test_more_goes_than_was_allowed(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """A vulnerability that was not known when the decisions were confirmed."""
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    cve = f"CVE-2099-{uuid.uuid4().int % 10**9}"
    second = await _scan(world, "matched", hour=1, cve=(OPENSSL, cve))
    result = world.result(second)
    assert result is not None and result.review_detail is not None
    assert (result.review_outcome, result.review_detail["reason"]) == ("held", "not_allowed")
    assert (OPENSSL, cve) in {(x["purl"], x["value"]) for x in result.review_detail["beyond"]}
    assert OPENSSL in _purls(second) and (OPENSSL, cve) in _stored(second)["findings"]


async def test_no_decision_in_force_asks_nothing_of_the_engine(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "matched")
    bundle_id = await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    _set(bundle_id, state="superseded")
    recorded.calls.clear()
    second = await _scan(world, "matched", hour=1)
    result = world.result(second)
    assert result is not None
    assert (result.review_outcome, result.review_detail, result.bundle_id) == ("none", None, None)
    assert recorded.calls == [] and _stored(second) == _stored(first)


def _raise(error: BaseException) -> Callable[..., Any]:
    def fail(*_given: Any, **_named: Any) -> Any:
        raise error

    return fail


@pytest.mark.parametrize(
    ("broken", "error", "reason"),
    [
        ("engine", BomLensEngineError("no"), "engine_failed"),
        ("time", None, "no_time_left"),
        ("files", None, "rescan_needed"),
        ("size", None, "evidence_too_large"),
        ("memory", None, "input_too_large"),
        ("differs", None, "engine_differs"),
        ("swap", RuntimeError("GPL-2.0-only in src/secret.c"), "internal_error"),
        ("commit", RuntimeError("no"), "internal_error"),
    ],
)
async def test_a_failure_leaves_the_scan_as_it_was(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    broken: str,
    error: BaseException | None,
    reason: str,
) -> None:
    # A finding that goes with the library.
    cve = (ALPHA, f"CVE-2099-{uuid.uuid4().int % 10**9}")
    first = await _scan(world, "contest", cve=cve)
    assert cve in _stored(first)["findings"]
    await _confirmed(db_factory, world, first, *GROUP)
    if broken == "engine":
        assert error is not None
        recorded.on_call = _raise(error)
    elif broken == "time":
        monkeypatch.setattr(source_match_apply, "seconds_left", lambda _scan: lambda: 899.0)
    elif broken == "files":
        monkeypatch.setattr(source_match_compute, "read_kept", lambda *_given: None)
    elif broken == "size":
        monkeypatch.setattr(source_match_apply, "fits", lambda _items: False)
    elif broken == "memory":
        monkeypatch.setattr(source_match_compute, "MAX_INPUT_BYTES", 1000)
        monkeypatch.setattr(source_match_apply, "_work_out", _raise(AssertionError()))
    elif broken == "differs":
        monkeypatch.setattr(source_match_compute, "engine_agrees", lambda *_given: False)
    elif broken == "swap":
        assert error is not None
        monkeypatch.setattr("tasks.bomlens_result._replace_artifact", _raise(error))
    else:
        assert error is not None
        real = Session.commit
        failed: list[int] = []

        def commit(session: Session) -> None:
            if not failed and any(
                isinstance(row, SourceMatchResult) and row.review_outcome == "applied"
                for row in session.identity_map.values()
            ):
                # The files are written by now.
                failed.append(1)
                raise error
            real(session)

        monkeypatch.setattr(Session, "commit", commit)
    capsys.readouterr()
    second = await _scan(world, "contest", hour=1, cve=cve)
    result = world.result(second)
    assert result is not None and result.status == "verified"
    assert (result.review_outcome, result.review_detail) == ("failed", {"reason": reason})
    assert _stored(second) == _stored(first) and _files(second) == _files(first)
    assert "decided" not in _states(world, second).values()
    assert world.evidence()["main"].scan_id == second
    assert "src/secret.c" not in capsys.readouterr().out


@pytest.mark.parametrize("held", [False, True])
async def test_a_commit_whose_answer_is_lost(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
    held: bool,
) -> None:
    cve = (ALPHA, f"CVE-2099-{uuid.uuid4().int % 10**9}")
    first = await _scan(world, "contest", cve=cve)
    bundle_id = await _confirmed(db_factory, world, first, *GROUP, approved=not held)
    _organization(world, "loosening_only")
    real = Session.commit
    lost: list[int] = []

    def commit(session: Session) -> None:
        saved = any(
            isinstance(row, SourceMatchResult) and row.bundle_id is not None
            for row in session.identity_map.values()
        )
        real(session)
        if saved and not lost:
            lost.append(1)
            raise RuntimeError("no")

    monkeypatch.setattr(Session, "commit", commit)
    second = await _scan(world, "contest", hour=1, cve=cve)
    result = world.result(second)
    assert lost == [1] and result is not None and result.bundle_id == bundle_id
    if held:
        assert result.review_outcome == "held"
        assert (result.review_detail or {})["reason"] == "needs_approval"
        assert _files(second) == _files(first)
        return
    assert (result.review_outcome, result.review_detail) == ("applied", None)
    # The files are of what was saved, not put back.
    assert ALPHA not in _purls(second)
    assert b"alpha" not in _files(second)["sbom_cyclonedx"]


async def test_what_was_saved_is_not_called_a_failure(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The answer to the commit is lost, and the database cannot be asked at once."""
    first = await _scan(world, "contest")
    bundle_id = await _confirmed(db_factory, world, first, *GROUP)
    real = run_save_step

    def save(*given: Any) -> Any:
        real(*given)
        raise RuntimeError("no")

    monkeypatch.setattr(source_match_apply, "run_save_step", save)
    ask, asked = source_match_apply._saved, []

    def saved(*given: Any) -> Any:
        asked.append(1)
        if len(asked) == 1:
            raise RuntimeError("no")
        return ask(*given)

    monkeypatch.setattr(source_match_apply, "_saved", saved)
    second = await _scan(world, "contest", hour=1)
    result = world.result(second)
    assert result is not None and result.bundle_id == bundle_id
    assert (result.review_outcome, result.review_detail) == ("applied", None)
    assert ALPHA not in _purls(second)
    assert b"alpha" not in _files(second)["sbom_cyclonedx"]


@pytest.mark.parametrize("change", ["registration", "paused", "project", "approval"])
async def test_a_setting_that_changes_while_it_is_worked_out(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    """The branch gets what lets nothing go, unless each confirmation needs an
    approval or its matching has ended."""
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    real = source_match_apply._work_out
    seen: list[int] = []

    def changed(*given: Any) -> Any:
        worked = real(*given)
        if not seen:
            if change == "approval":
                _organization(world, "all")
            else:
                with sync_session_scope() as session:
                    session.execute(_SWITCHES[change](world.project_id))
                    session.commit()
        seen.append(1)
        return worked

    monkeypatch.setattr(source_match_apply, "_work_out", changed)
    branch = await _scan(world, "matched", "feature", hour=1)
    result = world.result(branch)
    assert result is not None and result.review_outcome == "none"
    assert OPENSSL in _purls(branch) and _files(branch) == _files(first)
    # Once more under ``all``, and not at all without matching.
    assert len(seen) == (2 if change == "approval" else 1)


async def test_the_time_limit_ends_the_scan(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "contest")
    await _confirmed(db_factory, world, first, *GROUP)
    recorded.on_call = _raise(SoftTimeLimitExceeded())
    with pytest.raises(SoftTimeLimitExceeded):
        await _scan(world, "contest", hour=1)


async def test_a_changed_bundle_is_looked_at_once_more(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = await _scan(world, "contest")
    bundle_id = await _confirmed(db_factory, world, first, *GROUP)
    real, seen = source_match_apply._work_out, []

    def taken_back(*given: Any) -> Any:
        seen.append(1)
        worked = real(*given)
        _set(bundle_id, state="superseded")
        return worked

    monkeypatch.setattr(source_match_apply, "_work_out", taken_back)
    second = await _scan(world, "contest", hour=1)
    result = world.result(second)
    assert result is not None and (result.review_outcome, seen) == ("none", [1])
    assert _stored(second) == _stored(first)

    # And when it changes each time.
    _set(bundle_id, state="effective")
    monkeypatch.setattr(source_match_apply, "_work_out", real)
    real_carried = source_match.carried_now
    calls: list[int] = []

    def other(*given: Any) -> Any:
        calls.append(1)
        found = real_carried(*given)
        return found if len(calls) % 2 else [*found, {"purl": "pkg:github/a/b"}]

    monkeypatch.setattr(source_match_apply, "carried_now", other)
    third = await _scan(world, "contest", hour=2)
    result = world.result(third)
    assert result is not None and len(calls) == 4
    assert result.review_detail == {"reason": "changed_meanwhile"}
    assert _stored(third) == _stored(first)


async def test_a_bundle_that_takes_the_place_of_another_meanwhile(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = await _scan(world, "same-purl")
    one = await _confirmed(db_factory, world, first, ("onename", "ours", None))
    tag = decisions_tag(1, _bundle(one).last_sequence)
    both = await _confirmed(
        db_factory, world, first, ("othername", "coincidence", None), tag=tag
    )
    _set(both, state="superseded")
    _set(one, state="effective")
    real = source_match_apply._work_out

    def replaced(*given: Any) -> Any:
        worked = real(*given)
        _set(one, state="superseded")
        _set(both, state="effective")
        return worked

    monkeypatch.setattr(source_match_apply, "_work_out", replaced)
    second = await _scan(world, "same-purl", hour=1)
    result = world.result(second)
    assert result is not None and (result.review_outcome, result.bundle_id) == ("applied", both)
    assert _excluded_names(world, second) == {"onename", "othername"}


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


async def test_the_gate_holds_what_was_not_allowed(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "contest")
    # The two others have a forbidden licence too.
    entries: list[Entry] = [
        ("src/shared/y.c", "ours", None),
        ("src/shared/z.c", "coincidence", None),
    ]
    await _confirmed(db_factory, world, first, *entries)
    second = await _scan(world, "contest", hour=1)
    before, after = [await _gate(db_factory, world, x) for x in (first, second)]
    assert (before.forbidden_license_count, after.forbidden_license_count) == (3, 1)
    assert after.source_match is None

    strict = await _gate(db_factory, world, second, without_approvals=True)
    assert strict.source_match is not None
    assert strict.source_match.state == "excluded_by_decision"
    assert {x.name for x in strict.source_match.blocking} == {"gamma", "delta"}

    # A licence that is not among what was allowed.
    with sync_session_scope() as session:
        session.execute(
            sa.text(
                "UPDATE source_match_results SET evidence = jsonb_set(evidence,"
                " '{excluded,0,allowed}', '[]') WHERE scan_id = :scan"
            ),
            {"scan": second},
        )
        session.commit()
    verdict = await _gate(db_factory, world, second)
    assert verdict.source_match is not None and verdict.source_match.blocking_count == 1
    assert verdict.source_match.blocking[0].hidden_by == "excluded_by_decision"
    assert "left out by a review" in (verdict.reason or "")


@pytest.mark.parametrize("axis", ["epss", "kev"])
async def test_the_gate_holds_data_that_was_missing(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
    axis: str,
) -> None:
    """The scan is blocked for having no scores at all, which is of no package."""
    if axis == "epss":
        monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
        monkeypatch.setenv("GATE_EPSS_ON_MISSING_DATA", "block")
    else:
        monkeypatch.setenv("GATE_KEV_ENABLED", "true")
        monkeypatch.setenv("GATE_KEV_ON_MISSING_DATA", "block")
    cve = f"CVE-2099-{uuid.uuid4().int % 10**9}"
    found: dict[str, Any] = {"cve": (OPENSSL, cve), "severity": "MEDIUM", "alone": True}
    first = await _scan(world, "matched", **found)
    assert _stored(first)["findings"] == [(OPENSSL, cve)]
    # The forbidden licences there are stay in each verdict.
    first_reason = (await _gate(db_factory, world, first)).reason or ""
    await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    second = await _scan(world, "matched", hour=1, **found)
    [excluded] = _evidence(world, second)["excluded"]
    assert {"rule": f"{axis}_no_data", "purl": OPENSSL, "value": cve} in excluded["allowed"]

    gate = await _gate(db_factory, world, second)
    assert gate.source_match is None
    assert axis in first_reason.lower() and axis not in (gate.reason or "").lower()
    strict = await _gate(db_factory, world, second, without_approvals=True)
    assert strict.source_match is not None
    assert [x.name for x in strict.source_match.blocking] == ["openssl"]


# ---------------------------------------------------------------------------
# One scan after another
# ---------------------------------------------------------------------------


async def test_outages_and_taking_a_decision_back(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "contest")
    bundle_id = await _confirmed(db_factory, world, first, *GROUP)
    second = await _scan(world, "contest", hour=1)
    assert _excluded_names(world, second) == {"alpha"}
    counted = (await _gate(db_factory, world, second)).forbidden_license_count
    assert counted == 2

    # Two scans without an answer are judged on the same, and allow the same.
    for hour in (2, 3):
        outage = await asyncio.to_thread(world.scan, unverified(), hour=hour)
        assert _excluded_names(world, outage) == {"alpha"}
        verdict = await _gate(db_factory, world, outage)
        assert verdict.source_match is not None
        assert {x.name for x in verdict.source_match.blocking} == {"gamma", "delta"}

    fourth = await _scan(world, "contest", hour=4)
    assert _stored(fourth) == _stored(second) and _files(fourth) == _files(second)

    _set(bundle_id, state="superseded")
    fifth = await _scan(world, "contest", hour=5)
    assert _stored(fifth) == _stored(first) and _files(fifth) == _files(first)
    assert _excluded_names(world, fifth) == set()
    assert world.evidence()["main"].excluded == []


async def test_what_a_scan_says_of_itself(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """The licences the engine did not look up are the same ones after the decisions."""

    def left_out(sbom: dict[str, Any]) -> None:
        properties = sbom["metadata"].setdefault("properties", [])
        properties.append({"name": "bomlens:excluded-paths", "value": "test"})

    def told(folder: Path) -> None:
        _change(folder, "sbom.cyclonedx", left_out)
        path = folder / "bomlens-result.json"
        manifest = json.loads(path.read_bytes())
        for step in manifest["steps"]:
            if step["id"] == "license-registry":
                step |= {"status": "ok", "counts": {"candidates": 5, "budget_reached": 3}}
        path.write_text(json.dumps(manifest), encoding="utf-8")

    def run(hour: int) -> uuid.UUID:
        scan_id, folder = _start(world, "matched", hour=hour)
        told(folder)
        _save(scan_id, folder)
        mark_succeeded(scan_id)
        return scan_id

    def said(scan_id: uuid.UUID) -> dict[str, Any]:
        with sync_session_scope() as session:
            return dict(session.get_one(Scan, scan_id).scan_metadata or {})

    first = await asyncio.to_thread(run, 0)
    await _confirmed(db_factory, world, first, ("openssl", "ours", None))

    def answer(folder: Path) -> None:
        if any(folder.glob("*.reviewed.json")):
            _change(folder, "sbom.cyclonedx.reviewed", left_out)

    recorded.change = answer
    second = await asyncio.to_thread(run, 1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    before, after = said(first), said(second)
    assert before["license_enrichment"]["not_looked_up"] == 3
    assert after["license_enrichment"] == before["license_enrichment"]
    assert after["scope_filter"]["kept"] == before["scope_filter"]["kept"] - 1


async def test_a_scan_that_runs_again(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """A worker that ended after the decisions were applied. The scan starts over."""
    cve = f"CVE-2099-{uuid.uuid4().int % 10**9}"
    first = await _scan(world, "matched", cve=(OPENSSL, cve))
    await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    second = await _scan(world, "matched", hour=1, cve=(OPENSSL, cve))

    def run() -> uuid.UUID:
        scan_id, folder = _start(world, "matched", hour=2, cve=(OPENSSL, cve))
        _save(scan_id, folder)
        with sync_session_scope() as session:
            _reset_scan_for_rerun(session, session.get_one(Scan, scan_id))
            session.commit()
        shutil.rmtree(folder.with_name(f"{folder.name}.verified"))
        applied = _save(scan_id, folder)
        assert {x.get("purl") for x in applied.sbom["components"]}.isdisjoint(
            {purl_without_version(OPENSSL)}
        )
        # As the periodic check for new vulnerabilities does it, with any report.
        report = json.loads(next(folder.glob("*_security.json")).read_bytes())
        with sync_session_scope() as session:
            again = persist_trivy_findings(session, scan_uuid=scan_id, trivy_report=report)
            session.commit()
        assert again == applied.findings_persisted == 2
        mark_succeeded(scan_id)
        return scan_id

    third = await asyncio.to_thread(run)
    assert _stored(third) == _stored(second) and _files(third) == _files(second)
    assert _excluded_names(world, third) == {"openssl"}


async def test_a_declaration_that_is_gone(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """The library was said to be the declared package."""
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("openssl", "declared", "lodash"))
    recorded.calls.clear()
    branch = await _scan(world, "matched", "feature", hour=1, undeclared=True)
    result = world.result(branch)
    assert result is not None and OPENSSL in _purls(branch)
    # Not even a proposal.
    assert (result.review_outcome, result.review_detail) == ("none", None)
    assert recorded.calls == ["carry"]

    main = await _scan(world, "matched", hour=2, undeclared=True)
    result = world.result(main)
    assert result is not None and OPENSSL in _purls(main)
    assert result.review_outcome == "none" and result.review_detail is not None
    [recheck] = result.review_detail["recheck"]
    assert _states(world, main)[recheck["item_number"]] == "recheck"
    assert result.review_count == len(_states(world, main, tier="decide"))


async def test_a_library_of_earlier_evidence(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """A declared name hides the copy now. The scan that counted it still holds, until
    a decision says that the copy is none."""
    copy = "pkg:github/example/lodash@4.0.0"
    alike = await _scan(world, "same-name")
    with sync_session_scope() as session:
        [digest] = digests_of(
            session.scalars(
                select(SourceMatchItem).where(SourceMatchItem.review_id == _review(world, alike))
            ).all()
        ).values()
    counted = verified(copy)
    [component] = counted.components
    component = replace(component, files_sha256=digest, licenses=("GPL-3.0-only",))
    counted = replace(counted, components=(component,))
    await asyncio.to_thread(world.scan, counted, hour=0)
    first = await _scan(world, "same-name", hour=1)
    blocked = await _gate(db_factory, world, first)
    assert blocked.source_match.state == "hidden_by_declaration"
    bundle_id = await _confirmed(db_factory, world, first, ("*", "ours", None))
    assert [(x["purl"], x["value"]) for x in _bundle(bundle_id).allowed or ()] == [
        (copy, "GPL-3.0-only")
    ]

    second = await _scan(world, "same-name", hour=2)
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    [excluded] = (result.evidence or {})["excluded"]
    assert (excluded["purl"], len(excluded["allowed"])) == (copy, 1)
    assert "carried" not in (result.evidence or {})
    assert (await _gate(db_factory, world, second)).source_match is None

    def another_scan() -> None:
        """One that ended after the decisions were judged."""
        with sync_session_scope() as session:
            for row in session.scalars(
                select(SourceMatchEvidence).where(
                    SourceMatchEvidence.project_id == world.project_id
                )
            ):
                [item] = row.excluded
                row.excluded = [{**item, "licenses": ["GPL-2.0-only"]}]
            session.commit()

    assert "left_out" not in (result.evidence or {})

    third = await _scan(world, "same-name", hour=3, between=another_scan)
    result = world.result(third)
    assert result is not None and "excluded" not in (result.evidence or {})
    verdict = await _gate(db_factory, world, third)
    assert [x.licenses for x in verdict.source_match.blocking] == [("GPL-2.0-only",)]

    # Taken back, it holds again.
    _set(bundle_id, state="superseded")
    fourth = await _scan(world, "same-name", hour=4)
    verdict = await _gate(db_factory, world, fourth)
    assert [x.purl for x in verdict.source_match.blocking] == [copy]


async def test_what_is_carried_on_is_compared_as_before_the_decisions(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    def in_evidence(edit: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]) -> None:
        with sync_session_scope() as session:
            for row in session.scalars(
                select(SourceMatchEvidence).where(
                    SourceMatchEvidence.project_id == world.project_id
                )
            ):
                row.components = edit(row.components)
            session.commit()

    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    # The declared lodash has not the licence of this one, but openssl is counted.
    also: list[dict[str, Any]] = [{"name": "lodash.js", "version": None, "licenses": []}]
    in_evidence(
        lambda found: [x | ({"also": also} if x["purl"] == OPENSSL else {}) for x in found]
    )
    second = await _scan(world, "matched", hour=1)
    evidence = _evidence(world, second)
    assert [(x["purl"], x["allowed"]) for x in evidence["excluded"]] == [(OPENSSL, [])]
    assert "carried" not in evidence

    # Another scan leaves a library that this one carries on, after the decisions.
    copy = {"purl": "pkg:npm/lodash@4.0.0", "name": "lodash", "version": "4.0.0"}
    more = {**copy, "licenses": ["GPL-3.0-only"], "critical_cves": []}
    third = await _scan(
        world, "matched", hour=2, between=lambda: in_evidence(lambda found: [*found, more])
    )
    evidence = _evidence(world, third)
    assert [(x["purl"], x["allowed"]) for x in evidence["excluded"]] == [(OPENSSL, None)]
    assert [x["purl"] for x in evidence["carried"]] == [copy["purl"]]


async def test_a_second_preview_starts_from_the_scan_without_decisions(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    cve = f"CVE-2099-{uuid.uuid4().int % 10**9}"
    first = await _scan(world, "matched", cve=(OPENSSL, cve))
    bundle_id = await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    allowed = _bundle(bundle_id).allowed
    assert allowed and (OPENSSL, cve) in {(x["purl"], x["value"]) for x in allowed}

    second = await _scan(world, "matched", hour=1, cve=(OPENSSL, cve))
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    assert (OPENSSL, cve) not in _stored(second)["findings"]
    assert cve.encode() not in _files(second)["trivy_sbom_report"]
    assert cve.encode() in _files(first)["trivy_sbom_report"]
    context = _contexts(world)
    assert context[cve] == ("fixed", "identification_review")

    review_id = _review(world, second)
    tag = decisions_tag(1, _bundle(bundle_id).last_sequence)
    again = await _request(db_factory, world, review_id, tag)
    assert await _run(again) == "ready"
    assert _bundle(again).allowed == allowed
    assert _bundle(again).before_libraries == _bundle(bundle_id).before_libraries

    # Taken back, the vulnerability is open again.
    _set(bundle_id, state="superseded")
    await _scan(world, "matched", hour=2, cve=(OPENSSL, cve))
    assert _contexts(world)[cve] == ("new", None)


def _contexts(world: MatchWorld) -> dict[str, tuple[str | None, str | None]]:
    with sync_session_scope() as session:
        return {
            row.rule_id: (row.status, row.resolution_context)
            for row in session.scalars(
                select(SecurityFinding).where(SecurityFinding.project_id == world.project_id)
            )
        }


# ---------------------------------------------------------------------------
# Other refs
# ---------------------------------------------------------------------------


async def test_a_branch_gets_what_lets_nothing_go(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "matched")
    bundle_id = await _confirmed(db_factory, world, first, ("openssl", "ours", None))
    branch = await _scan(world, "matched", "feature", hour=1)
    result = world.result(branch)
    assert result is not None and (result.review_outcome, result.bundle_id) == (
        "applied",
        bundle_id,
    )
    assert OPENSSL not in _purls(branch)
    [excluded] = (result.evidence or {})["excluded"]
    assert (excluded["allowed"], excluded["of"]) == ([], ["feature", "branch"])

    # Each confirmation needs an approval, and the branch has none.
    _organization(world, "all")
    strict = await _scan(world, "matched", "other", hour=2)
    result = world.result(strict)
    assert result is not None and result.review_outcome == "none"
    assert result.review_detail is not None and len(result.review_detail["proposals"]) == 1
    assert OPENSSL in _purls(strict)


async def test_a_branch_does_not_get_what_was_approved(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "contest")
    await _confirmed(db_factory, world, first, *GROUP)
    branch = await _scan(world, "contest", "feature", hour=1)
    result = world.result(branch)
    assert result is not None and result.review_outcome == "none"
    assert result.review_detail is not None and len(result.review_detail["proposals"]) == 2
    assert _stored(branch) == _stored(first)
    assert set(_states(world, branch).values()) <= {"decide", "confirm", None}
    assert (await _gate(db_factory, world, branch)).forbidden_license_count == 3


@pytest.mark.parametrize("before", [True, False])
async def test_a_deleted_branch_takes_with_it_what_it_was_allowed(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    before: bool,
) -> None:
    """Not that of a scan made after the deletion."""
    first = await _scan(world, "contest", "feature")
    bundle_id = await _confirmed(
        db_factory, world, first, *GROUP, queued_at=world.start + timedelta(minutes=40)
    )
    await _scan(world, "contest", "feature", hour=1)

    def excluded() -> list[dict[str, Any]]:
        [row] = world.evidence().values()
        return row.excluded

    was = excluded()
    assert was and was[0]["allowed"]
    async with db_factory() as session:
        project = await session.get(Project, world.project_id)
        await end_bundles_of_deleted_ref(
            session,
            project,
            "refs/heads/feature",
            at=world.start + timedelta(hours=2 if before else 0, minutes=30),
        )
        await session.commit()
    after = excluded()
    if not before:
        assert after == was
        return
    assert _bundle(bundle_id).state == "superseded"
    assert after == [{**item, "allowed": None} for item in was]
    third = await _scan(world, "contest", "feature", hour=3)
    assert ALPHA in _purls(third)
    assert (await _gate(db_factory, world, third)).gate == "fail"


async def test_a_branch_gets_the_decisions_that_let_nothing_go(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """One of two. The other one takes out a forbidden licence."""
    first = await _scan(world, "same-purl")
    await _confirmed(
        db_factory, world, first, ("onename", "ours", None), ("othername", "coincidence", None)
    )
    branch = await _scan(world, "same-purl", "feature", hour=1)
    result = world.result(branch)
    assert result is not None and result.review_outcome == "applied"
    assert _excluded_names(world, branch) == {"onename"}
    # What the other one was allowed there has the same package URL.
    [excluded] = (result.evidence or {})["excluded"]
    assert excluded["allowed"] == []
    assert result.review_detail is not None and len(result.review_detail["proposals"]) == 1
    assert (await _gate(db_factory, world, branch)).forbidden_license_count == 1


async def test_an_outage_on_a_branch_without_evidence(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """It is judged on what the default branch has, but not by its approvals."""
    first = await _scan(world, "contest-copies")
    await _confirmed(db_factory, world, first, ("*", "coincidence", None))
    main = await _scan(world, "contest-copies", hour=1)
    assert (await _gate(db_factory, world, main)).gate == "pass"
    for ref, blocked in (("main", set()), ("feature", {"alpha"})):
        outage = await asyncio.to_thread(world.scan, unverified(), ref, hour=2)
        verdict = await _gate(db_factory, world, outage)
        assert {x.name for x in verdict.source_match.blocking} == blocked


async def test_an_older_commit_is_not_of_its_ref(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    first = await _scan(world, "contest")
    await _confirmed(db_factory, world, first, *GROUP)
    pinned = await _scan(world, "contest", hour=1, pin=("a" * 40, "b" * 40))
    result = world.result(pinned)
    assert result is not None and result.review_outcome == "none"
    assert ALPHA in _purls(pinned)


async def test_a_commit_that_two_refs_hold(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """What was approved for one ref does not let the other through."""
    commit = "c" * 40

    async def judged(
        ref: str | None, scan_id: uuid.UUID | None = None, at: str | None = commit
    ) -> tuple[uuid.UUID | None, str]:
        async with db_factory() as session:
            result = await gate_checks.evaluate_checks(
                session,
                world.project_id,
                commit_sha=at,
                scan_id=scan_id,
                ref=normalize_ref(ref),
                origin=origin_named(ref),
            )
        [sca] = [check for check in result.checks if check.check_type == "sca"]
        return sca.scan_id, sca.state

    first = await _scan(world, "contest-copies")
    await _confirmed(db_factory, world, first, ("*", "coincidence", None))
    assert await judged(None) == await judged(MAIN) == (first, "violation")
    main = await _scan(world, "contest-copies", hour=1)
    assert await judged(MAIN) == await judged(MAIN, main) == (main, "pass")
    # The name alone can be a tag's. The newest scan is judged, not one of before.
    for other in (None, "main", "refs/tags/main", "refs/heads/feature"):
        assert await judged(other) == await judged(other, main) == (main, "violation")
    # Not about a commit: the scan itself, or the newest of the ref.
    for ref, scan_id in ((None, main), (MAIN, main), (MAIN, None), ("main", None)):
        assert await judged(ref, scan_id, None) == (main, "pass")
    for scan_id in (main, None):
        assert await judged("refs/tags/main", scan_id, None) == (main, "violation")
        async with db_factory() as session:
            verdict = await stated_verdict(
                session, world.project_id, scan_id=scan_id, ref="main", origin="other_ref"
            )
        assert verdict.result.gate == "fail"

    branch = await _scan(world, "contest-copies", "feature", hour=2)
    assert await judged(MAIN) == (main, "pass")
    assert await judged("refs/heads/feature") == await judged(None) == (branch, "violation")
    # A newer one of the tag with the branch's name.
    tag = await _scan(world, "contest-copies", hour=3)

    def approved_for(origin: str) -> None:
        with sync_session_scope() as session:
            session.execute(
                sa.text(
                    "UPDATE source_match_results SET evidence = jsonb_set(evidence,"
                    " '{excluded,0,of}', jsonb_build_array('main', CAST(:origin AS text)))"
                    " WHERE scan_id = :scan"
                ),
                {"scan": tag, "origin": origin},
            )
            session.commit()

    # Of an upload named like the branch, or of the default branch's code when the
    # branch was gone: that is not what the full name says.
    for origin in ("upload", "fallback"):
        approved_for(origin)
        for ref, at in ((MAIN, commit), (MAIN, None), (None, commit), ("main", commit)):
            assert await judged(ref, tag, at) == (tag, "violation"), (origin, ref)
        for ref in (None, "main"):
            assert await judged(ref, tag, None) == (tag, "pass"), (origin, ref)
    approved_for("other_ref")
    assert await judged("refs/tags/main") == (tag, "pass")
    for other in (None, "main", MAIN):
        assert await judged(other) == (tag, "violation")
    assert await judged(MAIN, main) == (main, "pass")


async def _posted_for(db_factory: Any, world: MatchWorld, ref: str | None, **asked: Any) -> Any:
    """The verdict a pipeline asks for, on a project without a code host."""
    submitted = await submit_verdict(
        engine_of(db_factory),
        project_id=world.project_id,
        commit_sha="c" * 40,
        ref=ref,
        resolver=no_publisher,
        **asked,
    )
    return submitted.verdict


async def _judged_again(db_factory: Any, verdict: GateVerdict) -> Reevaluation:
    return await reevaluate_head(
        engine_of(db_factory),
        project_id=verdict.project_id,
        commit_sha=verdict.commit_sha,
        status_name=verdict.status_name,
        resolver=no_publisher,
        cause="test",
    )


@pytest.mark.parametrize("pinned", [True, False])
async def test_a_verdict_is_judged_for_the_ref_it_was_asked_for(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    pinned: bool,
) -> None:
    """At first and when it is judged again, and no other verdict is."""
    first = await _scan(world, "contest-copies")
    await _confirmed(db_factory, world, first, ("*", "coincidence", None))
    main = await _scan(world, "contest-copies", hour=1)
    asked = {"scan_id": main} if pinned else {}

    verdict = await _posted_for(db_factory, world, f" {MAIN} ", **asked)
    assert (verdict.ref, verdict.target_state) == (MAIN, "success")
    assert verdict.evidence_scan_id == main
    again = await _judged_again(db_factory, verdict)
    assert (again.outcome, again.verdict_id) == ("unchanged", verdict.id)

    # Asked for again as the same ref, it stays that ref's.
    verdict = await _posted_for(db_factory, world, MAIN, **asked)
    assert (verdict.ref, verdict.target_state) == (MAIN, "success")

    not_full = (None, "main", "refs/tags/main", "refs/heads/feature")
    malformed = ("refs/heads/", "refs/heads/a b", "refs/heads/../main", "refs/heads/main\x00")
    for ref in (*not_full, *malformed, "refs/heads/" + "m" * 255, "refs/notes/main"):
        _forget_verdicts(world)
        other = await _posted_for(db_factory, world, ref, **asked)
        stored = ref if ref in not_full[2:] else None
        assert (other.ref, other.target_state) == (stored, "failure"), ref
        again = await _judged_again(db_factory, other)
        assert (again.outcome, again.verdict_id) == ("unchanged", other.id), ref


def _forget_verdicts(world: MatchWorld) -> None:
    with sync_session_scope() as session:
        session.execute(sa.delete(GateVerdict).where(GateVerdict.project_id == world.project_id))
        session.commit()


def _verdicts(world: MatchWorld) -> list[GateVerdict]:
    with sync_session_scope() as session:
        rows = session.scalars(
            sa.select(GateVerdict)
            .where(GateVerdict.project_id == world.project_id)
            .order_by(GateVerdict.created_at)
        ).all()
        session.expunge_all()
    return list(rows)


FEATURE = "refs/heads/feature"


async def _approved_on(db_factory: Any, world: MatchWorld, *refs: str) -> dict[str, uuid.UUID]:
    """The newest scan of the commit on ``main`` and on ``feature``, with the same
    decision approved on those of ``refs`` alone."""
    scans: dict[str, uuid.UUID] = {}
    for hour, ref in enumerate((MAIN, FEATURE)):
        name = ref.removeprefix("refs/heads/")
        scans[ref] = await _scan(world, "contest-copies", name, hour=hour)
        if ref in refs:
            await _confirmed(db_factory, world, scans[ref], ("*", "coincidence", None))
            scans[ref] = await _scan(world, "contest-copies", name, hour=hour + 2)
    return scans


def _head(world: MatchWorld) -> GateVerdict:
    [head] = [row for row in _verdicts(world) if row.is_head]
    return head


def _policy_mode(world: MatchWorld, mode: str) -> None:
    """How the SCA gate of the organization is enforced."""
    with sync_session_scope() as session:
        organization_id = session.scalars(
            sa.select(Team.organization_id)
            .join(Project, Project.group_id == Team.id)
            .where(Project.id == world.project_id)
        ).one()
        session.execute(
            sa.delete(SecurityCheckPolicy).where(
                SecurityCheckPolicy.organization_id == organization_id
            )
        )
        session.add(
            SecurityCheckPolicy(
                organization_id=organization_id, check_type="sca", enforcement_mode=mode
            )
        )
        session.commit()


def _requested(world: MatchWorld) -> list[Any]:
    """What the audit log has of the ref that asked, per verdict."""
    rows = _verdicts(world)
    with sync_session_scope() as session:
        said = {
            row.target_id: (row.diff or {}).get("requested_ref")
            for row in session.scalars(
                sa.select(AuditLog).where(
                    AuditLog.target_table == "gate_verdicts",
                    AuditLog.target_id.in_([str(row.id) for row in rows]),
                    AuditLog.action == "create",
                )
            )
        }
    return [said.get(str(row.id)) for row in rows]


@pytest.mark.parametrize("approved", [(MAIN, FEATURE), (FEATURE,), (MAIN,)])
@pytest.mark.parametrize("order", [(MAIN, FEATURE), (FEATURE, MAIN)])
async def test_a_commit_passes_only_when_every_ref_it_was_asked_for_does(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    approved: tuple[str, ...],
    order: tuple[str, str],
) -> None:
    """It has one status, and what was approved for one ref does not speak for another."""
    scans = await _approved_on(db_factory, world, *approved)
    first = await _posted_for(db_factory, world, order[0])
    passes = order[0] in approved
    assert (first.ref, first.target_state) == (order[0], "success" if passes else "failure")
    assert [ref for ref, _scan_id in asked_of(first)] == [order[0]]

    both = len(approved) == 2
    # Also when one of them, or the same twice, asks again.
    for ref in (order[1], order[0], order[1], order[1]):
        verdict = await _posted_for(db_factory, world, ref)
        assert verdict.target_state == ("success" if both else "failure"), ref
        # The result is of the ref that fails, or else of the one that asked.
        [of] = [ref] if both else [one for one in order if one not in approved]
        assert verdict.ref == of
        assert [one for one, _scan_id in asked_of(verdict)] == list(order)
        if both:
            assert dict(asked_of(verdict)) == scans
        again = await _judged_again(db_factory, verdict)
        assert (again.outcome, again.verdict_id) == ("unchanged", verdict.id)
    heads = [row.is_head for row in _verdicts(world)]
    assert heads == [False, False, False, False, True]
    # Which one asked is still to be seen when the result is of another.
    rows = _verdicts(world)
    assert _requested(world) == [
        asker if asker != row.ref else None
        for asker, row in zip((*order, order[0], order[1], order[1]), rows, strict=True)
    ]


@pytest.mark.parametrize("approved", [(MAIN, FEATURE), (FEATURE,), (MAIN,)])
async def test_each_ref_names_its_own_scan(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    approved: tuple[str, ...],
) -> None:
    """Also where that is not the newest of the commit."""
    scans = await _approved_on(db_factory, world, *approved)
    newest = scans[FEATURE]
    for ref in (MAIN, FEATURE, MAIN):
        verdict = await _posted_for(db_factory, world, ref, scan_id=scans[ref])
    state = "success" if len(approved) == 2 else "failure"
    assert verdict.target_state == state
    assert asked_of(verdict) == [(MAIN, scans[MAIN]), (FEATURE, newest)]


async def test_a_named_scan_does_not_choose_what_a_ref_is_judged_on(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """Neither a newer one that passes, nor an older one of the ref itself."""
    scans = await _approved_on(db_factory, world, MAIN)
    clean = await _clean_scan(world, 5)
    for named in (None, clean, scans[MAIN], scans[FEATURE]):
        verdict = await _posted_for(db_factory, world, FEATURE, scan_id=named)
        assert (verdict.target_state, asked_of(verdict)) == (
            "failure",
            [(FEATURE, scans[FEATURE])],
        )
    _forget_verdicts(world)
    for named in (None, clean):
        verdict = await _posted_for(db_factory, world, None, scan_id=named)
        assert (verdict.target_state, asked_of(verdict)) == ("success", [(None, clean)])
    # Without a ref it has to be the newest, and for a ref one of the commit.
    locked: list[str] = []

    async def nothing() -> None:
        locked.append("old")

    with pytest.raises(VerdictScanNotSelectable):
        await _posted_for(db_factory, world, None, scan_id=scans[FEATURE], after_lock=nothing)
    assert locked == []

    async def newer() -> None:
        locked.append("newest")
        await _clean_scan(world, 7)

    with pytest.raises(VerdictScanNotSelectable):
        await _posted_for(db_factory, world, None, scan_id=clean, after_lock=newer)
    assert locked == ["newest"]
    other = await asyncio.to_thread(world.scan, None, "main", hour=6)
    with sync_session_scope() as session:
        session.execute(sa.update(Scan).where(Scan.id == other).values(scanned_sha="d" * 40))
        session.commit()
    with pytest.raises(VerdictCommitMismatch):
        await _posted_for(db_factory, world, FEATURE, scan_id=other)
    with pytest.raises(VerdictScanNotFound):
        await _posted_for(db_factory, world, FEATURE, scan_id=uuid.uuid4())


async def test_a_commit_asked_for_without_a_ref_as_well(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """Nothing approved counts for that request, whenever it came."""
    await _approved_on(db_factory, world, MAIN, FEATURE)
    for order in ((None, FEATURE), (FEATURE, None), (FEATURE, "feature")):
        _forget_verdicts(world)
        for ref in order:
            await _posted_for(db_factory, world, ref)
        for ref in (FEATURE, MAIN):
            verdict = await _posted_for(db_factory, world, ref)
            assert (verdict.ref, verdict.target_state) == (None, "failure"), order
            again = await _judged_again(db_factory, verdict)
            assert (again.outcome, again.verdict_id) == ("unchanged", verdict.id)
        assert {None, FEATURE, MAIN} == {ref for ref, _scan_id in asked_of(verdict)}


async def test_a_ref_approved_later(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """The commit passes once the last of its refs does, whichever asks then."""
    await _approved_on(db_factory, world, FEATURE)
    for ref in (FEATURE, MAIN):
        verdict = await _posted_for(db_factory, world, ref)
    assert (verdict.ref, verdict.target_state) == (MAIN, "failure")
    basis = await _scan(world, "contest-copies", hour=5)
    await _confirmed(db_factory, world, basis, ("*", "coincidence", None))
    main = await _scan(world, "contest-copies", hour=6)
    # A verdict is judged again on the scans it stands on.
    assert (await _judged_again(db_factory, verdict)).outcome == "unchanged"
    verdict = await _posted_for(db_factory, world, FEATURE)
    assert (verdict.ref, verdict.target_state) == (FEATURE, "success")
    assert dict(asked_of(verdict))[MAIN] == main


@pytest.mark.parametrize("losing", [MAIN, FEATURE])
async def test_a_verdict_of_several_refs_is_judged_again_for_each(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    losing: str,
) -> None:
    """Each on its own scan, and a result that comes from another ref is stored as
    that ref's."""
    scans = await _approved_on(db_factory, world, MAIN, FEATURE)
    for ref in (MAIN, FEATURE):
        verdict = await _posted_for(db_factory, world, ref)
    assert (verdict.ref, verdict.target_state) == (FEATURE, "success")

    def allowed(ref: str, kept: bool) -> None:
        with sync_session_scope() as session:
            row = session.get(SourceMatchResult, scans[ref])
            assert row is not None
            [item, *rest] = stored[ref]["excluded"]
            entry = item if kept else {**item, "allowed": []}
            row.evidence = {**stored[ref], "excluded": [entry, *rest]}
            session.commit()

    stored = {ref: _evidence(world, scan_id) for ref, scan_id in scans.items()}
    other = FEATURE if losing == MAIN else MAIN

    async def moved_to(ref: str, state: str) -> None:
        again = await _judged_again(db_factory, verdict)
        head = _head(world)
        assert (again.outcome, again.verdict_id) == ("changed", head.id)
        assert (head.ref, head.target_state) == (ref, state)
        assert asked_of(head) == asked_of(verdict)
        assert head.evidence_scan_id == scans[ref]

    allowed(losing, False)
    await moved_to(losing, "failure")
    # Now the other fails instead: the status is the same, the verdict is not.
    allowed(other, False)
    allowed(losing, True)
    await moved_to(other, "failure")
    # The last one is approved.
    allowed(other, True)
    await moved_to(other, "success")

    # The scan of a ref whose result was not the worst counts just as much.
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.id == scans[losing]))
        session.commit()
    again = await _judged_again(db_factory, verdict)
    head = _head(world)
    assert again.outcome == "changed"
    assert (head.target_state, head.delivery_description) == (
        "failure",
        EVIDENCE_REMOVED_DESCRIPTION,
    )
    assert asked_of(head) == asked_of(verdict)


@pytest.mark.parametrize("approved", [(MAIN, FEATURE), (FEATURE,)])
async def test_a_commit_asked_for_as_two_refs_at_once(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    approved: tuple[str, ...],
) -> None:
    await _approved_on(db_factory, world, *approved)
    for refs in ((MAIN, FEATURE), (FEATURE, MAIN)):
        _forget_verdicts(world)
        await asyncio.gather(*(_posted_for(db_factory, world, ref) for ref in refs))
        first, head = _verdicts(world)
        assert first.ref in refs and not first.is_head and head.is_head
        assert {ref for ref, _scan_id in asked_of(head)} == set(refs)
        state = "success" if len(approved) == 2 else "failure"
        assert head.target_state == state


async def _clean_scan(world: MatchWorld, hour: float, ref: str = "clean") -> uuid.UUID:
    """One of the commit that nothing is held against, whoever asks."""
    return await asyncio.to_thread(world.scan, None, ref, hour=hour)


async def test_every_one_of_many_refs_is_judged_on_its_own_scan(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """Also of one that comes late, when all others pass on the commit's newest scan."""
    scans = await _approved_on(db_factory, world, MAIN)
    before = [f"refs/heads/b{at}" for at in range(8)]
    for ref in before:
        clean = await _clean_scan(world, 5, ref)
    for ref in before:
        verdict = await _posted_for(db_factory, world, ref)
        assert verdict.target_state == "success"
    for ref in (FEATURE, "refs/heads/b0", MAIN):
        verdict = await _posted_for(db_factory, world, ref)
        assert (verdict.ref, verdict.target_state) == (FEATURE, "failure")
        again = await _judged_again(db_factory, verdict)
        assert (again.outcome, again.verdict_id) == ("unchanged", verdict.id)
    assert asked_of(verdict) == [
        *((ref, clean) for ref in before),
        (FEATURE, scans[FEATURE]),
        (MAIN, scans[MAIN]),
    ]


async def test_a_commit_asked_for_as_more_refs_than_are_kept(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """It does not pass, whoever asks after that. Each of these alone would."""
    monkeypatch.setattr(gate_verdict_refs, "MAX_ASKED_REFS", 2)
    kept = ["refs/heads/b0", "refs/heads/b1"]
    for branch in (*kept, "refs/heads/b2", "refs/heads/b3"):
        clean = await _clean_scan(world, 0, branch)
    for ref in (*kept, None, *kept):
        verdict = await _posted_for(db_factory, world, ref)
        assert (verdict.target_state, asked_more(verdict)) == ("success", False)
    for ref in ("refs/heads/b2", kept[0], "refs/heads/b3", None):
        verdict = await _posted_for(db_factory, world, ref)
        assert (verdict.ref, verdict.overall, verdict.target_state) == (None, "fail", "failure")
        assert asked_of(verdict) == [(one, clean) for one in (*kept, None)]
        [sca] = [check for check in verdict.checks if check["check_type"] == "sca"]
        assert (sca["state"], sca["verdict"], sca["reason_codes"]) == (
            "violation",
            "fail",
            ["too_many_refs"],
        )
        assert "more refs" in (verdict.delivery_description or "")
        again = await _judged_again(db_factory, verdict)
        assert (again.outcome, again.verdict_id) == ("unchanged", verdict.id)
    # The one that is not listed is in the audit log.
    assert _requested(world)[-4:] == ["refs/heads/b2", kept[0], "refs/heads/b3", None]

    # A new verdict of a re-evaluation says it as well.
    _policy_mode(world, "warn")
    assert (await _judged_again(db_factory, verdict)).outcome == "changed"
    assert (_head(world).target_state, asked_more(_head(world))) == ("success", True)
    _policy_mode(world, "block")
    assert (await _judged_again(db_factory, verdict)).outcome == "changed"
    assert (_head(world).target_state, asked_more(_head(world))) == ("failure", True)

    # And so does the one that says its scan is gone.
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.id == clean))
        session.commit()
    assert (await _judged_again(db_factory, verdict)).outcome == "changed"
    assert _head(world).delivery_description == EVIDENCE_REMOVED_DESCRIPTION
    assert asked_more(_head(world))


async def test_a_ref_without_a_scan_of_the_commit_counts_once(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """For its own request and when that is judged again, not for the next one."""
    scans = await _approved_on(db_factory, world, FEATURE)
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.id == scans.pop(MAIN)))
        session.commit()
    feature = AskedEntry(FEATURE, scans[FEATURE], "success")
    await _posted_for(db_factory, world, FEATURE)
    for ref in (MAIN, "refs/heads/none", "refs/tags/feature"):
        verdict = await _posted_for(db_factory, world, ref)
        assert (verdict.ref, verdict.target_state) == (ref, "failure")
        assert asked_entries(verdict) == [
            feature,
            AskedEntry(ref, scans[FEATURE], "failure", kept=False),
        ]
        again = await _judged_again(db_factory, verdict)
        assert (again.outcome, again.verdict_id) == ("unchanged", verdict.id)
    verdict = await _posted_for(db_factory, world, FEATURE)
    assert (verdict.target_state, asked_entries(verdict)) == ("success", [feature])

    # One that is scanned after it asked is kept, whoever asks next.
    await _posted_for(db_factory, world, MAIN)
    main = await _scan(world, "contest-copies", hour=5)
    verdict = await _posted_for(db_factory, world, FEATURE)
    assert (verdict.ref, verdict.target_state) == (MAIN, "failure")
    assert asked_entries(verdict) == [feature, AskedEntry(MAIN, main, "failure")]


@pytest.mark.parametrize(
    ("ref", "metadata", "state"),
    [
        # Another commit, a scan that did not succeed, and the default branch's code
        # in place of a ref that was gone.
        ("refs/heads/b", {}, {"scanned_sha": "d" * 40}),
        ("refs/heads/b", {}, {"status": "failed"}),
        ("refs/heads/b", {"ref_fallback": "b"}, {}),
        # A branch and a tag of one name.
        ("refs/tags/b", {}, {}),
    ],
)
async def test_what_is_no_scan_of_the_ref(
    db_factory: Any, world: MatchWorld, ref: str, metadata: dict[str, Any], state: dict[str, Any]
) -> None:
    async def kept(asked: str) -> bool:
        _forget_verdicts(world)
        [entry] = asked_entries(await _posted_for(db_factory, world, asked))
        assert entry.ref == asked
        return entry.kept

    scan_id = await asyncio.to_thread(world.scan, None, "refs/heads/b", **metadata)
    with sync_session_scope() as session:
        values = {"scanned_sha": "c" * 40, **state}
        session.execute(sa.update(Scan).where(Scan.id == scan_id).values(**values))
        session.commit()
    assert not await kept(ref)
    await asyncio.to_thread(world.scan, None, ref, hour=1)
    assert await kept(ref)


async def _deleted(db_factory: Any, world: MatchWorld, ref: str, hour: float) -> None:
    async with db_factory() as session:
        project = await session.get(Project, world.project_id)
        at = world.start + timedelta(hours=hour)
        await end_bundles_of_deleted_ref(session, project, ref, at=at)
        await session.commit()


def _audited(verdict_id: uuid.UUID | None) -> dict[str, Any]:
    """What the audit log has of a verdict. One with nothing more to tell than its
    columns has a row only where the application's listeners are."""
    with sync_session_scope() as session:
        return dict(
            session.scalars(
                sa.select(AuditLog.diff).where(
                    AuditLog.target_table == "gate_verdicts",
                    AuditLog.target_id == str(verdict_id),
                    AuditLog.action == "create",
                )
            ).one_or_none()
            or {}
        )


@pytest.mark.parametrize("by", ["request", "re-evaluation"])
async def test_a_deleted_ref_is_left_out_of_the_next_verdict(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    by: str,
) -> None:
    scans = await _approved_on(db_factory, world, MAIN)
    for ref in (FEATURE, MAIN):
        verdict = await _posted_for(db_factory, world, ref)
    assert (verdict.ref, verdict.target_state) == (FEATURE, "failure")
    async with db_factory() as session:
        for ref, found in ((FEATURE, True), ("refs/tags/feature", False), ("feature", False)):
            assert await listed_with_others(session, world.project_id, ref) is found

    async def judged() -> GateVerdict:
        if by == "request":
            await _posted_for(db_factory, world, MAIN)
        else:
            await _judged_again(db_factory, verdict)
        return _head(world)

    # A tag of the name, and the branch before it was made again and scanned.
    await _deleted(db_factory, world, "refs/tags/feature", 8)
    await _deleted(db_factory, world, FEATURE, 0.5)
    head = await judged()
    assert (head.ref, head.target_state) == (FEATURE, "failure")
    assert "deleted_refs" not in _audited(head.id)

    await _deleted(db_factory, world, FEATURE, 10)
    head = await judged()
    assert (head.ref, head.target_state) == (MAIN, "success")
    assert asked_entries(head) == [AskedEntry(MAIN, scans[MAIN], "success")]
    assert _audited(head.id)["deleted_refs"] == [FEATURE]
    async with db_factory() as session:
        assert not await listed_with_others(session, world.project_id, MAIN)

    # Its pipeline can still ask, for itself.
    verdict = await _posted_for(db_factory, world, FEATURE)
    assert verdict.target_state == "failure"
    assert [one.kept for one in asked_entries(verdict)] == [True, False]
    assert "deleted_refs" not in _audited(verdict.id)
    # Made again and scanned, it is one of the commit's refs.
    await _scan(world, "contest-copies", "feature", hour=11)
    verdict = await _posted_for(db_factory, world, FEATURE)
    assert [one.kept for one in asked_entries(verdict)] == [True, True]


@pytest.mark.parametrize("asked_at_stored", [True, False])
@pytest.mark.parametrize("scanned", [True, False])
async def test_a_deletion_from_before_the_ref_asked(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    scanned: bool,
    asked_at_stored: bool,
) -> None:
    """Somebody made the ref again since. Without a scan of its own, or when that was
    removed later, it still counts."""
    scans = await _approved_on(db_factory, world, MAIN)
    await _deleted(db_factory, world, FEATURE, 1.5)
    with sync_session_scope() as session:
        # What is left of it is of another commit.
        session.execute(
            sa.update(Scan).where(Scan.id == scans[FEATURE]).values(scanned_sha="d" * 40)
        )
        session.commit()
    await _posted_for(db_factory, world, MAIN)
    if scanned:
        # Nobody matched it, so the commit is judged on that of the other ref.
        own = await _clean_scan(world, 1.7, FEATURE)
    verdict = await _posted_for(db_factory, world, FEATURE)
    if scanned:
        with sync_session_scope() as session:
            session.execute(sa.delete(Scan).where(Scan.id == own))
            session.commit()
    if not asked_at_stored:
        listed = [{k: v for k, v in one.items() if k != "asked_at"} for one in verdict.asked_refs]
        with sync_session_scope() as session:
            session.execute(
                sa.update(GateVerdict)
                .where(GateVerdict.id == verdict.id)
                .values(asked_refs=listed)
            )
            session.commit()
    assert [(one.ref, one.kept) for one in asked_entries(verdict)] == [
        (MAIN, True),
        (FEATURE, scanned),
    ]
    again = await _judged_again(db_factory, verdict)
    assert (again.outcome, again.verdict_id) == ("unchanged", verdict.id)
    assert (verdict.ref, verdict.target_state) == (FEATURE, "failure")
    # One from after it is another matter.
    await _deleted(db_factory, world, FEATURE, 10)
    await _judged_again(db_factory, verdict)
    head = _head(world)
    assert (head.ref, head.target_state) == (MAIN, "success")
    assert _audited(head.id)["deleted_refs"] == [FEATURE]


@pytest.mark.parametrize("with_states", [True, False])
async def test_a_deleted_ref_that_changed_no_result_is_left_out_as_well(
    db_factory: Any, world: MatchWorld, with_states: bool
) -> None:
    """Also of a verdict stored before it had the result of each ref."""
    for ref in (MAIN, FEATURE):
        await _clean_scan(world, 0, ref)
        verdict = await _posted_for(db_factory, world, ref)
    if not with_states:
        listed = [{key: one[key] for key in ("ref", "scan_id")} for one in verdict.asked_refs]
        with sync_session_scope() as session:
            session.execute(
                sa.update(GateVerdict)
                .where(GateVerdict.id == verdict.id)
                .values(asked_refs=listed)
            )
            session.commit()
    await _deleted(db_factory, world, MAIN, 10)
    again = await _judged_again(db_factory, verdict)
    assert (again.outcome, again.reason) == ("changed", "details_only")
    head = _head(world)
    assert [one.ref for one in asked_entries(head)] == [FEATURE]
    assert _audited(head.id)["deleted_refs"] == [MAIN]
    # The last one stays: there is nothing else to judge.
    await _deleted(db_factory, world, FEATURE, 10)
    again = await _judged_again(db_factory, head)
    assert (again.outcome, again.verdict_id) == ("unchanged", head.id)


async def test_the_result_of_each_ref_is_stored(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """Also when a re-evaluation changes that of one that is not the worst."""
    scans = await _approved_on(db_factory, world, FEATURE)
    for ref in (MAIN, FEATURE):
        verdict = await _posted_for(db_factory, world, ref)
    first = [
        AskedEntry(MAIN, scans[MAIN], "failure"),
        AskedEntry(FEATURE, scans[FEATURE], "success"),
    ]
    assert asked_entries(verdict) == first
    with sync_session_scope() as session:
        row = session.get(SourceMatchResult, scans[FEATURE])
        assert row is not None and row.evidence is not None
        [item, *rest] = row.evidence["excluded"]
        row.evidence = {**row.evidence, "excluded": [{**item, "allowed": []}, *rest]}
        session.commit()
    again = await _judged_again(db_factory, verdict)
    assert (again.outcome, again.reason) == ("changed", "details_only")
    head = _head(world)
    assert (head.ref, head.target_state) == (MAIN, "failure")
    assert asked_entries(head) == [first[0], replace(first[1], state="failure")]
    again = await _judged_again(db_factory, head)
    assert (again.outcome, again.verdict_id) == ("unchanged", head.id)


async def test_a_ref_whose_scan_was_deleted_fails(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """Its pass cannot be checked any more, and its stored result says so."""
    scans = await _approved_on(db_factory, world, FEATURE)
    verdict = await _posted_for(db_factory, world, FEATURE)
    assert [one.state for one in asked_entries(verdict)] == ["success"]
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.id == scans[FEATURE]))
        session.commit()
    await _judged_again(db_factory, verdict)
    head = _head(world)
    assert (head.id != verdict.id, head.target_state) == (True, "failure")
    assert [one.state for one in asked_entries(head)] == ["failure"]


async def test_a_cleared_list_of_refs(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The commit passes nothing by it that it would not without an approval."""
    monkeypatch.setattr(gate_verdict_refs, "MAX_ASKED_REFS", 1)
    scans = await _approved_on(db_factory, world, FEATURE)
    for ref in (MAIN, FEATURE):
        verdict = await _posted_for(db_factory, world, ref)
    assert asked_more(verdict)

    async def clear(verdict_id: uuid.UUID) -> GateVerdict:
        await _posted_for(db_factory, world, None, clear_refs_of=verdict_id)
        return _head(world)

    head = await clear(verdict.id)
    newest = scans[FEATURE]
    assert (head.ref, head.target_state, asked_more(head)) == (None, "failure", False)
    assert asked_entries(head) == [AskedEntry(None, newest, "failure", kept=False)]
    audited = _audited(head.id)
    assert audited["cleared_refs"] == [MAIN, None]
    assert audited["cleared_more_refs"] is True
    assert audited["previous_verdict_id"] == str(verdict.id)
    # Of the verdict in force alone.
    for other in (verdict.id, uuid.uuid4()):
        with pytest.raises(VerdictSuperseded):
            await clear(other)
    assert _head(world).id == head.id
    # The next request starts a new list.
    verdict = await _posted_for(db_factory, world, FEATURE)
    assert (verdict.target_state, asked_entries(verdict)) == (
        "success",
        [AskedEntry(FEATURE, newest, "success")],
    )


async def test_a_verdict_stored_before_the_refs_were(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """It was judged for its own ref alone."""
    scans = await _approved_on(db_factory, world, MAIN, FEATURE)
    for ref, state in ((MAIN, "success"), (None, "failure")):
        _forget_verdicts(world)
        verdict = await _posted_for(db_factory, world, ref)
        with sync_session_scope() as session:
            session.execute(
                sa.update(GateVerdict)
                .where(GateVerdict.id == verdict.id)
                .values(asked_refs=sa.null())
            )
            session.commit()
        old = _head(world)
        assert old.asked_refs is None
        assert asked_of(old) == [(ref, verdict.evidence_scan_id)]
        assert (await _judged_again(db_factory, old)).outcome == "unchanged"
        verdict = await _posted_for(db_factory, world, FEATURE)
        assert verdict.target_state == state
        assert asked_of(verdict)[1] == (FEATURE, scans[FEATURE])


async def test_the_scan_a_commit_is_judged_on(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    async def judged(ref: str | None) -> tuple[uuid.UUID | None, str]:
        _forget_verdicts(world)
        verdict = await _posted_for(db_factory, world, ref)
        return verdict.evidence_scan_id, verdict.target_state

    old = await asyncio.to_thread(world.scan, None, "old")
    first = await _scan(world, "contest-copies", "feature", hour=1)
    # Nothing is approved: the newest, whoever asks.
    asked = (None, MAIN, FEATURE, "refs/heads/old", "refs/tags/feature")
    for ref in asked:
        assert await judged(ref) == (first, "failure"), ref

    await _confirmed(db_factory, world, first, ("*", "coincidence", None))
    feature = await _scan(world, "contest-copies", "feature", hour=2)
    main = await _scan(world, "contest-copies", hour=3)
    # The one of the ref, where something is approved and that ref asks.
    assert await judged(FEATURE) == (feature, "success")
    assert await judged(MAIN) == (main, "failure")
    # Without a ref the newest; so too for a ref whose own scan has no confirmed match.
    assert await judged(None) == (main, "failure")
    assert await judged("refs/heads/old") == (main, "failure")
    assert old != main
    # Not an earlier one of the ref either, once its newest has none.
    outage = await asyncio.to_thread(world.scan, unverified(), "feature", hour=4)
    newest = await _scan(world, "contest-copies", hour=5)
    assert await judged(FEATURE) == (newest, "failure")
    assert outage != newest


@pytest.mark.parametrize(
    ("tag", "request_ref"),
    [("refs/tags/pr-12", "refs/pull/12/merge"), ("refs/tags/mr-7", "refs/merge-requests/7/head")],
)
@pytest.mark.parametrize("approved", ["tag", "request"])
async def test_a_tag_called_like_a_change_request(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    tag: str,
    request_ref: str,
    approved: str,
) -> None:
    """What was approved for one is not approved for the other."""
    own, other = (tag, request_ref) if approved == "tag" else (request_ref, tag)
    first = await _scan(world, "contest-copies", own)
    await _confirmed(db_factory, world, first, ("*", "coincidence", None))
    scan_id = await _scan(world, "contest-copies", own, hour=1)

    async def judged(ref: str, commit: str | None) -> str:
        async with db_factory() as session:
            result = await gate_checks.evaluate_checks(
                session,
                world.project_id,
                commit_sha=commit,
                ref=normalize_ref(ref),
                origin=origin_named(ref),
            )
        [sca] = [check for check in result.checks if check.check_type == "sca"]
        assert sca.scan_id == scan_id
        return sca.state

    for commit in ("c" * 40, None):
        assert await judged(own, commit) == "pass"
        assert await judged(other, commit) == "violation"
    assert (await _posted_for(db_factory, world, own)).target_state == "success"
    _forget_verdicts(world)
    assert (await _posted_for(db_factory, world, other)).target_state == "failure"


async def test_a_verdict_judged_again_keeps_its_ref(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """Also in the verdict that takes its place, and once its scan is gone."""
    first = await _scan(world, "contest-copies")
    await _confirmed(db_factory, world, first, ("*", "coincidence", None))
    main = await _scan(world, "contest-copies", hour=1)
    verdict = await _posted_for(db_factory, world, MAIN)

    def written(evidence: dict[str, Any]) -> None:
        with sync_session_scope() as session:
            session.execute(
                sa.update(SourceMatchResult)
                .where(SourceMatchResult.scan_id == main)
                .values(evidence=evidence)
            )
            session.commit()

    async def replaced(by: str) -> GateVerdict:
        again = await _judged_again(db_factory, verdict)
        assert again.outcome == "changed"
        with sync_session_scope() as session:
            head = session.get(GateVerdict, again.verdict_id)
            assert head is not None
            session.expunge(head)
        assert (head.ref, head.target_state) == (MAIN, by)
        assert asked_of(head) == [(MAIN, main)]
        return head

    approved = _evidence(world, main)
    [item, *_rest] = approved["excluded"]
    written({**approved, "excluded": [{**item, "allowed": []}, *_rest]})
    await replaced("failure")
    written(approved)
    await replaced("success")
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.id == main))
        session.commit()
    await replaced("failure")


async def test_the_comment_reads_the_gates_for_the_ref_of_the_verdict(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = await _scan(world, "contest-copies")
    await _confirmed(db_factory, world, first, ("*", "coincidence", None))
    await _scan(world, "contest-copies", hour=1)
    states: list[str] = []

    async def read(*args: Any, **asked: Any) -> Any:
        result = await gate_checks.evaluate_checks_in_snapshot(*args, **asked)
        states.extend(check.state for check in result.checks if check.check_type == "sca")
        return result

    monkeypatch.setattr(policy_gate, "evaluate_checks_in_snapshot", read)

    async def named() -> Any:
        async with db_factory() as session:
            return await policy_gate._commit_status_note(session, world.project_id, "c" * 40)

    for ref, posted in ((MAIN, "success"), ("main", "failure"), (None, "failure")):
        _forget_verdicts(world)
        await _posted_for(db_factory, world, ref)
        note = await named()
        assert note is not None and note.target_state == posted
    assert states == ["pass", "violation", "violation"]


async def test_the_comment_names_what_the_verdict_stands_on(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """Not what a later scan of the commit found."""
    clean = await asyncio.to_thread(world.scan, None, "main")
    verdict = await _posted_for(db_factory, world, MAIN)
    assert (verdict.evidence_scan_id, verdict.target_state) == (clean, "success")

    async def named() -> tuple[str, int]:
        async with db_factory() as session:
            note = await policy_gate._commit_status_note(session, world.project_id, "c" * 40)
        assert note is not None
        return note.target_state, len(note.violations) + note.remaining

    later = await asyncio.to_thread(world.scan, verified(), "main", hour=1)
    world.critical_cve(later, OPENSSL)
    assert await named() == ("success", 0)
    blocked = await _posted_for(db_factory, world, MAIN)
    assert (blocked.evidence_scan_id, blocked.target_state) == (later, "failure")
    state, found = await named()
    assert state == "failure" and found > 0
    # Its scan is gone, and another of the commit has something of its own.
    another = await asyncio.to_thread(world.scan, verified(OPENSSL), "main", hour=2)
    world.critical_cve(another, OPENSSL)
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.id == later))
        session.commit()
    assert await named() == ("failure", 0)


async def test_a_commit_scanned_before_it_was_matched(
    db_factory: Any, world: MatchWorld, recorded: Engine, registered: None  # noqa: F811
) -> None:
    """An older scan that knows of no match does not speak for the commit."""
    basis = await _scan(world, "contest")
    # The licence of the third stays.
    entries: list[Entry] = [
        ("src/shared/y.c", "ours", None),
        ("src/shared/z.c", "coincidence", None),
    ]
    await _confirmed(db_factory, world, basis, *entries)
    cve = (OPENSSL, f"CVE-2099-{uuid.uuid4().int % 10**9}")
    clean = await _scan(world, "matched", hour=1, cve=cve, severity="LOW", alone=True)
    # As it was before: without the match, and nothing against it.
    with sync_session_scope() as session:
        session.execute(sa.update(Scan).where(Scan.id == basis).values(scanned_sha="d" * 40))
        session.execute(
            sa.delete(SourceMatchResult).where(SourceMatchResult.scan_id == clean)
        )
        session.execute(sa.delete(LicenseFinding).where(LicenseFinding.scan_id == clean))
        session.commit()

    async def judged(ref: str | None) -> tuple[uuid.UUID | None, str]:
        async with db_factory() as session:
            result = await gate_checks.evaluate_checks(
                session,
                world.project_id,
                commit_sha="c" * 40,
                ref=normalize_ref(ref),
                origin=origin_named(ref),
            )
        [sca] = [check for check in result.checks if check.check_type == "sca"]
        return sca.scan_id, sca.state

    assert await judged(None) == (clean, "pass")
    newest = await _scan(world, "contest", hour=2)
    assert (await _gate(db_factory, world, newest)).forbidden_license_count == 1
    for ref in (None, "main", MAIN, "refs/tags/main", "refs/heads/feature"):
        assert await judged(ref) == (newest, "violation")
