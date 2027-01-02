# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a review changes for the controls, read from a stored scan and compared
with what the gate says about it."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    ComponentApproval,
    ComponentVersion,
    KevSyncState,
    License,
    LicenseFinding,
    Project,
    Vulnerability,
    VulnerabilityFinding,
)
from models.source_match import SourceMatchResult
from services.component_approval_service import _group_license_sets, _license_set_select
from services.policy_gate import evaluate_gate
from services.source_match_effect import Effect, compare, hits_of, load
from services.source_match_premises import Changes
from tasks import source_match_compute as task
from tasks.source_match_rebuild import entries_of, libraries_with, read_files
from tests._db_required import migrate_to_head
from tests._source_match_settings import one_registration  # noqa: F401
from tests._source_match_world import MatchWorld, remove_worlds
from tests._verdicts import give_verdict_sync
from tests.integration.test_source_match_decisions import _scan

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]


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


def _lists(world: MatchWorld, scan_id: uuid.UUID, *gone: str) -> tuple[list[Any], list[Any]]:
    review = world.review(scan_id)
    assert review is not None
    folder = world.folder / uuid.uuid4().hex
    before = task.copy_files(review, folder)
    files = read_files(folder, before)
    return tuple(  # type: ignore[return-value]
        entries_of(files, libraries_with(files, Changes(gone=frozenset(names))), ())
        for names in ((), gone)
    )


async def _compare(
    db_factory: Any, world: MatchWorld, scan_id: uuid.UUID, *gone: str
) -> Effect:
    before, after = _lists(world, scan_id, *gone)
    async with db_factory() as session:
        return await compare(
            session,
            project_id=world.project_id,
            scan_id=scan_id,
            before=before,
            base=before,
            after=after,
            now=datetime.now(UTC),
        )


def _purls(world: MatchWorld, scan_id: uuid.UUID) -> dict[str, str]:
    return {x["name"]: x["purl"] for x in _lists(world, scan_id)[0]}


async def test_the_hits_are_what_the_gate_counts(db_factory: Any, world: MatchWorld) -> None:
    scan_id = _scan(world, "matched")
    purls = _purls(world, scan_id)
    cves = {world.critical_cve(scan_id, purls[name]) for name in ("openssl", "named")}
    before, _ = _lists(world, scan_id)
    async with db_factory() as session:
        facts = await load(
            session,
            project_id=world.project_id,
            scan_id=scan_id,
            lists=[before],
            now=datetime.now(UTC),
        )
        gate = await evaluate_gate(session, world.project_id, scan_id=scan_id)
    hits = hits_of(before, before, facts)
    assert {h.value for h in hits if h.rule == "critical_cve"} == cves
    assert gate.critical_cve_count == 2
    licences = [h for h in hits if h.rule == "forbidden_license"]
    # The gate counts components, and one here has two such licences.
    assert len({h.purl for h in licences}) == gate.forbidden_license_count == 4
    assert len(licences) == 5


async def test_a_library_that_goes_takes_its_licences_and_cves(
    db_factory: Any, world: MatchWorld
) -> None:
    scan_id = _scan(world, "matched")
    purls = _purls(world, scan_id)
    cve = world.critical_cve(scan_id, purls["onegpl"])
    kept = world.critical_cve(scan_id, purls["twogpl"])
    effect = await _compare(db_factory, world, scan_id, "onegpl")
    assert effect.newly_blocking == []
    rules = {(x["rule"], x["purl"]) for x in effect.allowed}
    assert ("forbidden_license", purls["onegpl"]) in rules
    assert ("critical_cve", purls["onegpl"]) in rules
    assert cve in {x["value"] for x in effect.allowed}
    assert kept not in {x["value"] for x in effect.allowed}
    assert {x["purl"] for x in effect.allowed} == {purls["onegpl"]}


async def test_one_of_two_libraries_with_one_address(
    db_factory: Any, world: MatchWorld
) -> None:
    """The address stays with the other, and so does its CVE."""
    scan_id = _scan(world, "same-purl")
    [entry] = _lists(world, scan_id)[0]
    world.critical_cve(scan_id, entry["purl"])
    for name in ("onename", "othername"):
        _, [left] = _lists(world, scan_id, name)
        assert left["purl"].split("@")[0] == entry["purl"].split("@")[0]
        effect = await _compare(db_factory, world, scan_id, name)
        same = left["purl"] == entry["purl"]
        assert ("critical_cve" in {x["rule"] for x in effect.allowed}) is not same
        gone = set(entry["licenses"]) - set(left["licenses"])
        assert gone
        assert {
            x["value"] for x in effect.allowed if x["rule"] == "forbidden_license"
        } <= set(entry["licenses"])
    effect = await _compare(db_factory, world, scan_id, "onename", "othername")
    assert "critical_cve" in {x["rule"] for x in effect.allowed}


def _finding(scan_id: uuid.UUID, purl: str, **more: Any) -> str:
    cve = f"CVE-2099-{uuid.uuid4().int % 10**9}"
    status = more.pop("status", None)
    with sync_session_scope() as session:
        version = session.scalars(
            select(ComponentVersion.id).where(ComponentVersion.purl_with_version == purl)
        ).one()
        vulnerability = Vulnerability(
            external_id=cve, source="NVD", **{"severity": "low", **more}
        )
        session.add(vulnerability)
        session.flush()
        finding = VulnerabilityFinding(
            scan_id=scan_id, component_version_id=version, vulnerability_id=vulnerability.id
        )
        session.add(finding)
        session.commit()
        if status is not None:
            give_verdict_sync(session, finding, status=status)
    return cve


def _database_now(session: Session) -> datetime:
    """A value, not ``now()``: the audit listener records what a row is given."""
    now = session.scalar(select(sa.func.now()))
    assert now is not None
    return now


def _add_license(
    session: Session, scan_id: uuid.UUID, version_id: uuid.UUID, spdx_id: str, category: str
) -> None:
    licence = session.scalars(select(License).where(License.spdx_id == spdx_id)).first()
    if licence is None:
        licence = License(spdx_id=spdx_id, name=spdx_id, category=category)
        session.add(licence)
        session.flush()
    assert licence.category == category
    session.add(
        LicenseFinding(
            scan_id=scan_id,
            component_version_id=version_id,
            license_id=licence.id,
            kind="concluded",
            raw_data={},
        )
    )
    session.flush()


def _license(scan_id: uuid.UUID, purl: str, spdx_id: str, category: str) -> None:
    with sync_session_scope() as session:
        version = session.scalars(
            select(ComponentVersion.id).where(ComponentVersion.purl_with_version == purl)
        ).one()
        _add_license(session, scan_id, version, spdx_id, category)
        session.commit()


async def test_what_the_policy_of_the_project_adds(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EPSS, KEV and the severity of the per-gate check, read as the gate reads them."""
    monkeypatch.setenv("GATE_KEV_ENABLED", "true")
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    scan_id = _scan(world, "matched")
    purl = _purls(world, scan_id)["openssl"]
    epss = _finding(scan_id, purl, epss_score=0.7)
    kev = _finding(scan_id, purl, kev=True)
    critical = _finding(scan_id, purl, severity="critical")
    closed = _finding(scan_id, purl, severity="critical", status="not_affected")
    _finding(scan_id, purl)
    async with db_factory() as session:
        gate = await evaluate_gate(session, world.project_id, scan_id=scan_id)
    effect = await _compare(db_factory, world, scan_id, "openssl")
    found = {(x["rule"], x["value"]) for x in effect.allowed}
    assert {
        ("epss", epss),
        ("kev", kev),
        ("critical_cve", critical),
        ("check_cve", critical),
    } <= found
    assert closed not in {value for _, value in found}
    assert (gate.epss_gate_count, gate.kev_gate_count, gate.critical_cve_count) == (1, 1, 1)
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "false")
    effect = await _compare(db_factory, world, scan_id, "openssl")
    assert "check_cve" not in {x["rule"] for x in effect.allowed}


async def test_what_the_lists_say_takes_the_place_of_what_the_scan_found(
    db_factory: Any, world: MatchWorld
) -> None:
    """An exception that is in force now holds for it too, and so does what the scan
    found out about a CVE that both have."""
    scan_id = _scan(world, "matched")
    purl = _purls(world, scan_id)["openssl"]
    both, before_only = (_finding(scan_id, purl, severity="critical") for _ in range(2))
    closed = _finding(scan_id, purl, severity="critical", status="not_affected")
    other = _finding(scan_id, _purls(world, scan_id)["named"])
    with sync_session_scope() as session:
        session.execute(
            sa.update(VulnerabilityFinding)
            .where(
                VulnerabilityFinding.scan_id == scan_id,
                VulnerabilityFinding.vulnerability_id
                == select(Vulnerability.id)
                .where(Vulnerability.external_id == both)
                .scalar_subquery(),
            )
            .values(reachable=False)
        )
        session.commit()
    before, _ = _lists(world, scan_id)
    said = [[both, "critical"], [closed, "critical"], ["CVE-2099-1", "high"]]
    listed = [{**x, "cves": said} if x["purl"] == purl else x for x in before]
    async with db_factory() as session:
        facts = await load(
            session,
            project_id=world.project_id,
            scan_id=scan_id,
            lists=[listed],
            now=datetime.now(UTC),
        )
    assert {(f.cve, f.reachable) for f in facts.of_lists} == {
        (both, False),
        ("CVE-2099-1", None),
    }
    assert {f.cve for f in facts.replaced} == {before_only}
    mine = {both, before_only, closed, other}
    assert {f.cve for f in facts.findings} & mine == {other}
    assert {f.cve for f in facts.stored} & mine == {both, before_only, other}


async def test_what_the_scan_has_only_by_decisions_is_not_what_it_had(
    db_factory: Any, world: MatchWorld
) -> None:
    scan_id = _scan(world, "matched")
    purls = _purls(world, scan_id)
    mine = {name: _finding(scan_id, purls[name]) for name in ("openssl", "named")}
    with sync_session_scope() as session:
        result = session.get_one(SourceMatchResult, scan_id)
        result.evidence = {**(result.evidence or {}), "new_purls": [purls["openssl"]]}
        session.commit()
    before, _ = _lists(world, scan_id, "openssl")
    async with db_factory() as session:
        facts = await load(
            session,
            project_id=world.project_id,
            scan_id=scan_id,
            lists=[before],
            now=datetime.now(UTC),
        )
    for rows in (facts.findings, facts.stored):
        assert {f.cve for f in rows} & set(mine.values()) == {mine["named"]}


@pytest.mark.parametrize("synced", [None, "before", "after"])
async def test_a_cve_counts_as_checked_for_kev_after_a_sync(
    db_factory: Any, world: MatchWorld, synced: str | None
) -> None:
    scan_id = _scan(world, "matched")
    purl = _purls(world, scan_id)["openssl"]
    cve = _finding(scan_id, purl)
    with sync_session_scope() as session:
        kept = [
            {c.key: getattr(row, c.key) for c in sa.inspect(KevSyncState).columns}
            for row in session.scalars(select(KevSyncState))
        ]
        session.execute(sa.delete(KevSyncState))
        if synced is not None:
            hour = timedelta(hours=-1 if synced == "before" else 1)
            session.add(KevSyncState(last_synced_at=_database_now(session) + hour))
        session.commit()
    try:
        before, _ = _lists(world, scan_id)
        async with db_factory() as session:
            facts = await load(
                session,
                project_id=world.project_id,
                scan_id=scan_id,
                lists=[before],
                now=datetime.now(UTC),
            )
        assert {f.cve: f.kev_known for f in facts.findings}[cve] is (synced == "after")
    finally:
        with sync_session_scope() as session:
            session.execute(sa.delete(KevSyncState))
            session.add_all([KevSyncState(**row) for row in kept])
            session.commit()


@pytest.mark.parametrize("answered", [None, "for these", "for others", "taken back"])
async def test_a_conditional_licence_says_if_somebody_has_answered(
    db_factory: Any, world: MatchWorld, answered: str | None
) -> None:
    scan_id = _scan(world, "matched")
    purl = _purls(world, scan_id)["openssl"]
    with sync_session_scope() as session:
        version = session.scalars(
            select(ComponentVersion).where(ComponentVersion.purl_with_version == purl)
        ).one()
        _add_license(session, scan_id, version.id, "MPL-2.0", "conditional")
        rows = session.execute(_license_set_select(scan_id, [version.component_id])).tuples()
        # What the queue would record with an answer.
        [licences] = _group_license_sets([version.component_id], rows).values()
        assert "MPL-2.0" in licences
        if answered is not None:
            project = session.get(Project, world.project_id)
            assert project is not None
            session.add(
                ComponentApproval(
                    component_id=version.component_id,
                    project_id=project.id,
                    team_id=project.team_id,
                    status="pending" if answered == "taken back" else "approved",
                    decided_at=None if answered == "taken back" else _database_now(session),
                    decided_license_ids=["MIT"] if answered == "for others" else licences,
                )
            )
        session.commit()
    # The list has the licence too, as it would if the match had named it.
    before, after = _lists(world, scan_id, "openssl")
    for entry in before:
        if entry["purl"] == purl:
            entry["licenses"] = licences
    async with db_factory() as session:
        effect = await compare(
            session,
            project_id=world.project_id,
            scan_id=scan_id,
            before=before,
            base=before,
            after=after,
            now=datetime.now(UTC),
        )
    assert [x for x in effect.allowed if x["rule"] == "component_approval"] == [
        {
            "rule": "component_approval",
            "purl": purl.rpartition("@")[0],
            "value": licences,
            "decided": answered == "for these",
        }
    ]


async def test_only_the_scan_itself_is_read(db_factory: Any, world: MatchWorld) -> None:
    """Not a later scan of the same components, which are shared."""
    scan_id = _scan(world, "matched")
    purl = _purls(world, scan_id)["openssl"]
    other = _scan(world, "matched", hour=1)
    cve = _finding(other, purl, severity="critical")
    _license(other, purl, "AGPL-3.0-only", "forbidden")
    effect = await _compare(db_factory, world, scan_id, "openssl")
    assert not {cve, "AGPL-3.0-only"} & {x["value"] for x in effect.allowed}
    # Of the later one both count.
    effect = await _compare(db_factory, world, other, "openssl")
    assert {cve, "AGPL-3.0-only"} <= {x["value"] for x in effect.allowed}


@pytest.mark.parametrize("state", ["open", "closed", "malicious"])
async def test_evidence_that_is_only_carried_on(
    db_factory: Any, world: MatchWorld, state: str
) -> None:
    """Judged as the gate judges it: a CVE a person closed does not count."""
    earlier = _scan(world, "matched")
    scan_id = _scan(world, "matched", hour=1)
    purl = _purls(world, scan_id)["openssl"]
    # Found where it was last counted, and not in this scan.
    cve = _finding(
        earlier, purl, severity="critical", status="not_affected" if state == "closed" else None
    )
    item = {
        "purl": purl,
        "name": "openssl",
        "licenses": [],
        "also": [],
        "critical_cves": [cve],
        "carried": {"why": "name_declared"},
    }
    if state == "malicious":
        with sync_session_scope() as session:
            session.execute(
                sa.update(ComponentVersion)
                .where(ComponentVersion.purl_with_version == purl)
                .values(malicious_state="flagged")
            )
            session.commit()
    try:
        # The component itself has gone in both lists, so all is of the evidence.
        _, without = _lists(world, scan_id, "openssl")
        async with db_factory() as session:
            effect = await compare(
                session,
                project_id=world.project_id,
                scan_id=scan_id,
                before=[*without, item],
                base=[*without, item],
                after=without,
                now=datetime.now(UTC),
            )
        rules = {x["rule"] for x in effect.allowed if x["purl"] == purl}
        assert ("critical_cve" in rules) == (state != "closed")
        assert ("malicious" in rules) == (state == "malicious")
    finally:
        with sync_session_scope() as session:
            session.execute(
                sa.update(ComponentVersion)
                .where(ComponentVersion.purl_with_version == purl)
                .values(malicious_state=None)
            )
            session.commit()

