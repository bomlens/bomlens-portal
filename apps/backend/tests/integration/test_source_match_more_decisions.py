# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Decisions that say what a library is, from the request to the scans that follow:
it is there (``add``), it is there in another version (``version``), and which of
several a file came from (``origin``).

The engine's answers are recorded ones, as in ``test_source_match_preview``. Trivy
knows what a test tells it."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.orm import Session
from structlog.testing import capture_logs

from core.db import sync_session_scope
from integrations.bomlens.engine import BomLensEngineError
from integrations.trivy import TrivyFailed
from models import LicensePolicy, Project, ScanComponent, Team
from models.source_match import SourceMatchDecision, SourceMatchResult
from services import source_match_queue, source_match_view
from services.eol import eol_catalog
from services.malicious import malicious_catalog
from services.source_match_access import SourceMatchInvalid
from services.source_match_decisions import DecisionInput, decision_document, decisions_tag
from tasks import source_match_apply, source_match_trivy
from tests._db_required import migrate_to_head
from tests._source_match_settings import one_registration  # noqa: F401
from tests._source_match_trivy import Trivy
from tests._source_match_world import MatchWorld, remove_worlds, unverified
from tests.integration.test_source_match_apply import (
    OPENSSL,
    _confirmed,
    _evidence,
    _excluded_names,
    _files,
    _gate,
    _organization,
    _purls,
    _raise,
    _scan,
    _stored,
)
from tests.integration.test_source_match_decisions import (
    _items,
    _person,
    _register,
    _review,
    _rows,
    _save,
)
from tests.integration.test_source_match_preview import (
    Engine,
    _bundle,
    _decide,
    _request,
    _run,
    _set,
    recorded,  # noqa: F401
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

SINGLE = "pkg:github/example/single@3.0.0"
NEWER = OPENSSL.replace("1.1.1w", "3.0.9")
COPIED, LIGHTER = "pkg:github/example/alpha@1.0.0", "pkg:github/example/beta@1.0.0"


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


@pytest.fixture
async def registered(db_factory: Any) -> None:
    async with db_factory() as session:
        await _register(session)


@pytest.fixture
def trivy(monkeypatch: pytest.MonkeyPatch) -> Trivy:
    fake = Trivy({})
    fake.install(monkeypatch)
    return fake


def _cve() -> str:
    return f"CVE-2099-{uuid.uuid4().int % 10**9}"


def _said(entries: list[dict[str, Any]] | None) -> set[tuple[str, str | None, str | None]]:
    return {(x["rule"], x["purl"], x["value"]) for x in entries or ()}


def _critical(purl: str, cve: str) -> set[tuple[str, str | None, str | None]]:
    """A critical CVE is counted by both rules."""
    return {("critical_cve", purl, cve), ("check_cve", purl, cve)}


def _listed(scan_id: uuid.UUID) -> dict[str, Any]:
    """The match's components of the SBOM the scan keeps, by name."""
    return {
        x["name"]: x
        for x in json.loads(_files(scan_id)["sbom_cyclonedx"])["components"]
        if any(p.get("value") == "scanoss" for p in x.get("properties") or ())
    }


# ---------------------------------------------------------------------------
# What may be decided
# ---------------------------------------------------------------------------

GROUP, CONTEST = "alpha", "src/shared/x.c"


@pytest.mark.parametrize(
    ("item", "given", "field"),
    [
        (GROUP, {"decision": "add"}, "reason"),
        (GROUP, {"decision": "version"}, "version"),
        (GROUP, {"decision": "version", "version": "x" * 201}, "version"),
        (GROUP, {"decision": "version", "version": "1 2"}, "version"),
        (GROUP, {"decision": "version", "version": "Unknown"}, "version"),
        (GROUP, {"decision": "version", "version": "1", "choice": "beta"}, "choice"),
        (GROUP, {"decision": "add", "reason": "x", "version": "1"}, "version"),
        (GROUP, {"decision": "add", "reason": "x", "declared_as": "lodash"}, "declared_as"),
        (GROUP, {"decision": "origin", "reason": "x", "choice": "alpha"}, "decision"),
        (CONTEST, {"decision": "add", "reason": "x"}, "decision"),
        (CONTEST, {"decision": "version", "version": "1"}, "decision"),
        (CONTEST, {"decision": "origin", "choice": "beta"}, "reason"),
        (CONTEST, {"decision": "origin", "reason": "x"}, "choice"),
        (CONTEST, {"decision": "origin", "reason": "x", "choice": "gamma"}, "choice"),
        (CONTEST, {"decision": "ours", "reason": "x", "choice": "beta"}, "choice"),
    ],
)
async def test_input_that_is_refused(
    db_factory: Any,
    world: MatchWorld,
    registered: None,
    item: str,
    given: dict[str, Any],
    field: str,
) -> None:
    review_id = _review(world, await _scan(world, "contest"))
    number = _items(review_id)[item].item_number
    with pytest.raises(SourceMatchInvalid) as refused:
        async with db_factory() as session:
            actor = await _person(session, world, "developer")
            await _save(session, actor, world, review_id, DecisionInput(number, **given))
    assert refused.value.field == field
    assert _rows(world) == []


async def test_what_the_engine_is_told_of_a_choice(
    db_factory: Any, world: MatchWorld, registered: None
) -> None:
    review_id = _review(world, await _scan(world, "contest"))
    await _decide(
        db_factory,
        world,
        review_id,
        (CONTEST, "origin", "beta"),
        (GROUP, "version", "2.0"),
    )
    rows = {x.decision: x for x in _rows(world)}
    assert (rows["origin"].choice, rows["version"].version) == (
        "pkg:github/example/beta",
        "2.0",
    )
    found = {x["decision"]: x for x in json.loads(decision_document(rows.values()))}
    assert found["origin"]["choice"] == "pkg:github/example/beta"
    # With these it notices another library that claims the file later.
    assert found["origin"]["others"] == [
        {"purl": "pkg:github/example/alpha", "license": "GPL-3.0-only"}
    ]
    assert found["version"]["version"] == "2.0"
    assert "others" not in found["version"] and "choice" not in found["version"]


# ---------------------------------------------------------------------------
# A version
# ---------------------------------------------------------------------------


async def test_a_version_without_cves_is_something_to_allow(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    gone, stays, new = _cve(), _cve(), _cve()
    trivy.known = {
        OPENSSL: [(gone, "CRITICAL"), (stays, "CRITICAL")],
        NEWER: [(stays, "CRITICAL"), (new, "CRITICAL")],
    }
    first = await _scan(world, "matched")
    bundle_id = await _confirmed(
        db_factory, world, first, ("openssl", "version", "3.0.9"), approved=False
    )
    [asked] = trivy.asked
    assert {x["purl"] for x in asked} == {OPENSSL, NEWER}
    bundle = _bundle(bundle_id)
    assert _said(bundle.allowed) == _critical(OPENSSL, gone)
    assert _said(bundle.newly_blocking) == _critical(NEWER, new)

    # Nobody has approved it, and an approval is needed now.
    _organization(world, "loosening_only")
    second = await _scan(world, "matched", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "held"
    assert (result.review_detail or {})["reason"] == "needs_approval"
    assert _stored(second) == _stored(first) and _files(second) == _files(first)

    _set(bundle_id, approved=True)
    third = await _scan(world, "matched", hour=2)
    result = world.result(third)
    assert result is not None and result.review_outcome == "applied"
    assert _purls(third) == (_purls(first) - {OPENSSL}) | {NEWER}
    assert {x for x in _stored(third)["findings"] if x[0] == NEWER} == {
        (NEWER, stays),
        (NEWER, new),
    }
    assert OPENSSL not in {x[0] for x in _stored(third)["findings"]}
    # The report that is kept says the same, and the SBOM has what Trivy reads.
    report = _files(third)["trivy_sbom_report"].decode()
    assert new in report and gone not in report
    assert _listed(third)["openssl"]["purl"] == NEWER
    assert _evidence(world, third)["new_purls"] == [NEWER]
    # What was allowed is noted, and the library is not among those that are out.
    gate = await _gate(db_factory, world, third)
    assert gate.source_match is None and gate.critical_cve_count == 2
    strict = await _gate(db_factory, world, third, without_approvals=True)
    assert strict.source_match is not None


async def test_both_versions_are_judged_by_the_same_answer(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    """The scan found a CVE in the library that Trivy now has for the new version only:
    what it found before does not make it an old one."""
    cve = _cve()
    first = await _scan(world, "matched", cve=(OPENSSL, cve))
    assert (OPENSSL, cve) in _stored(first)["findings"]
    trivy.known = {NEWER: [(cve, "CRITICAL")]}
    bundle_id = await _confirmed(db_factory, world, first, ("openssl", "version", "3.0.9"))
    bundle = _bundle(bundle_id)
    assert bundle.allowed == []
    assert _said(bundle.newly_blocking) == _critical(NEWER, cve)

    second = await _scan(world, "matched", hour=1, cve=(OPENSSL, cve))
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    # What the scan had without the decision is kept as the scan had it.
    assert [x[0] for x in _evidence(world, second)["open_findings"][OPENSSL]] == [cve]


@pytest.mark.parametrize(("later", "outcome"), [(650.0, "applied"), (600.0, "failed")])
async def test_trivy_gets_the_time_that_is_left_then(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
    monkeypatch: pytest.MonkeyPatch,
    later: float,
    outcome: str,
) -> None:
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("openssl", "version", "3.0.9"))
    assert trivy.given["timeout_seconds"] == 120
    left = iter((901.0,))
    monkeypatch.setattr(source_match_apply, "seconds_left", lambda _scan: lambda: next(left, later))
    second = await _scan(world, "matched", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == outcome
    assert trivy.given["timeout_seconds"] == (50 if outcome == "applied" else 120)


async def test_what_nobody_can_check_needs_an_approval(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    trivy.unread = {SINGLE}
    _organization(world, "loosening_only")
    first = await _scan(world, "matched")
    bundle_id = await _confirmed(db_factory, world, first, ("single", "add", None), approved=False)
    unchecked = ("unchecked", SINGLE, None)
    assert _said(_bundle(bundle_id).allowed) == {unchecked}
    for approved, outcome in ((False, "held"), (True, "applied")):
        _set(bundle_id, approved=approved)
        scan_id = await _scan(world, "matched", hour=1 + approved)
        result = world.result(scan_id)
        assert result is not None and result.review_outcome == outcome
        assert (SINGLE in _purls(scan_id)) is approved
    # Another branch gets it without asking again: nothing is let go of there.
    branch = await _scan(world, "matched", "topic", hour=3)
    result = world.result(branch)
    assert result is not None and result.review_outcome == "applied"
    assert SINGLE in _purls(branch)


@pytest.mark.parametrize("mode", ["off", "loosening_only"])
@pytest.mark.parametrize(
    ("approved", "unread", "there"),
    [(False, True, False), (False, False, True), (True, True, True)],
)
async def test_another_branch_gets_what_nobody_can_check_only_with_an_approval(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
    mode: str,
    approved: bool,
    unread: bool,
    there: bool,
) -> None:
    """It could be looked up when it was confirmed."""
    first = await _scan(world, "matched")
    await _confirmed(
        db_factory,
        world,
        first,
        ("single", "add", None),
        ("openssl", "version", "3.0.9"),
        approved=approved,
    )
    _organization(world, mode)
    trivy.unread = {SINGLE} if unread else set()
    branch = await _scan(world, "matched", "topic", hour=1)
    result = world.result(branch)
    assert result is not None and result.review_outcome == "applied"
    purls = _purls(branch)
    assert (SINGLE in purls) is there
    # The other decision does not depend on it.
    assert NEWER in purls and OPENSSL not in purls


async def test_what_could_be_checked_when_it_was_confirmed(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("single", "add", None))
    trivy.unread = {SINGLE}
    second = await _scan(world, "matched", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "held"
    assert result.review_detail == {
        "reason": "not_allowed",
        "beyond": [{"rule": "unchecked", "purl": SINGLE, "value": None}],
    }


async def test_a_new_version_is_looked_up_in_the_catalogs(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No scan has stored whether it is malicious or past its end of life."""
    monkeypatch.setenv("GATE_EOL_ENABLED", "true")
    first = await _scan(world, "matched")

    def knows(state: str) -> Any:
        def verdict_for(purl: str, version: str | None) -> Any:
            bad = (purl, version) == (NEWER, "3.0.9")
            return SimpleNamespace(state=state if bad else "clear")

        return lambda: SimpleNamespace(verdict_for=verdict_for)

    monkeypatch.setattr(malicious_catalog, "build_evaluator", knows("flagged"))
    monkeypatch.setattr(eol_catalog, "build_evaluator", knows("eol"))
    bundle_id = await _confirmed(db_factory, world, first, ("openssl", "version", "3.0.9"))
    assert _said(_bundle(bundle_id).newly_blocking) == {
        ("malicious", NEWER, None),
        ("end_of_life", NEWER, None),
    }


async def test_a_library_that_was_there_is_not_put_in(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    """The engine's SBOM has one library of a package URL, and the scan both."""
    first = await _scan(world, "same-purl")
    await _confirmed(db_factory, world, first, ("othername", "add", None))
    second = await _scan(world, "same-purl", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    assert _purls(second) == _purls(first)
    assert [x for x in world.evidence()["main"].components if "put_in" in x] == []


async def test_an_exception_is_for_the_version_it_names(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    first = await _scan(world, "matched")
    [licence] = {
        name
        for purl, name, _, source in _stored(first)["licenses"]
        if purl == "pkg:github/example/onegpl@1.0.0" and source == "scanoss"
    }
    with sync_session_scope() as session:
        project = session.get_one(Project, world.project_id)
        team = session.get_one(Team, project.team_id)
        session.add(
            LicensePolicy(
                organization_id=team.organization_id,
                team_id=team.id,
                license_exceptions=[
                    {
                        "spdx_id": licence,
                        "component_purl": "pkg:github/example/onegpl@1.0.0",
                        "reason": "agreed",
                    }
                ],
            )
        )
        session.commit()
    bundle_id = await _confirmed(db_factory, world, first, ("onegpl", "version", "2.0.0"))
    bundle = _bundle(bundle_id)
    assert _said(bundle.newly_blocking) == {
        ("forbidden_license", "pkg:github/example/onegpl@2.0.0", licence)
    }
    assert bundle.allowed == []


async def test_what_trivy_does_not_say_is_no_result(
    tmp_path: Path,
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    monkeypatch: pytest.MonkeyPatch,
    trivy: Trivy,
) -> None:
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("openssl", "version", "3.0.9"))
    monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", _raise(TrivyFailed("no")))
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "no-database"))
    with capture_logs() as logs:
        second = await _scan(world, "matched", hour=1)
    why = {"reason": "vulnerabilities_failed", "cause": "no_database"}
    [said] = [x for x in logs if x["event"] == "source_match_decisions_not_applied"]
    assert said.items() >= {"scan_id": str(second), **why}.items()
    result = world.result(second)
    assert result is not None
    assert (result.review_outcome, result.review_detail) == (
        "failed",
        {"reason": "vulnerabilities_failed"},
    )
    assert _stored(second) == _stored(first) and _files(second) == _files(first)

    review_id = _review(world, second)
    again = await _request(db_factory, world, review_id, decisions_tag(1, _last(world)))
    with capture_logs() as logs:
        assert await _run(again) == "vulnerabilities_failed"
    [said] = [x for x in logs if x["event"] == "source_match_preview_not_computed"]
    assert said.items() >= {"bundle_id": str(again), **why}.items()
    assert _bundle(again).failure_reason == "vulnerabilities_failed"


def _last(world: MatchWorld) -> int:
    with sync_session_scope() as session:
        return session.scalars(
            select(sa.func.max(SourceMatchDecision.sequence)).where(
                SourceMatchDecision.project_id == world.project_id
            )
        ).one()


# ---------------------------------------------------------------------------
# A library that is there
# ---------------------------------------------------------------------------


async def test_a_library_that_is_put_in_blocks_and_is_taken_back(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    """Somebody puts in a library whose licence is forbidden. To take it back lets it
    go, which has to be allowed as any other."""
    cve = _cve()
    trivy.known = {SINGLE: [(cve, "CRITICAL")]}
    _organization(world, "loosening_only")
    first = await _scan(world, "matched")
    bundle_id = await _confirmed(db_factory, world, first, ("single", "add", None), approved=False)
    licence = ("forbidden_license", SINGLE, "GPL-3.0-only")
    bundle = _bundle(bundle_id)
    assert bundle.allowed == []
    assert _said(bundle.newly_blocking) == {licence, *_critical(SINGLE, cve)}

    # Nothing goes, so it needs no approval.
    second = await _scan(world, "matched", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    assert _purls(second) - _purls(first) == {SINGLE}
    assert (SINGLE, cve) in _stored(second)["findings"]
    before, after = [await _gate(db_factory, world, x) for x in (first, second)]
    assert after.forbidden_license_count == before.forbidden_license_count + 1
    assert after.critical_cve_count == before.critical_cve_count + 1
    [item] = [x for x in world.evidence()["main"].components if x["purl"] == SINGLE]
    assert item["put_in"] == ["single"]

    # Taken back: the preview compares with what is in force, not with the match.
    review_id = _review(world, second)
    tag = await _decide(
        db_factory,
        world,
        review_id,
        ("single", "later", None),
        tag=decisions_tag(1, bundle.last_sequence),
    )
    back = await _request(db_factory, world, review_id, tag)
    assert await _run(back) == "ready"
    assert _said(_bundle(back).allowed) == {licence, *_critical(SINGLE, cve)}
    assert _bundle(back).newly_blocking == []

    _set(bundle_id, state="superseded")
    _set(back, state="effective", approved=True, approval_settings={})
    third = await _scan(world, "matched", hour=2)
    assert _stored(third) == _stored(first)
    kept = {kind: json.loads(data) for kind, data in _files(first).items()}
    assert {kind: json.loads(data) for kind, data in _files(third).items()} == kept
    evidence = world.evidence()["main"]
    assert SINGLE not in {x["purl"] for x in evidence.components}
    assert (await _gate(db_factory, world, third)).source_match is None


@pytest.mark.parametrize("why", ["failed", "held"])
async def test_a_scan_that_does_not_get_the_decision_is_still_judged_on_the_library(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
    why: str,
) -> None:
    first = await _scan(world, "matched")
    entries = [("single", "add", None), ("openssl", "ours", None)]
    bundle_id = await _confirmed(
        db_factory, world, first, *(entries if why == "held" else entries[:1])
    )
    second = await _scan(world, "matched", hour=1)
    assert SINGLE in _purls(second)

    def breaks() -> None:
        recorded.on_call = _raise(BomLensEngineError("no"))

    cve = _cve()
    found: dict[str, Any] = {}
    if why == "failed":
        breaks()
    else:
        # More goes than was allowed.
        found = {"cve": (OPENSSL, cve)}
    third = await _scan(world, "matched", hour=2, **found)
    result = world.result(third)
    assert result is not None and result.review_outcome == why
    # Of the scan it is none, as without any decision.
    assert SINGLE not in _purls(third)
    assert SINGLE.partition("@")[0].encode() not in _files(third)["sbom_cyclonedx"]
    [carried] = _evidence(world, third)["carried"]
    assert (carried["purl"], carried["carried"]["why"]) == (SINGLE, "decision_not_applied")
    gate = await _gate(db_factory, world, third)
    assert gate.gate == "fail" and gate.source_match is not None
    assert [x.purl for x in gate.source_match.blocking] == [SINGLE]

    # And however often that happens, until the decision is taken back.
    recorded.on_call = lambda: None
    outage = await _outage(world)
    verdict = await _gate(db_factory, world, outage)
    assert SINGLE in {x.purl for x in verdict.source_match.blocking}
    fourth = await _scan(world, "matched", hour=4)
    assert SINGLE in _purls(fourth) and "carried" not in _evidence(world, fourth)
    assert SINGLE not in {x["purl"] for x in _evidence(world, fourth).get("excluded") or ()}
    _set(bundle_id, state="superseded")
    await _empty(world, bundle_id, ("forbidden_license", SINGLE, "GPL-3.0-only"))
    fifth = await _scan(world, "matched", hour=5)
    assert SINGLE not in {x["purl"] for x in world.evidence()["main"].components}
    assert SINGLE not in _purls(fifth)

    # Taken back, it does not come again where there are no decisions at all.
    _set(bundle_id, state="superseded")
    sixth = await _scan(world, "matched", hour=6)
    assert "carried" not in _evidence(world, sixth)
    assert (await _gate(db_factory, world, sixth)).source_match is None


async def _outage(world: MatchWorld) -> uuid.UUID:
    return await asyncio.to_thread(world.scan, unverified(), hour=3)


async def _empty(
    world: MatchWorld, bundle_id: uuid.UUID, allowed: tuple[str, str, str]
) -> None:
    """A bundle in force that has no decision: all were taken back."""
    bundle = _bundle(bundle_id)
    premises = {**bundle.premises, "decisions": []}
    entry = dict(zip(("rule", "purl", "value"), allowed, strict=True))
    _set(bundle_id, state="effective", document=[], premises=premises, allowed=[entry])


async def test_a_library_whose_files_are_others_is_not_judged_any_more(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    """The decision was about these files."""
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("single", "add", None))
    await _scan(world, "matched", hour=1)
    recorded.on_call = _raise(BomLensEngineError("no"))
    third = await _scan(world, "same-purl", hour=2)
    assert "carried" not in _evidence(world, third) or SINGLE not in {
        x["purl"] for x in _evidence(world, third)["carried"]
    }


async def test_what_somebody_looked_at_counts_as_past_end_of_life(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GATE_EOL_ENABLED", "true")

    def ended(scan_id: uuid.UUID) -> None:
        with sync_session_scope() as session:
            session.execute(
                sa.text(
                    "UPDATE component_versions SET eol_state = 'eol' WHERE id IN"
                    " (SELECT component_version_id FROM scan_components WHERE scan_id = :scan)"
                    " AND purl_with_version = :purl"
                ),
                {"scan": scan_id, "purl": OPENSSL},
            )
            session.commit()

    first = await _scan(world, "matched")
    ended(first)
    assert (await _gate(db_factory, world, first)).eol_gate_count == 0
    bundle_id = await _confirmed(db_factory, world, first, ("openssl", "add", None))
    assert _said(_bundle(bundle_id).newly_blocking) == {("end_of_life", OPENSSL, None)}
    # It is there already, so Trivy has nothing new to say.
    assert trivy.asked == []

    second = await _scan(world, "matched", hour=1)
    ended(second)
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    assert _purls(second) == _purls(first)
    # The engine notes the decision on the library, and changes nothing else of it.
    before, after = _listed(first), _listed(second)
    assert before.keys() == after.keys()
    for name, library in after.items():
        notes = [p["value"] for p in library["properties"] if p["name"] == "bomlens:review"]
        # ``pending`` is what waits for somebody.
        assert notes == ["add: we wrote it"] if name == "openssl" else notes in ([], ["pending"])
        for key in ("version", "purl", "licenses"):
            assert library.get(key) == before[name].get(key)
    assert (await _gate(db_factory, world, second)).eol_gate_count == 1
    with sync_session_scope() as session:
        marked = session.scalars(
            select(ScanComponent.raw_data).where(
                ScanComponent.scan_id == second, ScanComponent.raw_data["reviewed"].astext == "true"
            )
        ).all()
    assert len(marked) == 1


# ---------------------------------------------------------------------------
# Where a file came from
# ---------------------------------------------------------------------------


async def test_the_lighter_of_two_libraries_is_something_to_allow(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    _organization(world, "loosening_only")
    first = await _scan(world, "contest-copies")
    assert {COPIED, LIGHTER} <= _purls(first)
    bundle_id = await _confirmed(
        db_factory, world, first, ("*", "origin", "beta"), approved=False
    )
    bundle = _bundle(bundle_id)
    assert _said(bundle.allowed) == {("forbidden_license", COPIED, "GPL-3.0-only")}
    assert bundle.newly_blocking == []
    second = await _scan(world, "contest-copies", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "held"
    assert COPIED in _purls(second)

    _set(bundle_id, approved=True)
    third = await _scan(world, "contest-copies", hour=2)
    assert COPIED not in _purls(third) and LIGHTER in _purls(third)
    assert _excluded_names(world, third) == {"alpha"}
    assert (await _gate(db_factory, world, third)).source_match is None


async def test_the_chosen_library_is_put_in(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    """The match lists the other one only. That has files of its own and stays."""
    first = await _scan(world, "contest")
    assert LIGHTER not in _purls(first)
    await _confirmed(db_factory, world, first, (CONTEST, "origin", "beta"))
    second = await _scan(world, "contest", hour=1)
    result = world.result(second)
    assert result is not None and result.review_outcome == "applied"
    assert _purls(second) - _purls(first) == {LIGHTER} and COPIED in _purls(second)
    assert _listed(second)["beta"]["purl"] == LIGHTER
    assert _excluded_names(world, second) == set()


# ---------------------------------------------------------------------------
# A branch without decisions of its own
# ---------------------------------------------------------------------------


async def test_a_branch_gets_what_puts_something_in_and_not_what_takes_a_cve(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    cve = _cve()
    trivy.known = {OPENSSL: [(cve, "CRITICAL")]}
    first = await _scan(world, "matched")
    await _confirmed(
        db_factory, world, first, ("single", "add", None), ("openssl", "version", "3.0.9")
    )
    branch = await _scan(world, "matched", "topic", hour=1)
    result = world.result(branch)
    assert result is not None and result.review_outcome == "applied"
    assert SINGLE in _purls(branch) and OPENSSL in _purls(branch)
    assert NEWER not in _purls(branch)
    assert len((result.review_detail or {})["proposals"]) == 1



async def _libraries(db_factory: Any, world: MatchWorld, scan_id: uuid.UUID) -> tuple[int, Any]:
    async with db_factory() as session:
        found = await source_match_view._result(session, world.project_id, scan_id, with_host=False)
    assert found is not None
    return found.library_count, {x.name: x for x in found.libraries}


@pytest.mark.parametrize("decision", ["version", "ours"])
async def test_the_libraries_listed_are_those_the_gate_judges(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
    decision: str,
) -> None:
    """A corrected version is among the components, so its old one is not listed. A
    library that is taken out is, as found by the scan that took it out."""
    # Something to allow for the old address, so the evidence keeps an entry of it.
    trivy.known = {OPENSSL: [(_cve(), "CRITICAL")]}
    first = await _scan(world, "matched")
    version = "3.0.9" if decision == "version" else None
    await _confirmed(db_factory, world, first, ("openssl", decision, version))
    second = await _scan(world, "matched", hour=1)

    stored = world.result(second)
    assert stored is not None
    assert [x["name"] for x in (stored.evidence or {})["excluded"]] == ["openssl"]
    count, libraries = await _libraries(db_factory, world, second)

    assert count == len(libraries)
    if decision == "version":
        assert "openssl" not in libraries
    else:
        entry = libraries["openssl"]
        assert entry.hidden_by == "excluded_by_decision"
        assert entry.scan_id == second and entry.scan_created_at is not None


@pytest.mark.parametrize("void", ["allowed", "borrowed"])
async def test_a_corrected_version_without_an_approval_stays_listed(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
    void: str,
) -> None:
    """The gate counts the CVEs of the old version again then."""
    trivy.known = {OPENSSL: [(_cve(), "CRITICAL")]}
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("openssl", "version", "3.0.9"))
    second = await _scan(world, "matched", hour=1)
    with sync_session_scope() as session:
        row = session.get_one(SourceMatchResult, second)
        evidence = dict(row.evidence or {})
        if void == "allowed":
            evidence["excluded"] = [{**x, "allowed": None} for x in evidence["excluded"]]
        else:
            evidence["borrowed"] = True
        row.evidence = evidence
        session.commit()

    count, libraries = await _libraries(db_factory, world, second)

    assert "openssl" in libraries and count == len(libraries)


async def test_the_screen_and_the_scan_take_the_same_decisions(
    db_factory: Any,
    world: MatchWorld,
    recorded: Engine,  # noqa: F811
    registered: None,
    trivy: Trivy,
) -> None:
    """A scan of a commit its branch did not hold takes those of the default branch."""
    first = await _scan(world, "matched")
    await _confirmed(db_factory, world, first, ("single", "add", None))
    topic = await _scan(world, "matched", "topic", hour=1)
    await _confirmed(db_factory, world, topic, ("openssl", "version", "3.0.9"))
    pinned = await _scan(world, "matched", "topic", hour=2, pin=("a" * 40, "b" * 40))

    async with db_factory() as session:
        actor = await _person(session, world, "developer")
        page = await source_match_queue.items_page(
            session,
            actor,
            world.project_id,
            scan_id=pinned,
            state=None,
            cursor=None,
            limit=100,
        )

    assert SINGLE in _purls(pinned)
    said = next(x for x in page.items if x.name == "single").confirmed
    assert said is not None
    assert (said.decision, said.branch, said.from_default_branch, said.used) == (
        "add",
        "main",
        True,
        True,
    )
