# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit Q1-13a: ``gate-result``, its SARIF document and the PR comment state
one verdict about approved exceptions, where the organization's
``gate_reflects_exceptions`` or ``GATE_FIELD_REFLECTS_EXCEPTIONS`` is on.

Off, the comment and the document are held byte for byte to
``fixtures/gate/comment_and_sarif_switch_off.json``, recorded by running this
module's recorder on the code before the unit (d7bc2861). On, every test asks
the three surfaces through their routes and compares what they say.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from api.v1.policy_gate import router as gate_router
from models import (
    ComponentVersion,
    License,
    LicenseFinding,
    Organization,
    Scan,
    ScanComponent,
)
from services import dependency_scope, sca_comment
from services.scan_resolution import latest_succeeded_scan_id
from tests._db_required import migrate_to_head
from tests._security_check_upload import build_app
from tests.integration._sca_verdict_world import AXIOS, CRITICAL, MINIMIST, World, keys_of
from tests.integration.test_gate_checks import exception, record_exception
from tests.integration.test_gate_result_checks import T0, Scene, _normalised, scene

pytestmark = pytest.mark.integration

SWITCH = "GATE_FIELD_REFLECTS_EXCEPTIONS"
GOLDEN = (
    Path(__file__).resolve().parents[1] / "fixtures" / "gate" / "comment_and_sarif_switch_off.json"
)
FINGERPRINT = "bomlensPortalFindingId"
RELEASED_LINE = "- Released by an approved exception, not counted above: "
RELEASED_NOTE = "1 critical CVE released by an exception"
HELD_NOTE = "; 1 critical CVE has an exception but EPSS or KEV still blocks it"
#: Who decides, and what: the deployment for everybody, or, with the variable
#: empty, the organization.
TURNS = ("false", "true", "organization-off", "organization-on")
COMMENT = {"repo_full_name": "bomlens/portal", "pr_number": 7, "dry_run": True}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def turn(world: World, monkeypatch: pytest.MonkeyPatch, how: str) -> bool:
    """Apply one of :data:`TURNS` and return whether exceptions are read. The
    one that does not decide says the opposite."""
    who, _, value = how.rpartition("-")
    reads = value in ("true", "on")
    monkeypatch.setenv(SWITCH, "" if who else how)
    world.s.execute(
        sa.update(Organization)
        .where(Organization.id == world.group.organization_id)
        .values(gate_reflects_exceptions=reads if who else not reads)
    )
    world.s.commit()
    return reads


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "false")
    # The tests say themselves who turns it on (``turn``).
    monkeypatch.setenv(SWITCH, "false")
    for name in (
        "GATE_VERDICTS_ENABLED",
        "GATE_EPSS_THRESHOLD",
        "GATE_EPSS_ON_MISSING_DATA",
        "GATE_KEV_ENABLED",
        "GATE_KEV_ON_MISSING_DATA",
        "GATE_REACHABLE_CRITICAL_ONLY",
        "GATE_EOL_ENABLED",
        "GATE_INCOMPLETE_SCAN_ENABLED",
        "HOST_TEXT_LANGUAGE",
        "PORTAL_PUBLIC_URL",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    app.include_router(gate_router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as http:
            yield http
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()


@pytest.fixture
def bodies(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every comment body rendered, whole: the response has only a preview."""
    rendered: list[str] = []
    real = sca_comment.build_pr_comment_markdown

    def recording(**kwargs: Any) -> str:
        rendered.append(real(**kwargs))
        return rendered[-1]

    monkeypatch.setattr(sca_comment, "build_pr_comment_markdown", recording)
    return rendered


async def post_comment(client: AsyncClient, scan_id: uuid.UUID, headers: Any) -> Response:
    return await client.post(f"/v1/scans/{scan_id}/post-pr-comment", headers=headers, json=COMMENT)


# ---------------------------------------------------------------------------
# Off: the recorded output
# ---------------------------------------------------------------------------


def _normalised_document(s: Scene, response: Response) -> str:
    """The body as sent; only the product version, which changes with every
    release, is replaced."""
    text = _normalised(s, response.text)
    if response.status_code == 200:
        version = response.json()["runs"][0]["tool"]["driver"]["version"]
        shown = f'"version": {json.dumps(version)}, "rules"'
        assert text.count(shown) == 1
        text = text.replace(shown, '"version": "<v>", "rules"')
    return text


def _forbid_a_license(world: World, scan_id: uuid.UUID) -> None:
    row = License(
        spdx_id=f"LicenseRef-F-{world.suffix}", name=f"F {world.suffix}", category="forbidden"
    )
    world.s.add(row)
    world.s.flush()
    version = world.s.execute(
        sa.select(ScanComponent.component_version_id)
        .where(ScanComponent.scan_id == scan_id)
        .limit(1)
    ).scalar_one()
    world.s.add(
        LicenseFinding(
            scan_id=scan_id, component_version_id=version, license_id=row.id, kind="concluded"
        )
    )
    world.s.commit()


def _block_too(world: World, scan_id: uuid.UUID, rule: str, monkeypatch: Any) -> None:
    """Make ``rule`` fail the gate; EPSS and KEV on the excepted critical."""
    if rule == "license":
        _forbid_a_license(world, scan_id)
    elif rule == "epss":
        # Exactly the threshold: the gate's comparison is "at or above".
        monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.9")
        world.set_vulnerability(world.cve(CRITICAL), epss_score=0.9)
    else:
        assert rule == "kev"
        monkeypatch.setenv("GATE_KEV_ENABLED", "true")
        world.set_vulnerability(world.cve(CRITICAL), kev=True)


async def _recorded(
    world: World, factory: Any, client: AsyncClient, bodies: list[str], monkeypatch: Any
) -> dict[str, Any]:
    s = await scene(world, factory)
    out: dict[str, Any] = {}
    for name, headers, params in (
        ("sarif", s.member(), {}),
        ("sarif-key", s.api_key(), {}),
        ("sarif-ref-main", s.member(), {"ref": "main"}),
        ("sarif-ref-elsewhere", s.member(), {"ref": "feature/none"}),
        ("sarif-older-scan", s.member(), {"scan_id": str(s.older)}),
        ("sarif-release", s.member(), {"release": "1.0"}),
        ("sarif-missing-release", s.member(), {"release": "9.9"}),
        ("sarif-stranger", s.stranger(), {}),
        ("sarif-sibling-key", s.other_key(), {}),
    ):
        response = await client.get(f"{s.url}/sarif", headers=headers, params=params)
        out[name] = {
            "status": response.status_code,
            "content_type": response.headers["content-type"],
            "body": _normalised_document(s, response),
        }
    # The same document answers several requests; it is kept once.
    whole = out["sarif"]["body"]
    for name, answer in out.items():
        if name != "sarif" and answer["body"] == whole:
            answer["body"] = "<the body of sarif>"
    for name, scan_id, language in (
        ("comment", s.current, "en"),
        ("comment-ko", s.current, "ko"),
        ("comment-older-scan", s.older, "en"),
    ):
        monkeypatch.setenv("HOST_TEXT_LANGUAGE", language)
        response = await post_comment(client, scan_id, s.member())
        out[name] = {
            "status": response.status_code,
            "body": _normalised(s, response.text),
            "comment": _normalised(s, bodies[-1]),
        }
    # The excepted critical with another rule failing the gate, each in a
    # world of its own.
    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "en")
    for rule in ("kev", "epss", "license"):
        with monkeypatch.context() as env:
            one = World(world.s)
            if not os.environ[SWITCH]:
                turn(one, env, "organization-off")
            s = await scene(one, factory)
            _block_too(s.world, s.current, rule, env)
            sarif = await client.get(f"{s.url}/sarif", headers=s.member())
            document = _normalised_document(s, sarif)
            comment = await post_comment(client, s.current, s.member())
        out[f"{rule}-sarif"] = {
            "status": sarif.status_code,
            "body": "<the body of sarif>" if document == whole else document,
        }
        out[f"{rule}-comment"] = {
            "status": comment.status_code,
            "body": _normalised(s, comment.text),
            "comment": _normalised(s, bodies[-1]),
        }
    return out


@pytest.mark.parametrize("setting", ["organization-off", "false", "maybe"])
async def test_off_the_comment_and_the_document_are_the_recorded_ones(
    world, db_factory, client, bodies, monkeypatch, setting: str
) -> None:
    assert turn(world, monkeypatch, setting) is False
    seen = await _recorded(world, db_factory, client, bodies, monkeypatch)
    if os.getenv("RECORD_COMMENT_AND_SARIF_GOLDEN") == "1":
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_text(json.dumps(seen, indent=2) + "\n", encoding="utf-8")
        return
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    # The scene has an exception, and the recording counted its finding.
    assert CRITICAL in golden["sarif"]["body"]
    assert "**Critical**: 1" in golden["comment"]["comment"]
    for rule, reason in (("kev", "KEV"), ("epss", "EPSS"), ("license", "forbidden")):
        recorded = golden[f"{rule}-comment"]["comment"]
        assert "**Reason**: 1 critical CVE detected; " in recorded and reason in recorded
    assert seen == golden


# ---------------------------------------------------------------------------
# On: three surfaces, one verdict
# ---------------------------------------------------------------------------


@dataclass
class Said:
    """What the three surfaces said about one scan."""

    gate: dict[str, Any]
    comment: str
    comment_gate: str
    run: dict[str, Any]

    @property
    def verdicts(self) -> tuple[str, str, str, str | None]:
        """gate-result, the comment's text, its response, the document."""
        shown = "fail" if "**Gate**: **FAIL**" in self.comment else "pass"
        assert ("**Gate**: **PASS**" in self.comment) == (shown == "pass")
        return (
            self.gate["gate"], shown, self.comment_gate, self.run.get("properties", {}).get("gate"),
        )  # fmt: skip

    @property
    def released(self) -> tuple[int, int | None]:
        """The number the comment and the document give."""
        lines = [x for x in self.comment.splitlines() if x.startswith(RELEASED_LINE)]
        count = int(lines[0].removeprefix(RELEASED_LINE)) if lines else 0
        return count, self.run.get("properties", {}).get("releasedByException")

    @property
    def criticals(self) -> int:
        (line,) = [x for x in self.comment.splitlines() if "**Critical**" in x]
        return int(line.rsplit(" ", 1)[1])

    @property
    def fingerprints(self) -> list[str]:
        return sorted(r["partialFingerprints"][FINGERPRINT] for r in self.run["results"])

    def lists(self, cve: str) -> bool:
        return any(f.startswith(f"{cve}:") for f in self.fingerprints)


async def ask(
    client: AsyncClient, s: Scene, bodies: list[str], scan_id: uuid.UUID | None = None
) -> Said:
    params = {"scan_id": str(scan_id)} if scan_id else {}
    gate = await client.get(s.url, headers=s.api_key(), params=params)
    comment = await post_comment(client, scan_id or s.current, s.api_key())
    sarif = await client.get(f"{s.url}/sarif", headers=s.api_key(), params=params)
    for response in (gate, comment, sarif):
        assert response.status_code == 200, response.text
    assert sarif.headers["content-type"].startswith("application/sarif+json")
    return Said(gate.json(), bodies[-1], comment.json()["gate"], sarif.json()["runs"][0])


def critical_of(s: Scene) -> uuid.UUID:
    """The identity of the scene's one critical."""
    rows = s.world.rows(s.current)
    key = next(k for k in keys_of(rows, MINIMIST) if k[0] == s.world.cve(CRITICAL))
    return s.world.link(rows)[key]


def grant(world: World, finding_id: uuid.UUID, *, days: int = 10, status: str = "approved") -> Any:
    row = exception(
        world, days=days, status=status, check_type="sca", scope_kind="finding",
        security_finding_id=finding_id,
    )  # fmt: skip
    record_exception(world, finding_id, row)
    return row


#: state -> (does it release the critical, is the older scan asked for)
STATES = {
    "none": (False, False),
    "approved": (True, False),
    "last-day": (True, False),
    "revoked": (False, False),
    "expired": (False, False),
    "path-current-scan": (True, False),
    "path-older-scan": (False, True),
    "another-finding": (False, False),
}


def _put(s: Scene, state: str) -> None:
    world, target = s.world, critical_of(s)
    if state == "approved":
        grant(world, target)
    elif state == "last-day":
        grant(world, target, days=0)
    elif state == "revoked":
        grant(world, target, status="revoked")
    elif state == "expired":
        grant(world, target, days=-1)
    elif state.startswith("path-"):
        row = exception(
            world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**"
        )
        world.set_finding(target, sla_started_at=datetime.now(tz=UTC))
        record_exception(world, target, row)
    elif state == "another-finding":
        rows = world.rows(s.current)
        grant(world, world.link(rows)[keys_of(rows, AXIOS)[0]])


@pytest.mark.parametrize("checks", ["false", "true"])
@pytest.mark.parametrize("switch", TURNS)
@pytest.mark.parametrize("state", STATES)
async def test_the_three_surfaces_state_one_verdict(
    world, db_factory, client, bodies, monkeypatch, state: str, switch: str, checks: str
) -> None:
    reads = turn(world, monkeypatch, switch)
    monkeypatch.setenv("GATE_CHECKS_ENABLED", checks)
    s = await scene(world, db_factory, excepted=False)
    _put(s, state)
    releases, older = STATES[state]
    if older and checks == "true":
        # An older scan may only be pinned as the newest of its commit.
        monkeypatch.setenv("GATE_CHECKS_ENABLED", "false")
    said = await ask(client, s, bodies, s.older if older else None)

    released = releases and reads
    verdict = "pass" if released else "fail"
    assert said.verdicts == (verdict, verdict, verdict, verdict if reads else None)
    assert said.lists(world.cve(CRITICAL)) is not released
    assert said.criticals == said.gate["critical_cve_count"] == (0 if released else 1)
    count = 1 if released else 0
    assert said.released == (count, count if reads else None)
    assert ("properties" in said.run) == reads
    # Only the released critical leaves the document (34 in the report).
    assert len(said.fingerprints) == 34 - count
    # The comment no longer asks for the upgrade of what was released.
    assert (world.cve(CRITICAL) in said.comment) is not released


async def test_an_excepted_high_stays_listed(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """The gate never counted a high, so its exception takes nothing out."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    rows = world.rows(s.current)
    high = keys_of(rows, AXIOS)[0]
    world.set_vulnerability(high[0], severity="high")
    before = await ask(client, s, bodies)
    grant(world, world.link(rows)[high])
    after = await ask(client, s, bodies)
    assert after.lists(high[0])
    assert after.fingerprints == before.fingerprints
    assert after.released == before.released == (1, 1)
    assert after.verdicts == ("pass",) * 4


async def test_one_critical_left_fails_all_three(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    left = keys_of(world.rows(s.current), AXIOS)[0][0]
    world.set_vulnerability(left, severity="critical")
    said = await ask(client, s, bodies)
    assert said.verdicts == ("fail",) * 4
    assert said.lists(left) and not said.lists(world.cve(CRITICAL))
    assert (said.criticals, said.released) == (1, (1, 1))


async def test_on_an_older_scan_only_the_finding_exception_names_a_finding(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """Two criticals on an older scan, one with a finding exception and one
    with a path exception, which releases only on the current scan. The
    gate subtracts one, so the lists leave out that one and not both."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    rows = world.rows(s.older)
    by_path = keys_of(rows, AXIOS)[0]
    world.set_vulnerability(by_path[0], severity="critical")
    row = exception(world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**")
    target = world.link(rows)[by_path]
    world.set_finding(target, sla_started_at=datetime.now(tz=UTC))
    record_exception(world, target, row)
    older = await ask(client, s, bodies, s.older)
    assert older.verdicts == ("fail",) * 4
    assert older.lists(by_path[0]) and not older.lists(world.cve(CRITICAL))
    assert (older.criticals, older.released) == (1, (1, 1))
    current = await ask(client, s, bodies)
    assert current.verdicts == ("pass",) * 4
    assert not current.lists(by_path[0]) and current.released == (2, 2)


async def test_a_path_exception_releases_on_the_default_branch_only(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """A newer scan of a pull request's branch is not the current scan, so the
    default branch's document loses the finding and the pull request's keeps
    it, with a verdict to match (``gate-mode.md``)."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    default, pull = s.older, s.current
    world.s.execute(sa.update(Scan).where(Scan.id == default).values(ref="main"))
    world.s.execute(sa.update(Scan).where(Scan.id == pull).values(ref="refs/pull/7/merge"))
    world.s.commit()
    rows = world.rows(default)
    key = keys_of(rows, AXIOS)[0]
    world.set_vulnerability(key[0], severity="critical")
    row = exception(world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**")
    target = world.link(rows)[key]
    world.set_finding(target, sla_started_at=datetime.now(tz=UTC))
    record_exception(world, target, row)
    on_default = await ask(client, s, bodies, default)
    on_pull = await ask(client, s, bodies, pull)
    assert on_default.verdicts == ("pass",) * 4 and on_pull.verdicts == ("fail",) * 4
    assert not on_default.lists(key[0]) and on_pull.lists(key[0])
    # The exception of the scene names its finding, so it holds on both.
    assert not on_default.lists(world.cve(CRITICAL)) and not on_pull.lists(world.cve(CRITICAL))
    assert (on_default.released, on_pull.released) == ((2, 2), (1, 1))


async def test_when_the_gate_refuses_to_subtract_nothing_is_left_out(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """``reflect_exceptions`` keeps the result when its count of open
    criticals is not the gate's. The lists then keep the finding too."""
    import dataclasses

    from services import stated_gate
    from services.policy_gate import evaluate_gate

    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)

    async def one_more(*args: Any, **kwargs: Any) -> Any:
        result = await evaluate_gate(*args, **kwargs)
        return dataclasses.replace(result, critical_cve_count=result.critical_cve_count + 1)

    monkeypatch.setattr(stated_gate, "evaluate_gate", one_more)
    said = await ask(client, s, bodies)
    assert said.verdicts == ("fail",) * 4
    assert said.lists(world.cve(CRITICAL))
    assert said.released == (0, 0)


# ---------------------------------------------------------------------------
# On: what no exception releases
# ---------------------------------------------------------------------------


def _set_malicious(world: World, scan_id: uuid.UUID, state: str | None) -> None:
    """The catalog rows are shared by every test on this database."""
    world.s.execute(
        sa.update(ComponentVersion)
        .where(
            ComponentVersion.id.in_(
                sa.select(ScanComponent.component_version_id).where(
                    ScanComponent.scan_id == scan_id
                )
            )
        )
        .values(
            malicious_state=state,
            malicious_evaluated_at=datetime.now(tz=UTC) if state else None,
        )
    )
    world.s.commit()


@pytest.mark.parametrize("blocker", ["license", "malicious", "incomplete", "epss", "kev"])
async def test_another_blocker_fails_all_three(
    world, db_factory, client, bodies, monkeypatch, blocker: str
) -> None:
    """EPSS and KEV block on the excepted finding itself: it stays in the
    document and the counts, because something still blocks on it."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    critical = world.cve(CRITICAL)
    if blocker == "malicious":
        _set_malicious(world, s.current, "flagged")
    elif blocker == "incomplete":
        monkeypatch.setenv("GATE_INCOMPLETE_SCAN_ENABLED", "true")
        monkeypatch.setenv("GATE_INCOMPLETE_SCAN_ON_UNKNOWN", "block")
    else:
        _block_too(world, s.current, blocker, monkeypatch)
    try:
        said = await ask(client, s, bodies)
    finally:
        _set_malicious(world, s.current, None)
    stays = blocker in ("epss", "kev")
    assert said.verdicts == ("fail",) * 4
    assert said.lists(critical) is stays
    # One number everywhere: the count, the comment's line and the document.
    assert said.criticals == said.gate["critical_cve_count"] == (1 if stays else 0)
    assert said.released == ((0, 0) if stays else (1, 1))
    reason = said.gate["reason"]
    assert (RELEASED_NOTE in reason, reason.endswith(HELD_NOTE)) == (not stays, stays)
    assert reason.startswith("1 critical CVE detected; ") is stays
    assert f"**Reason**: {reason}\n" in said.comment


async def test_released_and_still_blocked_criticals_are_told_apart(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """Four excepted criticals: released, blocked by EPSS, by KEV and by both
    rules; and one KEV lists that has no exception. ``reason`` names each
    group once and the numbers add up."""
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.9")
    monkeypatch.setenv("GATE_KEV_ENABLED", "true")
    s = await scene(world, db_factory)
    rows = world.rows(s.current)
    links = world.link(rows)
    held = keys_of(rows, AXIOS)[:3]
    for key, values in zip(
        held, ({"epss_score": 0.95}, {"kev": True}, {"epss_score": 1, "kev": True}), strict=True
    ):
        world.set_vulnerability(key[0], severity="critical", **values)
        world.set_snapshot(rows[key], reachable=True)
        grant(world, links[key])
    plain = keys_of(rows, AXIOS)[3]
    world.set_vulnerability(plain[0], severity="critical", kev=True)
    said = await ask(client, s, bodies)
    assert said.verdicts == ("fail",) * 4
    assert said.lists(plain[0])
    assert all(said.lists(key[0]) for key in held) and not said.lists(world.cve(CRITICAL))
    assert said.criticals == said.gate["critical_cve_count"] == 4
    assert said.gate["reachable_critical_cve_count"] == 3
    assert said.released == (1, 1)
    reason = said.gate["reason"]
    assert reason.startswith("4 critical CVEs detected; ")
    assert reason.endswith(
        f"; {RELEASED_NOTE}; " "3 critical CVEs have an exception but EPSS or KEV still blocks them"
    )


async def test_a_suppressed_excepted_critical_is_in_the_number_only(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """The gate counts a suppressed finding and the document never lists it,
    so ``releasedByException`` is not the number of results that left."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    target = critical_of(s)
    world.set_finding(target, verdict_status="suppressed")
    before = await ask(client, s, bodies)
    assert before.verdicts == ("fail",) * 4 and not before.lists(world.cve(CRITICAL))
    grant(world, target)
    after = await ask(client, s, bodies)
    assert after.verdicts == ("pass",) * 4
    assert after.fingerprints == before.fingerprints
    assert (after.criticals, after.released) == (0, (1, 1))


@pytest.mark.parametrize("midnight_before", ["reflect_exceptions", "released_finding_ids"])
async def test_midnight_during_a_request_moves_no_surface_apart(
    world, db_factory, client, bodies, monkeypatch, midnight_before: str
) -> None:
    """The exception's last day is today, and the day ends right before one of
    the two reads. Both judge it on the day the request read first."""
    from services import gate_checks, security_finding_read_service, stated_gate

    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    grant(world, critical_of(s), days=0)
    tomorrow = datetime.now(tz=UTC) + timedelta(days=1)

    class Tomorrow(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Any:
            return tomorrow

    real = getattr(gate_checks, midnight_before)
    passed = 0

    async def after_midnight(*args: Any, **kwargs: Any) -> Any:
        nonlocal passed
        passed += 1
        with monkeypatch.context() as clock:
            for module in (stated_gate, gate_checks, security_finding_read_service):
                clock.setattr(module, "datetime", Tomorrow)
            return await real(*args, **kwargs)

    monkeypatch.setattr(stated_gate, midnight_before, after_midnight)
    said = await ask(client, s, bodies)
    assert passed == (3 if midnight_before == "reflect_exceptions" else 2)
    assert said.verdicts == ("pass",) * 4
    assert (said.criticals, said.released) == (0, (1, 1))
    assert not said.lists(world.cve(CRITICAL))


@pytest.mark.parametrize("rule", ["epss", "kev"])
async def test_a_finding_the_other_rule_does_not_block_on_is_left_out(
    world, db_factory, client, bodies, monkeypatch, rule: str
) -> None:
    """The rules being on is not enough to keep an excepted finding: below
    the threshold, unscored, or not in the KEV list it is left out."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    if rule == "epss":
        monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.9")
        for score in (0.89, None):
            world.set_vulnerability(world.cve(CRITICAL), epss_score=score)
            said = await ask(client, s, bodies)
            assert not said.lists(world.cve(CRITICAL)), score
            assert said.released == (1, 1), score
    else:
        monkeypatch.setenv("GATE_KEV_ENABLED", "true")
        world.set_vulnerability(world.cve(CRITICAL), kev=False)
        said = await ask(client, s, bodies)
        assert not said.lists(world.cve(CRITICAL)) and said.released == (1, 1)
        # Listed by KEV, but the rule is off: it blocks nothing.
        monkeypatch.setenv("GATE_KEV_ENABLED", "false")
        world.set_vulnerability(world.cve(CRITICAL), kev=True)
        said = await ask(client, s, bodies)
        assert said.verdicts == ("pass",) * 4
        assert not said.lists(world.cve(CRITICAL)) and said.released == (1, 1)


async def test_a_critical_the_relaxation_left_out_was_not_released(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """Proven unreachable, the finding was not counted before its exception,
    so the exception takes nothing out of the lists."""
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.setenv("GATE_REACHABLE_CRITICAL_ONLY", "true")
    s = await scene(world, db_factory)
    rows = world.rows(s.current)
    promoted = keys_of(rows, AXIOS)[0]
    world.set_vulnerability(promoted[0], severity="critical")
    world.set_snapshot(rows[promoted], reachable=False)
    critical = next(k for k in rows if k[0] == world.cve(CRITICAL))
    world.set_snapshot(rows[critical], reachable=True)
    grant(world, world.link(rows)[promoted])
    said = await ask(client, s, bodies)
    assert said.verdicts == ("pass",) * 4
    assert said.lists(promoted[0]) and not said.lists(critical[0])
    assert said.released == (1, 1)


def _mark_excluded(world: World, scan_id: uuid.UUID, purl: str, monkeypatch: Any) -> None:
    """Every row of ``purl`` in the scan says ``scope: excluded``, on a scan
    the engine wrote. The gate exempts Go modules only and this world has
    none, so the exempt ecosystem is this package."""
    monkeypatch.setenv("DEPENDENCY_SCOPE_EXCLUDED_ENABLED", "true")
    monkeypatch.setattr(dependency_scope, "EXEMPT_PURL_PREFIX", purl)
    versions = sa.select(ComponentVersion.id).where(ComponentVersion.purl_with_version == purl)
    world.s.execute(
        sa.update(ScanComponent)
        .where(ScanComponent.scan_id == scan_id, ScanComponent.component_version_id.in_(versions))
        .values(dependency_scope=dependency_scope.EXCLUDED_SCOPE)
    )
    mark = {dependency_scope.SCOPE_RULE_KEY: dependency_scope.scope_mark(scan_id)}
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(
            scan_metadata=sa.func.coalesce(Scan.scan_metadata, sa.cast({}, JSONB)).op("||")(
                sa.cast(mark, JSONB)
            )
        )
    )
    world.s.commit()


@pytest.mark.parametrize("switch", ["false", "true"])
@pytest.mark.parametrize("rule", ["unreachable", "scope"])
async def test_a_critical_the_gate_never_counts_stays_in_both_lists(
    world, db_factory, client, bodies, monkeypatch, rule, switch
) -> None:
    """The guide says so (``gate-mode.md``): a critical the reachability
    relaxation or the excluded scope takes out of ``gate`` stays in the
    comment's critical count and in the document, whatever the switch says,
    and neither calls it released."""
    monkeypatch.setenv(SWITCH, switch)
    s = await scene(world, db_factory)
    rows = world.rows(s.current)
    promoted = keys_of(rows, AXIOS)[0]
    world.set_vulnerability(promoted[0], severity="critical")
    before = await ask(client, s, bodies)
    if rule == "unreachable":
        monkeypatch.setenv("GATE_REACHABLE_CRITICAL_ONLY", "true")
        critical = next(k for k in rows if k[0] == world.cve(CRITICAL))
        world.set_snapshot(rows[critical], reachable=True)
        world.set_snapshot(rows[promoted], reachable=False)
    else:
        _mark_excluded(world, s.current, AXIOS, monkeypatch)
    after = await ask(client, s, bodies)
    assert after.gate["critical_cve_count"] == before.gate["critical_cve_count"] - 1
    assert after.criticals == before.criticals == after.gate["critical_cve_count"] + 1
    assert after.lists(promoted[0]) and after.fingerprints == before.fingerprints
    assert after.released == before.released


# ---------------------------------------------------------------------------
# On: over time, across snapshots, and who is told what
# ---------------------------------------------------------------------------


async def test_a_finding_comes_back_under_the_same_fingerprint(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """Approve, revoke, approve again, expire: each next request follows."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    target = critical_of(s)
    before = await ask(client, s, bodies)
    assert before.verdicts == ("fail",) * 4

    def change(row: uuid.UUID, **values: Any) -> None:
        # The recompute that clears the finding's column has not run yet.
        world.s.execute(
            sa.text(
                "UPDATE finding_exceptions SET "
                + ", ".join(f"{k} = :{k}" for k in values)
                + " WHERE id = :id"
            ),
            {**values, "id": row},
        )
        world.s.commit()

    now = datetime.now(tz=UTC)
    first = grant(world, target)
    released = await ask(client, s, bodies)
    change(
        first, status="revoked", closed_at=now, closed_by_user_id=world.stranger.id,
        revoke_reason="Ended",
    )  # fmt: skip
    revoked = await ask(client, s, bodies)
    second = grant(world, target)
    again = await ask(client, s, bodies)
    change(
        second, requested_at=now - timedelta(days=3),
        expires_on=now.date() - timedelta(days=1),
    )  # fmt: skip
    expired = await ask(client, s, bodies)

    for said in (released, again):
        assert said.verdicts == ("pass",) * 4
        assert len(set(before.fingerprints) - set(said.fingerprints)) == 1
    for said in (revoked, expired):
        assert said.verdicts == ("fail",) * 4
        assert said.fingerprints == before.fingerprints
        assert said.released == (0, 0)


@pytest.mark.parametrize("surface", ["sarif", "comment"])
@pytest.mark.parametrize("pinned", [False, True])
async def test_a_scan_finishing_mid_request_cannot_release_the_older_scan(
    world, db_factory, client, bodies, monkeypatch, surface: str, pinned: bool
) -> None:
    """As for ``gate`` (PR #886): a new scan records a path exception right
    after the request read which scan is current."""
    from services import gate_checks

    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    target = critical_of(s)
    path = exception(world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**")
    fired: list[uuid.UUID | None] = []

    async def then_a_new_scan(*args: Any, **kwargs: Any) -> uuid.UUID | None:
        current = await latest_succeeded_scan_id(*args, **kwargs)
        if not fired:
            fired.append(current)
            world.persist(world.scan(ref="main", created_at=T0 + timedelta(hours=2)))
            world.set_finding(target, sla_started_at=datetime.now(tz=UTC))
            record_exception(world, target, path)
        return current

    monkeypatch.setattr(gate_checks, "latest_succeeded_scan_id", then_a_new_scan)
    if surface == "sarif":
        params = {"scan_id": str(s.current)} if pinned else {}
        response = await client.get(f"{s.url}/sarif", headers=s.api_key(), params=params)
        run = response.json()["runs"][0]
        assert run["properties"] == {
            "gate": "fail",
            "releasedByException": 0,
            "scanId": str(s.current),
            "currentResult": True,
        }
        assert len(run["results"]) == 34
    else:
        response = await post_comment(client, s.current, s.api_key())
        assert response.json()["gate"] == "fail"
        assert "**Critical**: 1" in bodies[-1] and RELEASED_LINE not in bodies[-1]
    assert fired == [s.current]


async def test_nothing_about_the_exception_but_the_number_is_said(
    world, db_factory, client, bodies, monkeypatch
) -> None:
    """The document's added part is exactly the verdict and the number, and
    neither text has the reason, the people, the exception or the finding."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    row = grant(world, critical_of(s))
    said = await ask(client, s, bodies)
    assert said.run["properties"] == {
        "gate": "pass",
        "releasedByException": 1,
        "scanId": str(s.current),
        "currentResult": True,
    }
    texts = {"comment": said.comment, "sarif": json.dumps(said.run)}
    for name, text in texts.items():
        for secret in (
            "Accepted while the handler is rewritten",
            world.member.email, world.stranger.email, world.stranger.full_name,
            str(world.member.id), str(world.stranger.id), str(row), world.cve(CRITICAL),
        ):  # fmt: skip
            assert secret not in text, (name, secret)


@pytest.mark.parametrize("excepted", [False, True])
async def test_access_is_refused_before_anything_else(
    world, db_factory, client, monkeypatch, excepted: bool
) -> None:
    """A caller who may not read the project gets the same answer whatever
    the exception, the anchor or the switch."""
    s = await scene(world, db_factory, excepted=excepted)
    missing = str(uuid.uuid4())
    for headers in (s.stranger(), s.other_key()):
        for params in ({}, {"scan_id": str(s.current)}, {"scan_id": missing}, {"release": "9.9"}):
            answers = []
            for switch in ("false", "true"):
                monkeypatch.setenv(SWITCH, switch)
                response = await client.get(f"{s.url}/sarif", headers=headers, params=params)
                assert response.status_code == 404
                assert response.headers["content-type"].startswith("application/problem+json")
                answers.append(response.text)
            assert answers[0] == answers[1]
            # A release label is looked up by the shared anchor dependency,
            # which has one refusal of its own for this caller.
            assert "release" in params or "Snapshot" not in answers[1]
        hidden = await post_comment(client, s.current, headers)
        absent = await post_comment(client, uuid.UUID(missing), headers)
        assert (hidden.status_code, absent.status_code) == (404, 404)
        assert hidden.text.replace(str(s.current), missing) == absent.text


async def test_the_anchors_answer_as_the_gate_does(world, db_factory, client, monkeypatch) -> None:
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    for params in ({"scan_id": str(uuid.uuid4())}, {"release": "9.9"}):
        gate = await client.get(s.url, headers=s.member(), params=params)
        sarif = await client.get(f"{s.url}/sarif", headers=s.member(), params=params)
        assert (gate.status_code, sarif.status_code) == (404, 404)
        assert (gate.json()["title"], gate.json()["detail"]) == (
            sarif.json()["title"], sarif.json()["detail"],
        )  # fmt: skip
    empty = await client.get(f"{s.url}/sarif", headers=s.member(), params={"ref": "feature/none"})
    (run,) = empty.json()["runs"]
    assert run["results"] == []
    assert run["properties"] == {
        "gate": "pass",
        "releasedByException": 0,
        "currentResult": False,
    }
