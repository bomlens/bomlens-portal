# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-09: per-gate checks on ``GET /v1/projects/{id}/gate-result``.

The golden file was recorded by running :func:`test_the_switch_off_answers_as_before`
unchanged against the code before the unit (``UPDATE_GOLDEN=1``). It holds
every answer byte for byte, with the ids, the evaluation time and the world's
suffix replaced by placeholders. With ``GATE_CHECKS_ENABLED`` off the route
must still give exactly those bytes.

The SCA world is captured Trivy output persisted through the real path
(``_sca_verdict_world``), as in ``test_gate_checks.py``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from api.v1.policy_gate import router as gate_router
from models import (
    ComponentVersion,
    FindingException,
    Project,
    Scan,
    ScanComponent,
    SecurityCheckPolicy,
)
from services import gate_checks, stated_gate
from services.policy_gate import evaluate_gate
from tests._db_required import migrate_to_head
from tests._security_check_ingest import ingest_run, seed_upload
from tests._security_check_upload import build_app, issue_key, jwt_for
from tests.integration._sca_verdict_world import MINIMIST, World, keys_of
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

GOLDEN = Path(__file__).parent.parent / "fixtures" / "gate_result_checks_off.json"
SHA = hashlib.sha1(b"4-09 commit").hexdigest()
OTHER_SHA = hashlib.sha1(b"4-09 other commit").hexdigest()
T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=2)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    # The recorded answers count a critical that an exception released.
    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", "false")
    for name in (
        "GATE_CHECKS_ENABLED",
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


# ---------------------------------------------------------------------------
# Scene
# ---------------------------------------------------------------------------


@dataclass
class Scene:
    world: World
    older: uuid.UUID
    current: uuid.UUID
    sibling: uuid.UUID
    key: str
    sibling_key: str

    @property
    def project_id(self) -> uuid.UUID:
        return self.world.project.id

    @property
    def url(self) -> str:
        return f"/v1/projects/{self.project_id}/gate-result"

    def member(self) -> dict[str, str]:
        return {"authorization": f"Bearer {jwt_for(self.world.member)}"}

    def stranger(self) -> dict[str, str]:
        return {"authorization": f"Bearer {jwt_for(self.world.stranger)}"}

    def api_key(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.key}"}

    def other_key(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.sibling_key}"}


def scan_with_sha(world: World, sha: str | None, **values: Any) -> uuid.UUID:
    scan_id = world.scan(ref="main")
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(scanned_sha=sha, sha_source="ref_head" if sha else None, **values)
    )
    world.s.commit()
    return scan_id


def sca_exception(world: World, finding_id: uuid.UUID, *, days: int = 10) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    row = FindingException(
        project_id=world.project.id,
        check_type="sca",
        justification="Accepted while the handler is rewritten",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=world.stranger.id,
        approved_at=now,
        status="approved",
        expires_on=now.date() + timedelta(days=days),
        requested_at=now - timedelta(minutes=1),
        scope_kind="finding",
        security_finding_id=finding_id,
    )
    world.s.add(row)
    world.s.commit()
    world.set_finding(finding_id, active_exception_id=row.id)
    return row.id


async def scene(world: World, factory: async_sessionmaker[Any], *, excepted: bool = True) -> Scene:
    """An older scan of another commit with a release label, and the current
    scan of ``SHA`` whose one critical an exception releases (D4-10: the
    legacy fields still count it)."""
    older = scan_with_sha(world, OTHER_SHA, created_at=T0, scan_metadata={"release": "1.0"})
    world.link(world.persist(older))
    current = scan_with_sha(world, SHA, created_at=T0 + timedelta(hours=1))
    rows = world.persist(current)
    identities = world.link(rows)
    world.cut_over()
    # The catalog rows are shared by every test on this database, and another
    # one may have stamped a malicious verdict on them. The golden answers were
    # recorded with these components never assessed.
    world.s.execute(
        sa.update(ComponentVersion)
        .where(
            ComponentVersion.id.in_(
                sa.select(ScanComponent.component_version_id).where(
                    ScanComponent.scan_id.in_([older, current])
                )
            )
        )
        .values(
            malicious_state=None,
            malicious_id=None,
            malicious_source=None,
            malicious_evaluated_at=None,
        )
    )
    world.s.commit()
    if excepted:
        critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
        sca_exception(world, identities[critical])
    sibling = Project(
        team_id=world.group.id,
        name=f"S {world.suffix}",
        slug=f"s-{world.suffix.lower()}",
        visibility="team",
    )
    world.s.add(sibling)
    world.s.commit()
    _, key = await issue_key(factory, issuer=world.member, project_id=world.project.id)
    _, sibling_key = await issue_key(factory, issuer=world.member, project_id=sibling.id)
    return Scene(world, older, current, sibling.id, key, sibling_key)


# ---------------------------------------------------------------------------
# Golden: the switch off
# ---------------------------------------------------------------------------

_EVALUATED_AT = re.compile(r'"evaluated_at":"[^"]+"')


def _normalised(scene: Scene, text: str) -> str:
    replacements = {
        str(scene.project_id): "<project>",
        str(scene.older): "<older-scan>",
        str(scene.current): "<current-scan>",
        str(scene.sibling): "<sibling>",
        scene.world.suffix: "<suffix>",
        scene.world.suffix.lower(): "<suffix>",
    }
    for value, placeholder in replacements.items():
        text = text.replace(value, placeholder)
    return _EVALUATED_AT.sub('"evaluated_at":"<time>"', text)


def _golden_requests(s: Scene) -> list[tuple[str, dict[str, str], dict[str, str]]]:
    missing = str(uuid.uuid4())
    return [
        ("member", s.member(), {}),
        ("member-ref-main", s.member(), {"ref": "main"}),
        ("member-ref-elsewhere", s.member(), {"ref": "feature/none"}),
        ("member-current-scan", s.member(), {"scan_id": str(s.current)}),
        ("member-older-scan", s.member(), {"scan_id": str(s.older)}),
        ("member-release", s.member(), {"release": "1.0"}),
        ("member-commit", s.member(), {"commit_sha": SHA}),
        ("member-other-commit", s.member(), {"commit_sha": OTHER_SHA}),
        ("member-bad-commit", s.member(), {"commit_sha": "not-a-commit"}),
        (
            "member-older-scan-bad-commit",
            s.member(),
            {"scan_id": str(s.older), "commit_sha": "zz"},
        ),
        ("member-missing-scan", s.member(), {"scan_id": missing}),
        ("member-missing-release", s.member(), {"release": "9.9"}),
        ("key", s.api_key(), {}),
        ("key-older-scan", s.api_key(), {"scan_id": str(s.older)}),
        ("key-commit", s.api_key(), {"commit_sha": SHA}),
        ("sibling-key", s.other_key(), {}),
        ("sibling-key-bad-commit", s.other_key(), {"commit_sha": "zz"}),
        ("stranger", s.stranger(), {}),
        ("stranger-older-scan", s.stranger(), {"scan_id": str(s.older)}),
        ("anonymous", {}, {}),
        # Malformed values FastAPI refuses before the handler runs: 422 even
        # for callers outside the project, as on main (pre-existing).
        ("member-malformed-scan", s.member(), {"scan_id": "not-a-uuid"}),
        ("stranger-malformed-scan", s.stranger(), {"scan_id": "not-a-uuid"}),
        ("sibling-key-malformed-scan", s.other_key(), {"scan_id": "not-a-uuid"}),
        ("stranger-long-ref", s.stranger(), {"ref": "r" * 256}),
        ("stranger-long-release", s.stranger(), {"release": "v" * 101}),
        ("anonymous-malformed-scan", {}, {"scan_id": "not-a-uuid"}),
    ]


async def _snapshot(client: AsyncClient, s: Scene) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, headers, params in _golden_requests(s):
        response = await client.get(s.url, headers=headers, params=params)
        out[name] = {
            "status": response.status_code,
            "content_type": response.headers.get("content-type"),
            "body": _normalised(s, response.text),
        }
    return out


@pytest.mark.parametrize("setting", ["false", "", "no"])
async def test_the_switch_off_answers_as_before(
    world, db_factory, client, monkeypatch, setting: str
) -> None:
    monkeypatch.setenv("GATE_CHECKS_ENABLED", setting)
    s = await scene(world, db_factory)
    snapshot = await _snapshot(client, s)
    if os.getenv("UPDATE_GOLDEN") == "1" and setting == "false":
        GOLDEN.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
    expected = json.loads(GOLDEN.read_text())
    assert snapshot == expected


async def test_without_a_setting_the_answer_has_the_checks(world, db_factory, client) -> None:
    s = await scene(world, db_factory)
    body = (await get(client, s)).json()
    assert [c["check_type"] for c in body["checks"]] == CHECK_ORDER
    assert {"overall", "excepted_count"} <= set(body)
    older = await get(client, s, scan_id=str(s.older))
    assert (older.status_code, older.json()["type"]) == (422, NOT_SELECTABLE)


# ---------------------------------------------------------------------------
# The switch on
# ---------------------------------------------------------------------------

CHECK_ORDER = ["secret_detection", "sast", "sca", "container", "iac", "dast"]
NOT_SELECTABLE = "https://docs.trustedoss.io/errors/gate-scan-not-selectable"
INVALID_COMMIT = "https://docs.trustedoss.io/errors/invalid-commit-sha"
SEMGREP = fx.encode(fx.load(fx.SEMGREP))


@pytest.fixture
def on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")


async def get(
    client: AsyncClient, s: Scene, headers: dict[str, str] | None = None, **params: str
) -> Any:
    return await client.get(
        s.url, headers=s.member() if headers is None else headers, params=params
    )


def check(body: dict[str, Any], check_type: str) -> dict[str, Any]:
    return next(c for c in body["checks"] if c["check_type"] == check_type)


def policy(world: World, check_type: str, **values: Any) -> None:
    world.s.add(
        SecurityCheckPolicy(
            organization_id=world.group.organization_id,
            group_id=None,
            check_type=check_type,
            **values,
        )
    )
    world.s.commit()


def upload(world: World, data: bytes, *, commit_sha: str = SHA, **columns: Any) -> uuid.UUID:
    run_id = seed_upload(
        world.project.id,
        data,
        check_type="sast",
        commit_sha=commit_sha,
        received_at=T0 + timedelta(hours=2),
        **columns,
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


def _legacy(body: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in body.items() if k not in ("checks", "overall", "excepted_count")}


async def test_the_switch_on_adds_checks_and_keeps_every_legacy_field(
    world, db_factory, client, on
) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s)
    assert response.status_code == 200, response.text
    body = response.json()
    # D4-10: the exception releases the critical for the SCA check only.
    golden = json.loads(json.loads(GOLDEN.read_text())["member"]["body"])
    legacy = json.loads(_normalised(s, json.dumps(_legacy(body))))
    legacy["evaluated_at"] = "<time>"
    assert legacy == golden
    assert list(body)[: len(golden)] == list(golden)
    assert (body["gate"], body["critical_cve_count"]) == ("fail", 1)
    assert [c["check_type"] for c in body["checks"]] == CHECK_ORDER
    sca = check(body, "sca")
    assert (sca["state"], sca["verdict"], sca["decides_overall"]) == ("pass", "pass", True)
    assert (sca["excepted_count"], sca["excepted_counts"]["critical"]) == (1, 1)
    assert sca["blocking_count"] == 0 and sca["counts"]["critical"] == 0
    assert (sca["scan_id"], sca["commit_sha"], sca["sha_source"]) == (
        str(s.current),
        SHA,
        "ref_head",
    )
    assert sca["run_ids"] == [] and sca["reason_codes"] == []
    assert sca["policy"]["enforcement_mode"] == "block"
    assert sca["policy"]["sources"]["enforcement_mode"] == {
        "origin": "default",
        "group_id": None,
        "floored_group_id": None,
    }
    sast = check(body, "sast")
    # No upload for the scan's commit: a failed no_run, but SAST observes.
    assert (sast["state"], sast["verdict"], sast["decides_overall"]) == ("no_run", "fail", False)
    assert sast["commit_sha"] == SHA and sast["sha_source"] == "caller"
    assert sast["policy"]["commit_status_observe_reason"] == "no_protected_verdict_key"
    assert (body["overall"], body["excepted_count"]) == ("pass", 1)


async def test_overall_fails_on_a_failing_block_gate(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory, excepted=False)
    body = (await get(client, s)).json()
    assert check(body, "sca")["state"] == "violation"
    assert (body["overall"], body["excepted_count"]) == ("fail", 0)


async def test_a_warn_gate_never_fails_overall(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory, excepted=False)
    policy(world, "sca", enforcement_mode="warn")
    body = (await get(client, s)).json()
    sca = check(body, "sca")
    assert (sca["state"], sca["verdict"], sca["decides_overall"]) == ("violation", "fail", False)
    assert sca["policy"]["sources"]["enforcement_mode"]["origin"] == "organization"
    assert body["overall"] == "pass"
    assert body["gate"] == "fail"


async def test_an_observe_upload_gate_never_fails_overall_and_block_does(
    world, db_factory, client, on
) -> None:
    s = await scene(world, db_factory)
    run_id = upload(world, SEMGREP)
    policy(world, "sast", block_severity="high")
    body = (await get(client, s, commit_sha=SHA)).json()
    sast = check(body, "sast")
    assert (sast["state"], sast["decides_overall"]) == ("violation", False)
    assert sast["run_ids"] == [str(run_id)] and sast["blocking_count"] == 3
    assert body["overall"] == "pass"

    world.s.execute(
        sa.update(SecurityCheckPolicy)
        .where(
            SecurityCheckPolicy.organization_id == world.group.organization_id,
            SecurityCheckPolicy.check_type == "sast",
        )
        .values(enforcement_mode="block")
    )
    world.s.commit()
    body = (await get(client, s, commit_sha=SHA)).json()
    assert check(body, "sast")["decides_overall"] is True
    assert body["overall"] == "fail"


async def test_a_pending_block_gate_makes_overall_pending(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    policy(world, "sast", enforcement_mode="block", missing_run_mode="pending")
    body = (await get(client, s, commit_sha=SHA)).json()
    assert check(body, "sca")["verdict"] == "pass"
    assert (check(body, "sast")["state"], check(body, "sast")["verdict"]) == ("no_run", "pending")
    assert body["overall"] == "pending"


async def test_fail_wins_over_pending(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory, excepted=False)
    policy(world, "sast", enforcement_mode="block", missing_run_mode="pending")
    body = (await get(client, s, commit_sha=SHA)).json()
    assert check(body, "sast")["verdict"] == "pending"
    assert body["overall"] == "fail"


async def test_a_commit_judges_the_scan_of_that_commit(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory, excepted=False)
    body = (await get(client, s, commit_sha=OTHER_SHA)).json()
    sca = check(body, "sca")
    assert (sca["scan_id"], sca["commit_sha"], sca["state"]) == (
        str(s.older),
        OTHER_SHA,
        "violation",
    )
    assert body["overall"] == "fail"
    # The legacy fields still read the current scan.
    assert body["scan_id"] == str(s.current)


async def test_a_commit_without_a_scan_is_no_run(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    body = (await get(client, s, commit_sha="c" * 40)).json()
    assert (check(body, "sca")["state"], check(body, "sca")["verdict"]) == ("no_run", "fail")
    assert body["overall"] == "fail"


async def test_a_ref_without_a_scan_does_not_borrow_the_main_line(
    world, db_factory, client, on
) -> None:
    s = await scene(world, db_factory)
    body = (await get(client, s, ref="feature/none")).json()
    assert body["gate"] == "pass" and body["scan_id"] is None
    assert check(body, "sca")["state"] == "no_run"
    assert body["overall"] == "fail"


@pytest.mark.parametrize(
    "value",
    ["c" * 40, "C" * 40, "d" * 64, f"  {'e' * 40}  "],
)
async def test_a_full_commit_is_accepted(world, db_factory, client, on, value: str) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, commit_sha=value)
    assert response.status_code == 200, response.text
    assert check(response.json(), "sast")["commit_sha"] == value.strip().lower()


@pytest.mark.parametrize("value", ["zz", "c" * 39, "c" * 41, "c" * 63, "g" * 40, "", "c" * 7])
async def test_a_malformed_commit_is_a_422(world, db_factory, client, on, value: str) -> None:
    s = await scene(world, db_factory)
    for headers in (s.member(), s.api_key()):
        response = await get(client, s, headers, commit_sha=value)
        assert response.status_code == 422, response.text
        assert response.headers["content-type"].startswith("application/problem+json")
        assert response.json()["type"] == INVALID_COMMIT


async def test_the_commit_is_checked_before_a_missing_scan(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, commit_sha="zz", scan_id=str(uuid.uuid4()))
    assert (response.status_code, response.json()["type"]) == (422, INVALID_COMMIT)


# ---------------------------------------------------------------------------
# Which scan a caller may pin (4-08 review item 8)
# ---------------------------------------------------------------------------


async def test_an_older_scan_alone_is_refused(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    for headers in (s.member(), s.api_key()):
        response = await get(client, s, headers, scan_id=str(s.older))
        assert response.status_code == 422, response.text
        assert response.headers["content-type"].startswith("application/problem+json")
        assert response.json()["type"] == NOT_SELECTABLE


async def test_an_older_release_is_refused_like_its_scan(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, release="1.0")
    assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)
    response = await get(client, s, release="1.0", commit_sha=OTHER_SHA)
    assert response.status_code == 200, response.text
    assert check(response.json(), "sca")["scan_id"] == str(s.older)


@pytest.mark.parametrize("checks", ["true", "false"])
async def test_what_a_pinned_ci_job_asks_is_answered_for_its_scan(
    world, db_factory, client, monkeypatch, checks: str
) -> None:
    """The CI templates send ref, scan_id and commit_sha together. The scan is
    not the ref's current result, as a merged result's never is."""
    monkeypatch.setenv("GATE_CHECKS_ENABLED", checks)
    s = await scene(world, db_factory)
    response = await get(
        client, s, s.api_key(), ref="main", scan_id=str(s.older), commit_sha=OTHER_SHA
    )
    assert response.status_code == 200, response.text
    assert response.json()["scan_id"] == str(s.older)


async def test_an_older_scan_of_another_commit_is_refused(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, scan_id=str(s.older), commit_sha=SHA)
    assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)


async def test_an_older_scan_of_the_given_commit_is_accepted(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, s.api_key(), scan_id=str(s.older), commit_sha=OTHER_SHA)
    assert response.status_code == 200, response.text
    body = response.json()
    assert check(body, "sca")["scan_id"] == str(s.older) and body["scan_id"] == str(s.older)


async def test_the_current_scan_is_accepted_and_names_a_commit_mismatch(
    world, db_factory, client, on
) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, scan_id=str(s.current))
    assert response.status_code == 200, response.text
    assert check(response.json(), "sca")["state"] == "pass"
    response = await get(client, s, scan_id=str(s.current), commit_sha=OTHER_SHA)
    assert response.status_code == 200, response.text
    sca = check(response.json(), "sca")
    assert (sca["state"], sca["verdict"]) == ("baseline_sha_mismatch", "fail")


async def test_a_refs_current_scan_is_accepted_with_that_ref(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    branch = world.scan(ref="feature/x")
    response = await get(client, s, scan_id=str(branch), ref="feature/x")
    assert response.status_code == 200, response.text
    assert check(response.json(), "sca")["scan_id"] == str(branch)
    # Without the ref it is not the project's current result (the main line is).
    response = await get(client, s, scan_id=str(branch))
    assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)


async def test_a_scan_with_no_recorded_commit_matches_no_commit(
    world, db_factory, client, on
) -> None:
    s = await scene(world, db_factory)
    unpinned = scan_with_sha(world, None, created_at=T0 - timedelta(hours=1))
    response = await get(client, s, scan_id=str(unpinned), commit_sha=SHA)
    assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)
    response = await get(client, s, scan_id=str(unpinned))
    assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)


async def test_a_missing_scan_is_still_a_404(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, scan_id=str(uuid.uuid4()))
    assert response.status_code == 404
    assert response.json()["title"] == "Scan Snapshot Not Found"


# ---------------------------------------------------------------------------
# Callers
# ---------------------------------------------------------------------------


async def test_a_project_key_reads_the_checks(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, s.api_key(), commit_sha=SHA)
    assert response.status_code == 200, response.text
    assert [c["check_type"] for c in response.json()["checks"]] == CHECK_ORDER


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"commit_sha": "zz"},
        {"commit_sha": SHA},
        {"scan_id": "older"},
        {"scan_id": "missing"},
        {"scan_id": "not-a-uuid"},
        {"ref": "r" * 256},
        {"release": "v" * 101},
        {"scan_id": "not-a-uuid", "commit_sha": "zz", "ref": "r" * 256},
    ],
)
@pytest.mark.parametrize("who", ["stranger", "sibling-key"])
async def test_callers_outside_the_project_get_the_projects_404_first(
    world, db_factory, client, on, params: dict[str, str], who: str
) -> None:
    s = await scene(world, db_factory)
    resolved = {
        k: {"older": str(s.older), "missing": str(uuid.uuid4())}.get(v, v)
        for k, v in params.items()
    }
    headers = s.stranger() if who == "stranger" else s.other_key()
    response = await get(client, s, headers, **resolved)
    assert response.status_code == 404, response.text
    assert response.json()["title"] == "Project Not Found"


@pytest.mark.parametrize(
    "params", [{"scan_id": "not-a-uuid"}, {"ref": "r" * 256}, {"release": "v" * 101}]
)
async def test_a_reader_still_gets_the_validation_422(
    world, db_factory, client, on, params: dict[str, str]
) -> None:
    s = await scene(world, db_factory)
    for headers in (s.member(), s.api_key()):
        response = await get(client, s, headers, **params)
        assert response.status_code == 422, response.text
        assert response.json()["title"] == "Validation Error"


async def test_an_anonymous_caller_is_a_401(world, db_factory, client, on) -> None:
    s = await scene(world, db_factory)
    response = await get(client, s, {}, commit_sha="zz", scan_id=str(s.older))
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# The snapshot
# ---------------------------------------------------------------------------


async def test_the_snapshot_starts_on_a_session_with_no_transaction(
    world, db_factory, client, on, monkeypatch
) -> None:
    """Why ``SnapshotNotFresh`` cannot reach the client: the route commits
    the access checks' transaction and runs no statement before the
    snapshot, so the session has none open when the snapshot starts."""
    from api.v1 import policy_gate as route
    from services import gate_checks

    seen: list[bool] = []

    def watching(session: Any) -> Any:
        seen.append(session.in_transaction())
        return gate_checks.checks_snapshot(session)

    s = await scene(world, db_factory)
    monkeypatch.setattr(route, "checks_snapshot", watching)
    for headers in (s.member(), s.api_key()):
        assert (await get(client, s, headers, commit_sha=SHA)).status_code == 200
    assert seen == [False, False]


async def test_gate_and_checks_read_one_snapshot(
    world, db_factory, client, on, monkeypatch
) -> None:
    """A scan finishing after the legacy fields were read is seen neither by
    them nor by ``checks``: both read the current scan of the snapshot."""
    from services import policy_gate as gate_service
    from services import stated_gate

    s = await scene(world, db_factory)
    landed: list[uuid.UUID] = []

    async def then_a_scan_lands(*args: Any, **kwargs: Any) -> Any:
        result = await gate_service.evaluate_gate(*args, **kwargs)
        newer = scan_with_sha(world, "f" * 40, created_at=T0 + timedelta(hours=5))
        world.link(world.persist(newer))
        landed.append(newer)
        return result

    monkeypatch.setattr(stated_gate, "evaluate_gate", then_a_scan_lands)
    body = (await get(client, s)).json()
    assert landed
    assert body["scan_id"] == check(body, "sca")["scan_id"] == str(s.current)
    assert check(body, "sca")["state"] == "pass"
    # Outside the snapshot the new scan is the current result.
    monkeypatch.undo()
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    after = (await get(client, s)).json()
    assert after["scan_id"] == check(after, "sca")["scan_id"] == str(landed[0])


async def test_a_pin_is_judged_in_the_snapshot_it_is_evaluated_in(
    world, db_factory, client, on, monkeypatch
) -> None:
    """The pin check and the evaluation share the snapshot: a newer scan of
    the same commit landing between them changes neither."""
    from services import policy_gate as gate_service
    from services import stated_gate

    s = await scene(world, db_factory)

    async def then_a_scan_lands(*args: Any, **kwargs: Any) -> Any:
        result = await gate_service.evaluate_gate(*args, **kwargs)
        world.link(
            world.persist(scan_with_sha(world, OTHER_SHA, created_at=T0 + timedelta(hours=5)))
        )
        return result

    monkeypatch.setattr(stated_gate, "evaluate_gate", then_a_scan_lands)
    response = await get(client, s, scan_id=str(s.older), commit_sha=OTHER_SHA)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["scan_id"] == check(body, "sca")["scan_id"] == str(s.older)
    # Afterwards the older scan is no longer the newest of its commit.
    monkeypatch.undo()
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    again = await get(client, s, scan_id=str(s.older), commit_sha=OTHER_SHA)
    assert (again.status_code, again.json()["type"]) == (422, NOT_SELECTABLE)


# ---------------------------------------------------------------------------
# An older scan of the same commit (review item 1)
# ---------------------------------------------------------------------------

SHA2 = hashlib.sha1(b"4-09 same commit twice").hexdigest()


async def test_only_the_newest_scan_of_a_commit_may_be_pinned(
    world, db_factory, client, on, monkeypatch
) -> None:
    s = await scene(world, db_factory, excepted=False)
    passing = scan_with_sha(
        world, SHA2, created_at=T0 + timedelta(hours=2), scan_metadata={"release": "2.0"}
    )
    blocking = scan_with_sha(world, SHA2, created_at=T0 + timedelta(hours=3))
    world.link(world.persist(blocking))
    later = scan_with_sha(world, "a" * 40, created_at=T0 + timedelta(hours=4))
    # The older scan alone passes: what a stale pin would have bought.
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "false")
    assert (await get(client, s, scan_id=str(passing))).json()["gate"] == "pass"
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    for headers in (s.member(), s.api_key()):
        for params in (
            {"scan_id": str(passing), "commit_sha": SHA2},
            {"release": "2.0", "commit_sha": SHA2},
        ):
            response = await get(client, s, headers, **params)
            assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)
    # The newest scan of the commit is accepted although it is not current.
    response = await get(client, s, scan_id=str(blocking), commit_sha=SHA2)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["scan_id"] == check(body, "sca")["scan_id"] == str(blocking)
    assert check(body, "sca")["state"] == "violation" and body["overall"] == "fail"
    # Without a pin the commit is judged on that same scan.
    body = (await get(client, s, commit_sha=SHA2)).json()
    assert check(body, "sca")["scan_id"] == str(blocking)
    assert later != blocking


async def test_a_malformed_project_id_is_still_the_validation_422(
    world, db_factory, client, on
) -> None:
    s = await scene(world, db_factory)
    response = await client.get(
        "/v1/projects/not-a-uuid/gate-result", headers=s.member(), params={"scan_id": "x"}
    )
    assert response.status_code == 422
    assert response.json()["title"] == "Validation Error"


async def test_the_access_probe_hides_nothing_without_a_caller(world, db_factory, on) -> None:
    """The auth dependency answers 401 before validation, so the probe never
    meets an anonymous caller; if it did, it would leave the 422 alone."""
    from starlette.requests import Request

    from api.v1.policy_gate import _project_hidden

    s = await scene(world, db_factory)
    app = build_app()
    request = Request(
        {
            "type": "http",
            "app": app,
            "method": "GET",
            "path": s.url,
            "headers": [],
            "query_string": b"",
            "path_params": {"project_id": str(s.project_id)},
        }
    )
    try:
        assert await _project_hidden(request) is None
        member = Request(
            {
                **request.scope,
                "headers": [(b"authorization", s.member()["authorization"].encode())],
            }
        )
        assert await _project_hidden(member) is None
        stranger = Request(
            {
                **request.scope,
                "headers": [(b"authorization", s.stranger()["authorization"].encode())],
            }
        )
        hidden = await _project_hidden(stranger)
        assert hidden is not None and hidden.status_code == 404
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()


async def test_a_scan_landing_before_the_snapshot_is_seen_by_the_pin_check(
    world, db_factory, client, on, monkeypatch
) -> None:
    """A newer scan of the pinned commit committed just before the snapshot
    starts makes the pin stale: the pin check reads the snapshot the
    evaluation reads, so it refuses instead of judging the older scan."""
    from api.v1 import policy_gate as route
    from services import gate_checks

    s = await scene(world, db_factory)

    def landing_first(session: Any) -> Any:
        scan_with_sha(world, OTHER_SHA, created_at=T0 + timedelta(hours=5))
        return gate_checks.checks_snapshot(session)

    monkeypatch.setattr(route, "checks_snapshot", landing_first)
    response = await get(client, s, scan_id=str(s.older), commit_sha=OTHER_SHA)
    assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)


async def test_one_request_evaluates_the_gate_once(world, db_factory, client, on, monkeypatch):
    """The checks take the answer ``gate`` was made from, and only when it is
    about the scan they judge."""
    s = await scene(world, db_factory)
    asked: list[uuid.UUID | None] = []

    def counted(original: Any) -> Any:
        async def evaluate(session: Any, project_id: uuid.UUID, **kw: Any) -> Any:
            asked.append(kw.get("scan_id"))
            return await original(session, project_id, **kw)

        return evaluate

    monkeypatch.setattr(stated_gate, "evaluate_gate", counted(stated_gate.evaluate_gate))
    monkeypatch.setattr(gate_checks, "evaluate_gate", counted(gate_checks.evaluate_gate))
    response = await client.get(s.url, headers=s.member())
    assert response.status_code == 200 and "checks" in response.json()
    assert len(asked) == 1

    async with db_factory() as session:
        older = await evaluate_gate(session, s.project_id, scan_id=s.older)
    asked.clear()
    async with db_factory() as session, gate_checks.checks_snapshot(session):
        evaluation = await gate_checks.evaluate_checks_in_snapshot(
            session, s.project_id, scan_id=s.current, evaluated=older
        )
    assert asked == [s.current]
    (sca,) = [check for check in evaluation.checks if check.check_type == "sca"]
    assert sca.gate_result is not None and sca.gate_result.scan_id == s.current
