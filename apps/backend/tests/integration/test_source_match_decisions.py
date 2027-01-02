# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Decisions about a source match review: who may, in what order it is refused,
what is pinned, and that a row cannot be changed. The reviews are stored by the
real save step from output of the published engine."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

import core.db
from core.audit import install_audit_listeners
from core.config import database_url
from core.db import sync_session_scope
from core.security import CurrentUser
from models import Project, Scan, Team, User
from models.auth import AuditLog
from models.source_match import (
    SourceMatchBundle,
    SourceMatchDecision,
    SourceMatchEvidence,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from scripts.anonymise_user import anonymise
from services import change_request_service, source_match_decisions
from services.source_match_access import (
    SourceMatchConflict,
    SourceMatchError,
    SourceMatchFilesDeleted,
    SourceMatchForbidden,
    SourceMatchInvalid,
    SourceMatchReviewNotFound,
    SourceMatchStale,
)
from services.source_match_decisions import (
    DecisionInput,
    current_decisions,
    decision_document,
    pinned_parts,
    save_decisions,
)
from services.source_match_files import PORTAL_BEFORE_NAME, repository_digest, review_dir
from services.source_match_items import MAX_HASHED_BYTES
from services.source_match_retention import sweep
from services.user_anonymisation_service import approve, open_request
from tasks import source_match_result
from tasks._scan_pipeline import mark_succeeded
from tasks.bomlens_result import apply_bomlens_result
from tasks.source_match_result import judge_source_match
from tests._db_required import migrate_to_head, no_app_role
from tests._helpers import make_membership, make_user, principal_for
from tests._source_match_settings import one_registration, register  # noqa: F401
from tests._source_match_world import MatchWorld, remove_worlds

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

MATCH = Path(__file__).resolve().parents[1] / "fixtures" / "bomlens-match"
JUDGE = partial(judge_source_match, generation=1, host="match.example.com")
ALPHA = "pkg:github/example/alpha"
OPENSSL = "pkg:github/openssl/openssl"
OURS = partial(DecisionInput, decision="ours", reason="we wrote it")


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


def _scan(
    world: MatchWorld, case: str, ref: str | None = "main", *, hour: int = 0, **more: Any
) -> uuid.UUID:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCH / case, folder)
    scan_id = world.start_scan(ref, hour=hour)
    more.setdefault("repository_sha256", repository_digest(None))
    apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE, **more)
    mark_succeeded(scan_id)
    return scan_id


def _review(world: MatchWorld, scan_id: uuid.UUID) -> uuid.UUID:
    review = world.review(scan_id)
    assert review is not None
    return review.id


def _set(model: Any, where: Any, **values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(sa.update(model).where(where).values(**values))
        session.commit()


def _items(review_id: uuid.UUID) -> dict[str, SourceMatchItem]:
    with sync_session_scope() as session:
        rows = session.scalars(
            select(SourceMatchItem).where(SourceMatchItem.review_id == review_id)
        ).all()
        session.expunge_all()
        return {row.name: row for row in rows}


def _rows(world: MatchWorld) -> list[SourceMatchDecision]:
    with sync_session_scope() as session:
        rows = session.scalars(
            select(SourceMatchDecision)
            .where(SourceMatchDecision.project_id == world.project_id)
            .order_by(SourceMatchDecision.sequence)
        ).all()
        session.expunge_all()
        return list(rows)


async def _person(session: Any, world: MatchWorld, role: str | None) -> CurrentUser:
    user = await make_user(session, is_superuser=role == "super_admin")
    team = await session.scalar(
        select(Team).join(Project, Project.team_id == Team.id).where(Project.id == world.project_id)
    )
    if role in (None, "super_admin"):
        return principal_for(user)
    await make_membership(session, user=user, team=team, role=role)
    return principal_for(user, team_ids=[team.id], team_roles={team.id: str(role)})


async def _register(session: Any) -> None:
    admin = principal_for(await make_user(session, is_superuser=True))
    await register(session, admin, apply_to="all")


async def _refusal(call: Any) -> SourceMatchError:
    with pytest.raises(SourceMatchError) as info:
        await call
    return info.value


def _save(
    session: Any,
    actor: CurrentUser,
    world: MatchWorld,
    review_id: uuid.UUID,
    *entries: DecisionInput,
    expected: str = "1.0",
) -> Any:
    return save_decisions(
        session,
        actor,
        world.project_id,
        review_id=review_id,
        expected=expected,
        entries=entries,
    )


# ---------------------------------------------------------------------------
# Who, and in what order
# ---------------------------------------------------------------------------

CALLERS = {
    None: SourceMatchReviewNotFound,
    "viewer": SourceMatchForbidden,
    "key": SourceMatchForbidden,
    "developer": None,
    "group_admin": None,
    "super_admin": None,
}
STATES: dict[str, type[SourceMatchError] | None] = {
    "ready": None,
    "replaced": SourceMatchConflict,
    "files deleted": SourceMatchFilesDeleted,
    "item blocked": SourceMatchConflict,
    "stale tag": SourceMatchStale,
    "wrong input": SourceMatchInvalid,
    "no such item": SourceMatchReviewNotFound,
}


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("caller", CALLERS)
async def test_who_may_decide_is_answered_before_the_state(
    db_factory: Any, world: MatchWorld, caller: str | None, state: str
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    entry, tag = OURS(ALPHA), "1.0"
    if state == "replaced":
        _scan(world, "contest", hour=1)
    elif state == "files deleted":
        _set(SourceMatchReview, SourceMatchReview.id == review_id, files_deleted_at=sa.func.now())
    elif state == "item blocked":
        _set(SourceMatchItem, SourceMatchItem.review_id == review_id, blocked="no_key")
        # Outranks both of what follows it.
        entry, tag = replace(entry, reason=None), "9.9"
    elif state == "stale tag":
        entry, tag = replace(entry, reason=None), "1.7"
    elif state == "wrong input":
        entry = replace(entry, reason=" \n ")
    elif state == "no such item":
        entry = OURS("pkg:github/example/other")
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer" if caller == "key" else caller)
        if caller == "key":
            actor = replace(actor, via_api_key=True)
        # Where both are missing the two cannot be told apart.
        expected = STATES[state] if state == "no such item" else CALLERS[caller] or STATES[state]
        call = _save(session, actor, world, review_id, entry, expected=tag)
        if expected is None:
            assert (await call).etag == "1.1"
        else:
            assert type(await _refusal(call)) is expected
    assert len(_rows(world)) == (expected is None)


async def test_what_is_not_there_reads_the_same_whatever_is_missing(
    db_factory: Any, world: MatchWorld, sync_session: Session
) -> None:
    """An item number of another project's review, that review, and an outsider."""
    other = MatchWorld(sync_session, world.folder, default_branch="main")
    here, there = (_review(w, _scan(w, "contest")) for w in (world, other))
    _set(
        SourceMatchItem,
        sa.and_(SourceMatchItem.review_id == there, SourceMatchItem.name == "alpha"),
        item_number="pkg:github/example/theirs",
    )
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        stranger = await _person(session, world, None)
        refusals = [
            await _refusal(call)
            for call in (
                _save(session, actor, world, here, OURS("pkg:github/example/theirs")),
                _save(session, actor, world, there, OURS("pkg:github/example/theirs")),
                _save(session, actor, other, there, OURS("pkg:github/example/theirs")),
                _save(session, stranger, world, here, OURS(ALPHA)),
                _save(session, actor, world, uuid.uuid4(), OURS(ALPHA)),
            )
        ]
    assert {(type(r), str(r)) for r in refusals} == {
        (SourceMatchReviewNotFound, str(refusals[0]))
    }
    assert _rows(world) == _rows(other) == []


async def test_a_role_that_was_lost_during_the_wait_counts(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        principal_of = change_request_service.principal_of

        async def demoted(of: Any, user_id: uuid.UUID) -> Any:
            await of.execute(
                sa.text("UPDATE memberships SET role = 'viewer' WHERE user_id = :u"),
                {"u": user_id},
            )
            return await principal_of(of, user_id)

        monkeypatch.setattr(change_request_service, "principal_of", demoted)
        refusal = await _refusal(_save(session, actor, world, review_id, OURS(ALPHA)))
    assert type(refusal) is SourceMatchForbidden and _rows(world) == []


# ---------------------------------------------------------------------------
# The state
# ---------------------------------------------------------------------------


async def _reason(db_factory: Any, world: MatchWorld, review_id: uuid.UUID, item: str) -> str:
    async with db_factory() as session:
        actor = await _person(session, world, "developer")
        refusal = await _refusal(_save(session, actor, world, review_id, OURS(item)))
    assert isinstance(refusal, SourceMatchConflict), refusal
    assert _rows(world) == []
    return refusal.reason


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("switched off", "matching_off"),
        ("no registration", "matching_off"),
        ("another registration", "rescan_needed"),
        ("scan deleted", "rescan_needed"),
        ("a review of an older release", "rescan_needed"),
        ("too large", "review_too_large"),
        ("no ref", "ref_unreadable"),
    ],
)
async def test_a_state_that_does_not_allow_it(
    db_factory: Any, world: MatchWorld, change: str, reason: str
) -> None:
    scan_id = _scan(world, "contest")
    review_id = _review(world, scan_id)
    of_review = SourceMatchReview.id == review_id
    async with db_factory() as session:
        if change != "no registration":
            await _register(session)
    if change == "switched off":
        _set(Project, Project.id == world.project_id, default_branch=None)
    elif change == "another registration":
        _set(SourceMatchResult, SourceMatchResult.scan_id == scan_id, generation=7)
    elif change == "scan deleted":
        with sync_session_scope() as session:
            session.execute(sa.delete(Scan).where(Scan.id == scan_id))
            session.commit()
    elif change == "a review of an older release":
        review = world.review(scan_id)
        assert review is not None
        files = {k: v for k, v in review.files.items() if k != PORTAL_BEFORE_NAME}
        _set(SourceMatchReview, of_review, files=files)
    elif change == "too large":
        _set(SourceMatchReview, of_review, problem="too_large")
    elif change == "no ref":
        _set(SourceMatchReview, of_review, ref=None, origin="unreadable")
    assert await _reason(db_factory, world, review_id, ALPHA) == reason


@pytest.mark.parametrize("problem", ["too_large", "unreadable"])
async def test_a_review_without_items_says_why(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch, problem: str
) -> None:
    """As the save step leaves one it could not read. Scanning again does not help."""
    if problem == "too_large":
        monkeypatch.setattr(source_match_result, "MAX_QUEUE_BYTES", 1)
    else:

        def unreadable(*_: Any) -> Any:
            raise ValueError

        monkeypatch.setattr(source_match_result, "read_items", unreadable)
    review = world.review(_scan(world, "contest"))
    assert review is not None
    assert (review.problem, _items(review.id)) == (problem, {})
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        refusal = await _refusal(_save(session, actor, world, review.id))
    assert isinstance(refusal, SourceMatchConflict)
    assert refusal.reason == f"review_{problem}"


async def test_a_file_the_engine_saw_in_part_cannot_be_decided(
    db_factory: Any, world: MatchWorld, tmp_path: Path
) -> None:
    source = tmp_path / "source" / "src" / "big"
    source.mkdir(parents=True)
    with open(source / "a.c", "wb") as file:
        file.truncate(MAX_HASHED_BYTES + 1)
    (source / "b.c").write_bytes(b"x")
    scan_id = _scan(world, "large-file", source_dir=tmp_path / "source")
    async with db_factory() as session:
        await _register(session)
    reason = await _reason(
        db_factory, world, _review(world, scan_id), "pkg:github/example/big"
    )
    assert reason == "item_file_too_large"


@pytest.mark.parametrize("key", ["", ":all"])
async def test_a_file_without_a_key_cannot_be_decided(
    db_factory: Any, world: MatchWorld, key: str
) -> None:
    def rewrite(folder: Path) -> None:
        path = folder / "demo_1.0.0_vendored_review.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        for item in document["items"]:
            for file in item["files"]:
                if file["path"] == "src/shared/x.c":
                    file["rkey"] = key
        data = json.dumps(document).encode()
        path.write_bytes(data)
        manifest_path = folder / "bomlens-result.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for output in manifest["outputs"]:
            if output["path"] == path.name:
                output.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCH / "contest", folder)
    rewrite(folder)
    scan_id = world.start_scan("main")
    apply_bomlens_result(
        scan_uuid=scan_id,
        output_dir=folder,
        judge_source_match=JUDGE,
        repository_sha256=repository_digest(None),
    )
    mark_succeeded(scan_id)
    review_id = _review(world, scan_id)
    contest = _items(review_id)["src/shared/x.c"].item_number
    async with db_factory() as session:
        await _register(session)
    assert await _reason(db_factory, world, review_id, contest) == "item_no_key"
    # Its library cannot be pinned either: it would lose that file too.
    assert await _reason(db_factory, world, review_id, ALPHA) == "item_no_key"


async def test_two_places_with_other_libraries(db_factory: Any, world: MatchWorld) -> None:
    review_id = _review(world, _scan(world, "contest-uneven"))
    (item,) = _items(review_id).values()
    async with db_factory() as session:
        await _register(session)
    reason = await _reason(db_factory, world, review_id, item.item_number)
    assert reason == "item_candidates_differ"


# ---------------------------------------------------------------------------
# The input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "field"),
    [
        (DecisionInput(OPENSSL, "origin", "x"), "decision"),
        (DecisionInput(OPENSSL, "other", "x"), "decision"),
        (DecisionInput(OPENSSL, "ours"), "reason"),
        (DecisionInput(OPENSSL, "coincidence", "\u00a0"), "reason"),
        (DecisionInput(OPENSSL, "ours", "a\x00b"), "reason"),
        (DecisionInput(OPENSSL, "ours", "a\x1b[31mb"), "reason"),
        (DecisionInput(OPENSSL, "ours", "a\u202eb"), "reason"),
        (DecisionInput(OPENSSL, "ours", "a\ud800b"), "reason"),
        (DecisionInput(OPENSSL, "ours", "x" * 2001), "reason"),
        (DecisionInput(OPENSSL, "ours", "x", "lodash"), "declared_as"),
        (DecisionInput(OPENSSL, "declared"), "declared_as"),
        (DecisionInput(OPENSSL, "declared", None, "x" * 501), "declared_as"),
        (DecisionInput(OPENSSL, "declared", None, "not-there"), "declared_as"),
        # A library of the match is not a declared package.
        (DecisionInput(OPENSSL, "declared", None, "openssl"), "declared_as"),
    ],
)
async def test_input_that_is_refused(
    db_factory: Any, world: MatchWorld, entry: DecisionInput, field: str
) -> None:
    review_id = _review(world, _scan(world, "matched"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        refusal = await _refusal(_save(session, actor, world, review_id, entry))
    assert isinstance(refusal, SourceMatchInvalid) and refusal.field == field
    assert _rows(world) == []


async def test_a_contested_file_is_not_a_declared_package(
    db_factory: Any, world: MatchWorld
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    contest = _items(review_id)["src/shared/x.c"].item_number
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        entry = DecisionInput(contest, "declared", None, "lodash")
        refusal = await _refusal(_save(session, actor, world, review_id, entry))
    assert isinstance(refusal, SourceMatchInvalid) and refusal.field == "decision"


async def test_how_many_at_once(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    contest = _items(review_id)["src/shared/x.c"].item_number
    monkeypatch.setattr(source_match_decisions, "MAX_AT_ONCE", 2)
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        third = DecisionInput(_items(review_id)["src/shared/y.c"].item_number, "later")
        for entries in (
            (),
            (OURS(ALPHA), OURS(ALPHA)),
            (OURS(ALPHA), OURS(contest), third),
        ):
            refusal = await _refusal(_save(session, actor, world, review_id, *entries))
            assert isinstance(refusal, SourceMatchInvalid) and refusal.field == "decisions"
        saved = await _save(session, actor, world, review_id, OURS(ALPHA), OURS(contest))
    assert saved.etag == "1.2"


async def test_together_they_fit_the_engines_file(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    contest = _items(review_id)["src/shared/x.c"].item_number
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, review_id, OURS(ALPHA))
        size = len(decision_document(_rows(world)))
        monkeypatch.setattr(source_match_decisions, "MAX_DOCUMENT_BYTES", size + 10)
        refusal = await _refusal(
            _save(session, actor, world, review_id, OURS(contest), expected="1.1")
        )
        assert isinstance(refusal, SourceMatchConflict) and len(_rows(world)) == 1
        assert refusal.reason == "too_many_decisions"
        # One that takes the place of another adds nothing.
        await _save(session, actor, world, review_id, OURS(ALPHA), expected="1.1")
    assert len(_rows(world)) == 2


async def test_together_they_are_no_more_than_can_be_read(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    contest = _items(review_id)["src/shared/x.c"].item_number
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, review_id, OURS(ALPHA))
        size = await session.scalar(
            select(
                sa.func.octet_length(sa.cast(SourceMatchDecision.files, sa.Text))
                + sa.func.octet_length(sa.cast(SourceMatchDecision.premises, sa.Text))
            ).where(SourceMatchDecision.project_id == world.project_id)
        )
        await session.rollback()
        # As much as a preview would keep of the one, which is more than the row has.
        parts = pinned_parts(_rows(world))
        size = max(size, len(parts[0]) + len(json.dumps(parts[1], ensure_ascii=False)))
        monkeypatch.setattr(source_match_decisions, "MAX_TOTAL_BYTES", size)
        refusal = await _refusal(
            _save(session, actor, world, review_id, OURS(contest), expected="1.1")
        )
        assert isinstance(refusal, SourceMatchConflict)
        assert refusal.reason == "too_many_decisions" and len(_rows(world)) == 1
        # What another decision has replaced no longer counts.
        await _save(session, actor, world, review_id, OURS(ALPHA), expected="1.1")
        # Nor is one more than a preview would keep, though the row is less.
        monkeypatch.setattr(source_match_decisions, "MAX_TOTAL_BYTES", size - 1)
        refusal = await _refusal(
            _save(session, actor, world, review_id, OURS(ALPHA), expected="1.2")
        )
        assert isinstance(refusal, SourceMatchConflict)
        assert refusal.reason == "too_many_decisions"
    assert len(_rows(world)) == 2


@pytest.mark.parametrize("name", ["MAX_TOTAL_BYTES", "MAX_DOCUMENT_BYTES"])
async def test_a_decision_can_be_taken_back_over_the_limit(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """Also one the latest review has no item for, and only by who may decide."""
    review_id = _review(world, _scan(world, "contest"))
    contest = _items(review_id)["src/shared/x.c"].item_number
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, review_id, OURS(ALPHA), OURS(contest))
        later = _review(world, _scan(world, "matched", hour=1))
        monkeypatch.setattr(source_match_decisions, name, 10)
        back = [DecisionInput(x, "later") for x in (ALPHA, contest)]
        viewer = await _person(session, world, "viewer")
        refusal = await _refusal(_save(session, viewer, world, later, *back, expected="1.2"))
        assert isinstance(refusal, SourceMatchForbidden)
        read: list[str] = []

        def note(_c: Any, _cursor: Any, statement: str, *_: Any) -> None:
            if statement.startswith("SELECT source_match_decisions."):
                read.append(statement)

        sa.event.listen(sa.Engine, "before_cursor_execute", note)
        try:
            await _save(session, actor, world, later, *back, expected="1.2")
        finally:
            sa.event.remove(sa.Engine, "before_cursor_execute", note)
    assert [row.decision for row in _rows(world)] == ["ours", "ours", "later", "later"]
    # Only the library is read of what they pinned.
    assert read and not any(re.search(r"\.files|\.premises(?! ->>)", x) for x in read)


# ---------------------------------------------------------------------------
# What is stored
# ---------------------------------------------------------------------------


async def test_what_a_decision_pins(db_factory: Any, world: MatchWorld) -> None:
    review_id = _review(world, _scan(world, "contest"))
    items = _items(review_id)
    shared = items["src/shared/x.c"]
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(
            session,
            actor,
            world,
            review_id,
            OURS(ALPHA, reason="  line one\r\nline two "),
            DecisionInput(shared.item_number, "coincidence", "too small"),
        )
        user = await session.get(User, actor.id)
        email = user.email
    group, contest = _rows(world)
    assert (group.sequence, contest.sequence) == (1, 2)
    assert (group.item_name, group.reason) == ("alpha", "line one\nline two")
    assert (group.ref, group.origin, group.generation) == ("main", "branch", 1)
    assert group.decided_by_user_id == actor.id
    alpha = items["alpha"]
    assert group.files == sorted([f["rkey"], f["akey"]] for f in alpha.files)
    assert group.premises["candidates"] == alpha.candidates
    # The file it shares with beta goes with it, and beta is what claims it now.
    (other,) = group.premises["contests"]
    assert other["item_number"] == shared.item_number
    assert other["files"] == contest.files == [[shared.files[0]["rkey"], ""]]
    assert [c["name"] for c in other["candidates"]] == ["alpha", "beta"]
    assert contest.premises["contests"] == [] and contest.premises["declared"] is None
    scope = group.premises["scope"]
    assert (scope["ref"], scope["generation"], scope["engine_version"]) == ("main", 1, "1.19.2")

    document = json.loads(decision_document([group, contest]))
    assert [e.get("component", e.get("contest")) for e in document] == [
        ALPHA,
        shared.item_number,
    ]
    assert document[0]["files"] == [{"key": k, "alt": a} for k, a in group.files]
    assert "reviewer" not in document[0] and email not in json.dumps(document)


async def test_a_declared_package_is_pinned_with_its_version_and_licences(
    db_factory: Any, world: MatchWorld
) -> None:
    review_id = _review(world, _scan(world, "matched"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        entry = DecisionInput(OPENSSL, "declared", None, "lodash")
        await _save(session, actor, world, review_id, entry)
    (row,) = _rows(world)
    (package,) = row.premises["declared"]
    assert (package["name"], package["purl"], package["version"]) == (
        "lodash",
        "pkg:npm/lodash@4.17.21",
        "4.17.21",
    )
    assert "licenses" in package


async def test_a_changed_file_says_to_scan_again(db_factory: Any, world: MatchWorld) -> None:
    review_id = _review(world, _scan(world, "matched"))
    path = review_dir(world.project_id, review_id) / PORTAL_BEFORE_NAME
    document = json.loads(path.read_bytes())
    document["declared"].append({"name": "x", "purl": None, "version": None, "licenses": []})
    path.write_text(json.dumps(document), encoding="utf-8")
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        refusal = await _refusal(
            _save(session, actor, world, review_id, DecisionInput(OPENSSL, "declared", None, "x"))
        )
    assert isinstance(refusal, SourceMatchConflict) and refusal.reason == "rescan_needed"


async def test_the_last_decision_about_an_item_counts(db_factory: Any, world: MatchWorld) -> None:
    review_id = _review(world, _scan(world, "contest"))
    contest = _items(review_id)["src/shared/x.c"].item_number
    key: dict[str, Any] = {"ref": "main", "origin": "branch"}
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")

        async def current(generation: int = 1, **changes: Any) -> list[tuple[str, str]]:
            rows = await current_decisions(
                session, world.project_id, generation=generation, **{**key, **changes}
            )
            return [(row.item_number, row.decision) for row in rows]

        await _save(session, actor, world, review_id, OURS(ALPHA), OURS(contest))
        again = DecisionInput(ALPHA, "coincidence", "short")
        await _save(session, actor, world, review_id, again, expected="1.2")
        assert await current() == [(contest, "ours"), (ALPHA, "coincidence")]
        taken_back = DecisionInput(ALPHA, "later")
        await _save(session, actor, world, review_id, taken_back, expected="1.3")
        assert await current() == [(contest, "ours")]
        # They hold for their ref, origin and registration only.
        assert await current(ref="other") == await current(origin="upload") == []
        assert await current(generation=2) == []
    assert [row.sequence for row in _rows(world)] == [1, 2, 3, 4]


async def test_a_decision_about_an_item_that_is_gone_can_be_taken_back(
    db_factory: Any, world: MatchWorld, sync_session: Session
) -> None:
    first = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        viewer = await _person(session, world, "viewer")
        await _save(session, actor, world, first, OURS(ALPHA))
        now = _review(world, _scan(world, "large-file", hour=1))
        later = DecisionInput(ALPHA, "later")
        # Only that: there is nothing to decide about, and nothing it was not decided.
        for entries in (
            (OURS(ALPHA),),
            (later, OURS(ALPHA)),
            (DecisionInput("pkg:github/example/beta", "later"),),
        ):
            refusal = await _refusal(
                _save(session, actor, world, now, *entries, expected="1.1")
            )
            assert isinstance(refusal, SourceMatchReviewNotFound)
        assert isinstance(
            await _refusal(_save(session, viewer, world, now, later, expected="1.1")),
            SourceMatchForbidden,
        )
        assert isinstance(
            await _refusal(_save(session, actor, world, first, later, expected="1.1")),
            SourceMatchConflict,
        )
        await _save(session, actor, world, now, later, expected="1.1")
        assert not await current_decisions(
            session, world.project_id, ref="main", origin="branch", generation=1
        )
        # Taken back, it is one that nobody made.
        refusal = await _refusal(_save(session, actor, world, now, later, expected="1.2"))
        assert isinstance(refusal, SourceMatchReviewNotFound)
    made, back = _rows(world)
    assert (back.decision, back.review_id) == ("later", now)
    assert (back.item_kind, back.item_name) == (made.item_kind, made.item_name)
    # It is never applied, so it pins nothing.
    assert made.files and len(made.premises) > 1
    assert (back.files, back.premises) == ([], {"component": made.premises["component"]})


async def test_one_request_has_a_limit_for_what_it_pins(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, review_id, OURS(ALPHA))
        (row,) = _rows(world)
        size = sum(
            len(json.dumps(part, ensure_ascii=False).encode()) for part in (row.files, row.premises)
        )
        monkeypatch.setattr(source_match_decisions, "MAX_PINNED_BYTES", 100)
        # Taking one back always fits, and says no more about it than its name.
        await _save(session, actor, world, review_id, DecisionInput(ALPHA, "later"), expected="1.1")
        (_, back) = _rows(world)
        assert (back.files, back.premises) == ([], {"component": row.premises["component"]})
        for limit, fits in ((size - 1, False), (size, True)):
            monkeypatch.setattr(source_match_decisions, "MAX_PINNED_BYTES", limit)
            call = _save(session, actor, world, review_id, OURS(ALPHA), expected="1.2")
            if fits:
                await call
            else:
                assert isinstance(await _refusal(call), SourceMatchInvalid)
    assert len(_rows(world)) == 3


@pytest.mark.parametrize(
    ("scanned", "now", "same"),
    [
        ("https://x:one@git.example.com/a/b", "https://git.example.com/a/b", True),
        ("https://x:one@git.example.com/a/b", "https://x:two@git.example.com/a/b", True),
        ("https://git.example.com/a/b", "https://git.example.com/a/c", False),
        ("https://git.example.com/a/b", None, False),
    ],
)
async def test_another_repository_needs_another_scan(
    db_factory: Any, world: MatchWorld, scanned: str, now: str | None, same: bool
) -> None:
    review_id = _review(
        world, _scan(world, "contest", repository_sha256=repository_digest(scanned))
    )
    _set(Project, Project.id == world.project_id, git_url=now)
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        call = _save(session, actor, world, review_id, OURS(ALPHA))
        if same:
            await call
            (row,) = _rows(world)
            assert row.premises["scope"]["repository_sha256"] == repository_digest(now)
        else:
            refusal = await _refusal(call)
            assert isinstance(refusal, SourceMatchConflict) and refusal.reason == "rescan_needed"


async def test_each_branch_counts_for_itself(db_factory: Any, world: MatchWorld) -> None:
    here = _review(world, _scan(world, "contest"))
    there = _review(world, _scan(world, "contest", "feature/x", hour=1))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, here, OURS(ALPHA))
        assert (await _save(session, actor, world, there, OURS(ALPHA))).etag == "1.1"


async def test_a_scan_without_a_branch_has_decisions_of_its_own(
    db_factory: Any, world: MatchWorld
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    contest = _items(review_id)["src/shared/x.c"].item_number
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, review_id, OURS(ALPHA))
        _set(SourceMatchReview, SourceMatchReview.id == review_id, ref=None)
        await _save(session, actor, world, review_id, OURS(contest))
        for ref, item in ((None, contest), ("main", ALPHA)):
            (row,) = await current_decisions(
                session, world.project_id, ref=ref, origin="branch", generation=1
            )
            assert (row.ref, row.item_number, row.sequence) == (ref, item, 1)


async def test_two_at_a_time_do_not_both_count(db_factory: Any, world: MatchWorld) -> None:
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as one, db_factory() as two:
        await _register(one)
        actors = [await _person(s, world, "developer") for s in (one, two)]
        results = await asyncio.gather(
            *(
                _save(session, actor, world, review_id, OURS(ALPHA))
                for session, actor in zip((one, two), actors, strict=True)
            ),
            return_exceptions=True,
        )
    assert sorted(type(r).__name__ for r in results) == ["SavedDecisions", "SourceMatchStale"]
    assert len(_rows(world)) == 1


async def test_who_decided_is_in_the_audit_log_without_the_keys(
    db_factory: Any, world: MatchWorld
) -> None:
    install_audit_listeners(db_factory)
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, review_id, OURS(ALPHA))
        rows = (
            await session.scalars(
                select(AuditLog).where(
                    AuditLog.target_table.in_(("source_match_decisions", "source_match_items")),
                    AuditLog.target_id == str(world.project_id),
                )
            )
        ).all()
    (row,) = rows
    assert (row.action, row.actor_user_id) == ("source_match.decided", actor.id)
    assert row.diff["decisions"] == [{"sequence": 1, "item": "alpha", "decision": "ours"}]
    assert _rows(world)[0].files[0][0] not in json.dumps(row.diff)


async def test_the_audit_log_says_which_version_and_library(
    db_factory: Any, world: MatchWorld
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        first = DecisionInput(ALPHA, "version", version="2.0")
        contest = _items(review_id)["src/shared/x.c"].item_number
        second = DecisionInput(contest, "origin", reason="a secret", choice="beta")
        await _save(session, actor, world, review_id, first, second)
        [diff] = await session.scalars(
            select(AuditLog.diff).where(
                AuditLog.action == "source_match.decided",
                AuditLog.target_id == str(world.project_id),
            )
        )
    found = [{k: x.get(k) for k in ("decision", "version", "choice")} for x in diff["decisions"]]
    assert found == [
        {"decision": "version", "version": "2.0", "choice": None},
        {"decision": "origin", "version": None, "choice": "pkg:github/example/beta"},
    ]
    assert "a secret" not in json.dumps(diff)


async def _decided(db_factory: Any, world: MatchWorld) -> tuple[uuid.UUID, uuid.UUID]:
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, review_id, OURS(ALPHA))
    return review_id, actor.id


@pytest.mark.parametrize(
    "change",
    [
        "decision = 'later'",
        "reason = 'other'",
        "reason = NULL",
        "sequence = 9",
        "premises = '{}'::jsonb",
        "decided_by_user_id = (SELECT id FROM users WHERE id <> decided_by_user_id LIMIT 1)",
        "review_id = (SELECT id FROM source_match_reviews WHERE id <> review_id LIMIT 1)",
        "decided_by_user_id = NULL, reason = 'other'",
    ],
)
async def test_a_row_cannot_be_changed(db_factory: Any, world: MatchWorld, change: str) -> None:
    await _decided(db_factory, world)
    async with db_factory() as session:
        await make_user(session)
        await session.commit()
    _scan(world, "contest", "other", hour=1)
    with (
        sync_session_scope() as session,
        pytest.raises(sa.exc.IntegrityError, match="append-only"),
    ):
        session.execute(
            sa.text(f"UPDATE source_match_decisions SET {change} WHERE project_id = :p"),
            {"p": world.project_id},
        )


async def test_a_decision_outlives_its_review_and_its_person_but_not_the_project(
    db_factory: Any, world: MatchWorld
) -> None:
    review_id, user_id = await _decided(db_factory, world)
    with sync_session_scope() as session:
        session.execute(sa.delete(SourceMatchReview).where(SourceMatchReview.id == review_id))
        session.execute(sa.text("DELETE FROM users WHERE id = :u"), {"u": user_id})
        session.commit()
    (row,) = _rows(world)
    assert (row.review_id, row.decided_by_user_id, row.reason) == (None, None, "we wrote it")
    with sync_session_scope() as session:
        session.execute(sa.delete(Project).where(Project.id == world.project_id))
        session.commit()
    assert _rows(world) == []


async def test_anonymising_the_person_runs_to_the_end_and_keeps_the_reason(
    db_factory: Any, world: MatchWorld
) -> None:
    install_audit_listeners(db_factory)
    _, user_id = await _decided(db_factory, world)
    async with db_factory() as session:
        asks, agrees = [(await make_user(session, is_superuser=True)).id for _ in range(2)]
        await session.commit()
        request = await open_request(
            session, subject_user_id=user_id, requested_by_user_id=asks
        )
        await approve(session, request_id=request.id, approved_by_user_id=agrees)
        await session.commit()
        await anonymise(session, subject_id=user_id)
        await session.commit()
    (row,) = _rows(world)
    assert row.reason == "we wrote it"
    with sync_session_scope() as session:
        name, email = session.execute(
            select(User.full_name, User.email).where(User.id == user_id)
        ).one()
    assert name is None and email.endswith("@invalid")


async def test_a_decision_changes_nothing_of_the_scan(
    db_factory: Any, world: MatchWorld
) -> None:
    def everything() -> list[Any]:
        with sync_session_scope() as session:
            return [
                sorted(
                    session.scalars(
                        sa.text(f"SELECT to_jsonb(t)::text FROM {table} t WHERE {column} = :p"),
                        {"p": world.project_id if column == "project_id" else scan_id},
                    )
                )
                for table, column in (
                    ("scans", "project_id"),
                    ("scan_components", "scan_id"),
                    ("license_findings", "scan_id"),
                    ("source_match_results", "scan_id"),
                    (SourceMatchEvidence.__tablename__, "project_id"),
                    ("source_match_reviews", "project_id"),
                )
            ]

    scan_id = _scan(world, "contest")
    async with db_factory() as session:
        await _register(session)
        before = everything()
        assert all(before)
        actor = await _person(session, world, "developer")
        await _save(session, actor, world, _review(world, scan_id), OURS(ALPHA))
    assert everything() == before


@pytest.fixture
def as_application(monkeypatch: pytest.MonkeyPatch, sync_session: Session) -> Iterator[Any]:
    """Sessions that log in with the rights of ``trustedoss_app``, as the API and
    the workers do in an install with two database roles."""
    if not sync_session.scalar(
        sa.text("SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app'")
    ):
        no_app_role("no trustedoss_app role in this cluster")
    role, password = f"bp_match_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    sync_session.execute(
        sa.text(f"CREATE ROLE {role} LOGIN PASSWORD '{password}' IN ROLE trustedoss_app")
    )
    sync_session.commit()
    url = sa.make_url(database_url()).set(username=role, password=password)
    with monkeypatch.context() as patched:
        patched.setenv("DATABASE_URL", url.render_as_string(hide_password=False))
        patched.setattr(core.db, "_sync_engine", None)
        patched.setattr(core.db, "_sync_session_factory", None)
        try:
            with sync_session_scope() as session:
                assert session.scalar(sa.text("SELECT current_user")) == role
            yield async_sessionmaker(
                create_async_engine(url, poolclass=NullPool), expire_on_commit=False
            )
        finally:
            if core.db._sync_engine is not None:
                core.db._sync_engine.dispose()
    sync_session.execute(sa.text(f"DROP ROLE {role}"))
    sync_session.commit()


async def test_the_application_role_can_do_all_of_it_and_change_no_decision(
    world: MatchWorld, db_factory: Any, as_application: Any
) -> None:
    async with db_factory() as owner:
        await _register(owner)
        actor = await _person(owner, world, "developer")
    first = _review(world, _scan(world, "contest"))
    async with as_application() as session:
        await _save(session, actor, world, first, OURS(ALPHA))
        with pytest.raises(sa.exc.ProgrammingError, match="permission denied"):
            await session.execute(sa.update(SourceMatchDecision).values(reason="other"))
        await session.rollback()

    second = _review(world, _scan(world, "contest", hour=1))
    past = datetime.now(UTC) - timedelta(days=1)
    _set(SourceMatchReview, SourceMatchReview.id == first, expires_at=past)
    with sync_session_scope() as session:
        bundle = SourceMatchBundle(
            project_id=world.project_id,
            ref="gone",
            origin="branch",
            generation=1,
            last_sequence=1,
            review_id=second,
            input_sha256={},
            document=[],
            premises={},
            pinned_sha256="a" * 64,
        )
        session.add(bundle)
        session.commit()
        bundle_id = bundle.id
    assert sweep(datetime.now(UTC))["expired"] >= 1
    assert _items(first) == {} and _items(second)
    with sync_session_scope() as session:
        bundle_state = session.scalar(
            select(SourceMatchBundle.state).where(SourceMatchBundle.id == bundle_id)
        )
        assert bundle_state == "superseded"

    with sync_session_scope() as session:
        session.execute(sa.delete(SourceMatchReview).where(SourceMatchReview.id == second))
        session.execute(sa.delete(Project).where(Project.id == world.project_id))
        session.commit()
    assert _rows(world) == [] and _items(second) == {}
