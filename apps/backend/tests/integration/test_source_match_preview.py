# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The preview of source match decisions, from the request to the stored result.

The engine's answers are those of the published image for the same review and the
same decisions (``fixtures/bomlens-match-review``). Everything else is real: the
scan step that stored the libraries, the kept files, the task and its rows."""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Callable, Iterator
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import workspace_root
from core.db import sync_session_scope
from integrations.bomlens import engine
from integrations.bomlens.engine import BomLensEngineError
from models.source_match import (
    SourceMatchBundle,
    SourceMatchItem,
    SourceMatchReview,
)
from services import source_match_preview
from services.source_match_access import (
    SourceMatchBusy,
    SourceMatchConflict,
    SourceMatchError,
    SourceMatchFilesDeleted,
    SourceMatchForbidden,
    SourceMatchReviewNotFound,
    SourceMatchStale,
)
from services.source_match_decisions import DecisionInput, save_decisions
from services.source_match_files import review_dir
from services.source_match_preview import (
    FAILURE_REASONS,
    MAX_ATTEMPTS,
    pinned_digest,
    request_preview,
)
from services.source_match_retention import sweep
from tasks import source_match_preview as task
from tasks.source_match_before import read_before
from tests._db_required import migrate_to_head
from tests._source_match_settings import one_registration  # noqa: F401
from tests._source_match_world import MatchWorld, remove_worlds
from tests.integration.test_source_match_decisions import (
    ALPHA,
    _person,
    _refusal,
    _register,
    _review,
    _scan,
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

ANSWERS = Path(__file__).resolve().parents[1] / "fixtures" / "bomlens-match-review"
Entry = tuple[str, str, str | None]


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


def _asked(document: bytes) -> list[dict[str, Any]]:
    """A document without what the engine only passes on."""
    return [{k: v for k, v in e.items() if k != "reason"} for e in json.loads(document)]


class Engine:
    """Gives the recorded answer for the decisions it gets, and fails for others."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.on_call: Callable[[], None] = lambda: None
        self.change: Callable[[Path], None] = lambda _folder: None

    def __call__(
        self, *, action: str, run_id: uuid.UUID, work_dir: Path, inputs_dir: Path, **given: Any
    ) -> Path:
        self.calls.append(action)
        self.on_call()
        assert (inputs_dir / "bomlens-result.json").is_file()
        document = given["previous_decisions" if action == "carry" else "decisions"]
        [answer] = [
            folder
            for folder in ANSWERS.iterdir()
            if folder.is_dir()
            and _asked((folder / "decisions.json").read_bytes()) == _asked(document)
        ]
        out = work_dir / run_id.hex
        shutil.copytree(answer / action, out)
        self.change(out)
        return out


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> Engine:
    fake = Engine()
    monkeypatch.setattr(engine, "run_review", fake)
    return fake


async def _decide(
    db_factory: Any, world: MatchWorld, review_id: uuid.UUID, *entries: Entry, tag: str = "1.0"
) -> str:
    """Save decisions by item name. ``*`` is every item."""
    with sync_session_scope() as session:
        items = session.execute(
            select(SourceMatchItem.name, SourceMatchItem.item_number).where(
                SourceMatchItem.review_id == review_id
            )
        ).all()
    given = [
        DecisionInput(
            item_number=number,
            decision=decision,
            reason=None if decision in ("declared", "later") else "we wrote it",
            declared_as=declared_as,
        )
        for name, decision, declared_as in entries
        for item, number in items
        if name in ("*", item)
    ]
    async with db_factory() as session:
        actor = await _person(session, world, "developer")
        saved = await save_decisions(
            session, actor, world.project_id, review_id=review_id, expected=tag, entries=given
        )
        return saved.etag


async def _request(
    db_factory: Any, world: MatchWorld, review_id: uuid.UUID, tag: str | None, **more: Any
) -> uuid.UUID:
    async with db_factory() as session:
        actor = await _person(session, world, "developer")
        bundle = await request_preview(
            session,
            actor,
            world.project_id,
            review_id=review_id,
            expected=tag,
            enqueue=more.get("enqueue", lambda _id: None),
        )
        return bundle.id


def _bundle(bundle_id: uuid.UUID) -> SourceMatchBundle:
    with sync_session_scope() as session:
        row = session.get(SourceMatchBundle, bundle_id)
        assert row is not None
        session.expunge_all()
        return row


def _set(bundle_id: uuid.UUID, **values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(
            sa.update(SourceMatchBundle).where(SourceMatchBundle.id == bundle_id).values(**values)
        )
        session.commit()


async def _run(bundle_id: uuid.UUID) -> str:
    """As a worker does it, which has no event loop of its own."""
    import asyncio

    return await asyncio.to_thread(task.run_preview, bundle_id)


def _names(libraries: list[dict[str, Any]] | None) -> list[str]:
    assert libraries is not None
    return sorted(
        name for x in libraries for name in (x["name"], *(other["name"] for other in x["also"]))
    )


def _rows_beside(world: MatchWorld) -> dict[str, Any]:
    """Every row of the database but the bundles, counted, and those of the scan."""
    with sync_session_scope() as session:
        tables = session.scalars(
            sa.text(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                " AND table_type = 'BASE TABLE' AND table_name <> 'source_match_bundles'"
            )
        ).all()
        return {
            table: session.scalar(
                sa.text(
                    "SELECT md5(coalesce(string_agg(md5(t::text), '' ORDER BY md5(t::text)), ''))"
                    f' FROM "{table}" t'  # noqa: S608 - names of the catalog
                )
            )
            for table in tables
        }


# ---------------------------------------------------------------------------
# The result
# ---------------------------------------------------------------------------

CASES: dict[str, tuple[str, list[Entry], set[str]]] = {
    "a library": ("matched", [("openssl", "ours", None)], {"openssl"}),
    "a library as a declared package": (
        "matched",
        [("openssl", "declared", "lodash")],
        {"openssl"},
    ),
    "the one of two with one address that the SBOM has": (
        "same-purl",
        [("onename", "ours", None)],
        {"onename"},
    ),
    "the other one": ("same-purl", [("othername", "ours", None)], {"othername"}),
    "both": (
        "same-purl",
        [("onename", "ours", None), ("othername", "coincidence", None)],
        {"onename", "othername"},
    ),
    "one a declared name hides": ("same-name", [("*", "ours", None)], {"Lodash"}),
    "one of a joined licence name": ("joined-name", [("joined", "ours", None)], {"joined"}),
    # The files it shares with others wait, so it stays although the engine drops it.
    "a group with undecided contests": ("contest", [("alpha", "ours", None)], set()),
    "contests take every candidate": (
        "contest",
        [("src/shared/y.c", "ours", None), ("src/shared/z.c", "coincidence", None)],
        {"gamma", "delta"},
    ),
    "a group with its contest": (
        "contest",
        [("alpha", "ours", None), ("src/shared/x.c", "ours", None)],
        {"alpha"},
    ),
    "a contest of copies": ("contest-copies", [("*", "coincidence", None)], {"alpha", "beta"}),
}


@pytest.mark.parametrize("name", CASES)
async def test_what_the_decisions_leave_out(
    db_factory: Any, world: MatchWorld, recorded: Engine, name: str
) -> None:
    case, entries, gone = CASES[name]
    scan_id = _scan(world, case)
    review_id = _review(world, scan_id)
    async with db_factory() as session:
        await _register(session)
    tag = await _decide(db_factory, world, review_id, *entries)
    bundle_id = await _request(db_factory, world, review_id, tag)
    beside = _rows_beside(world)

    assert await _run(bundle_id) == "ready"

    bundle = _bundle(bundle_id)
    assert (bundle.state, bundle.attempt, bundle.lease_expires_at) == ("ready", 1, None)
    assert bundle.expires_at is not None
    assert bundle.before_libraries == bundle.base_libraries
    before, after = _names(bundle.before_libraries), _names(bundle.after_libraries)
    assert set(before) >= gone and after == [x for x in before if x not in gone]
    assert bundle.recheck == []
    assert recorded.calls == ["carry", "apply"]
    # Nothing but the bundle, and nothing left in the workspace.
    assert _rows_beside(world) == beside
    root = Path(workspace_root())
    assert [p.name for p in root.iterdir()] == ["match-reviews"]


@pytest.mark.parametrize("case", ["matched", "same-purl", "contest", "joined-name"])
async def test_the_list_before_is_what_the_scan_stored(
    db_factory: Any, world: MatchWorld, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """The licences of every component of the match, and the evidence beside them."""
    scan_id = _scan(world, case)
    review_id = _review(world, scan_id)
    async with db_factory() as session:
        await _register(session)
    tag = await _decide(db_factory, world, review_id, ("*", "ours", None))
    bundle_id = await _request(db_factory, world, review_id, tag)
    # Without the engine: no decision holds.
    monkeypatch.setattr(
        task,
        "not_carried",
        lambda _folders, _document, count, source_id: dict.fromkeys(range(count), "files_changed"),
    )
    assert await _run(bundle_id) == "ready"
    bundle = _bundle(bundle_id)
    assert bundle.before_libraries and bundle.recheck
    assert {x["reason"] for x in bundle.recheck} == {"engine_files_changed"}
    assert bundle.after_libraries == bundle.before_libraries
    assert bundle.allowed == bundle.newly_blocking == []
    with sync_session_scope() as session:
        rows = session.execute(
            sa.text(
                "SELECT DISTINCT v.purl_with_version, coalesce(l.spdx_id, l.name)"
                " FROM license_findings f JOIN licenses l ON l.id = f.license_id"
                " JOIN component_versions v ON v.id = f.component_version_id"
                " WHERE f.scan_id = :scan AND f.raw_data->>'source' = 'scanoss'"
            ),
            {"scan": scan_id},
        ).all()
    counted = [x for x in bundle.before_libraries if x["absent"] is None and x["counts"]]
    assert {(x["purl"], name) for x in counted for name in x["licenses"]} == {
        (purl, name) for purl, name in rows
    }
    evidence = world.evidence()["main"].components
    assert {x["purl"] for x in evidence} == {x["purl"] for x in counted}


async def test_a_bundle_pins_what_it_was_asked_about(
    db_factory: Any, world: MatchWorld, recorded: Engine
) -> None:
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
    tag = await _decide(
        db_factory, world, review_id, ("alpha", "ours", None), ("src/shared/x.c", "ours", None)
    )
    bundle = _bundle(await _request(db_factory, world, review_id, tag))
    review = world.review(bundle_scan := _scan_of(review_id))
    assert review is not None and bundle_scan
    assert (bundle.state, bundle.ref, bundle.origin) == ("queued", "main", review.origin)
    assert (bundle.last_sequence, bundle.generation, bundle.base_bundle_id) == (2, 1, None)
    assert bundle.input_sha256 == {n: e["sha256"] for n, e in review.files.items()}
    assert bundle.pinned_sha256 == pinned_digest(bundle.document, bundle.premises)
    pinned = bundle.premises["decisions"]
    assert [x["sequence"] for x in pinned] == [1, 2]
    assert [x["item_name"] for x in pinned] == ["alpha", "src/shared/x.c"]
    assert [("component" in x, "contest" in x) for x in bundle.document] == [
        (True, False),
        (False, True),
    ]


def _scan_of(review_id: uuid.UUID) -> uuid.UUID:
    with sync_session_scope() as session:
        scan_id = session.scalar(
            select(SourceMatchReview.scan_id).where(SourceMatchReview.id == review_id)
        )
        assert scan_id is not None
        return scan_id


async def test_the_base_is_computed_with_its_own_decisions(
    db_factory: Any, world: MatchWorld, recorded: Engine
) -> None:
    review_id = _review(world, _scan(world, "same-purl"))
    async with db_factory() as session:
        await _register(session)
    tag = await _decide(db_factory, world, review_id, ("onename", "ours", None))
    first = await _request(db_factory, world, review_id, tag)
    assert await _run(first) == "ready"
    _set(first, state="effective", approval_settings={}, expires_at=None)

    tag = await _decide(
        db_factory, world, review_id, ("othername", "coincidence", None), tag=tag
    )
    second = await _request(db_factory, world, review_id, tag)
    assert _bundle(second).base_bundle_id == first
    recorded.calls.clear()
    assert await _run(second) == "ready"
    bundle = _bundle(second)
    assert recorded.calls == ["carry", "apply", "carry", "apply"]
    assert _names(bundle.before_libraries) == ["onename", "othername"]
    assert _names(bundle.base_libraries) == ["othername"]
    assert _names(bundle.after_libraries) == []

    # Taking every decision back can be previewed while one is in force.
    tag = await _decide(db_factory, world, review_id, ("*", "later", None), tag=tag)
    third = await _request(db_factory, world, review_id, tag)
    recorded.calls.clear()
    assert await _run(third) == "ready"
    bundle = _bundle(third)
    assert recorded.calls == ["carry", "apply"]
    assert bundle.document == [] and bundle.after_libraries == bundle.before_libraries
    assert _names(bundle.base_libraries) == ["othername"]


async def test_a_decision_that_no_longer_holds_is_not_applied(
    db_factory: Any, world: MatchWorld, recorded: Engine
) -> None:
    """The first scan's decision about ``onename``, for a review without it."""
    review_id = _review(world, _scan(world, "contest"))
    async with db_factory() as session:
        await _register(session)
    tag = await _decide(db_factory, world, review_id, ("alpha", "ours", None))
    # Another library now claims the file alpha shares with beta.
    with sync_session_scope() as session:
        contest = session.scalars(
            select(SourceMatchItem).where(
                SourceMatchItem.review_id == review_id, SourceMatchItem.name == "src/shared/x.c"
            )
        ).one()
        contest.candidates = [
            *contest.candidates,
            {**contest.candidates[0], "name": "zeta", "name_key": "zeta"},
        ]
        session.commit()
    bundle_id = await _request(db_factory, world, review_id, tag)
    assert await _run(bundle_id) == "ready"
    bundle = _bundle(bundle_id)
    assert bundle.recheck == [{"index": 0, "item_number": ALPHA, "reason": "contests"}]
    assert bundle.after_libraries == bundle.before_libraries
    assert recorded.calls == ["carry"]


# ---------------------------------------------------------------------------
# What ends a run
# ---------------------------------------------------------------------------


@pytest.fixture
async def asked(
    db_factory: Any, world: MatchWorld, recorded: Engine
) -> tuple[uuid.UUID, uuid.UUID]:
    """A review and a queued bundle about ``openssl``."""
    review_id = _review(world, _scan(world, "matched"))
    async with db_factory() as session:
        await _register(session)
    tag = await _decide(db_factory, world, review_id, ("openssl", "ours", None))
    return review_id, await _request(db_factory, world, review_id, tag)


def _files(world: MatchWorld, review_id: uuid.UUID) -> Path:
    return review_dir(world.project_id, review_id)


@pytest.mark.parametrize("change", ["with its manifest", "alone", "removed", "linked"])
async def test_kept_files_that_are_not_the_scans(
    world: MatchWorld, asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine, change: str
) -> None:
    """The digests of the row decide. A manifest changed to match does not help."""
    import hashlib

    review_id, bundle_id = asked
    folder = _files(world, review_id)
    [sbom] = folder.glob("*_bom.json")
    if change == "removed":
        sbom.rename(world.folder / "away.json")
    elif change == "linked":
        sbom.rename(world.folder / "away.json")
        sbom.symlink_to(world.folder / "away.json")
    else:
        old = sbom.read_bytes()
        new = old.replace(b"openssl", b"opensst")
        assert old != new
        sbom.write_bytes(new)
        if change == "with its manifest":
            manifest = folder / "bomlens-result.json"
            text = manifest.read_text()
            digest = hashlib.sha256(old).hexdigest()
            assert digest in text
            manifest.write_text(text.replace(digest, hashlib.sha256(new).hexdigest()))
    assert await _run(bundle_id) == "rescan_needed"
    assert recorded.calls == []
    bundle = _bundle(bundle_id)
    assert (bundle.state, bundle.failure_reason) == ("failed", "rescan_needed")
    assert bundle.after_libraries is None


async def test_a_list_that_is_not_the_stored_one(
    monkeypatch: pytest.MonkeyPatch, asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine
) -> None:
    read = read_before

    def other(data: bytes) -> Any:
        before = read(data)
        first, *rest = before.libraries
        return replace(before, libraries=(replace(first, version="0.0.1"), *rest))

    monkeypatch.setattr(task, "read_before", other)
    assert await _run(asked[1]) == "result_differs"
    assert recorded.calls == []


def _without_a_component(folder: Path) -> None:
    """The engine's answer with one library less, and a manifest that says so."""
    import hashlib

    for path in folder.glob("*.reviewed.json"):
        old = path.read_bytes()
        document = json.loads(old)
        document["components"] = [c for c in document["components"] if c["name"] != "mitgpl"]
        new = json.dumps(document).encode()
        path.write_bytes(new)
        manifest = folder / "bomlens-result.json"
        result = json.loads(manifest.read_text())
        for output in result["outputs"]:
            if output["path"] == path.name:
                output.update(sha256=hashlib.sha256(new).hexdigest(), bytes=len(new))
        manifest.write_text(json.dumps(result))


async def test_an_engine_that_leaves_out_something_else(
    asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine
) -> None:
    recorded.change = _without_a_component
    assert await _run(asked[1]) == "engine_differs"


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (BomLensEngineError("no image"), "engine_failed"),
        (SoftTimeLimitExceeded(), "stopped"),
        (RuntimeError("src/secret.c"), "internal_error"),
    ],
)
async def test_an_error_ends_the_run_and_says_why(
    asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine, error: Exception, reason: str
) -> None:
    def fail() -> None:
        raise error

    recorded.on_call = fail
    assert await _run(asked[1]) == reason
    bundle = _bundle(asked[1])
    assert (bundle.state, bundle.failure_reason) == ("failed", reason)
    assert [p.name for p in Path(workspace_root()).iterdir()] == ["match-reviews"]


# ---------------------------------------------------------------------------
# Runs that overlap or never end
# ---------------------------------------------------------------------------


async def test_a_run_that_ends_late_changes_nothing(
    asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine
) -> None:
    """The bundle was taken again meanwhile."""
    bundle_id = asked[1]
    recorded.on_call = partial(_set, bundle_id, attempt=2)
    assert await _run(bundle_id) == "too_late"
    bundle = _bundle(bundle_id)
    assert (bundle.state, bundle.attempt, bundle.after_libraries) == ("computing", 2, None)


async def test_a_run_that_ends_after_the_bundle_changes_nothing(
    asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine
) -> None:
    bundle_id = asked[1]
    recorded.on_call = partial(_set, bundle_id, state="failed", failure_reason="stopped")
    assert await _run(bundle_id) == "too_late"
    assert (_bundle(bundle_id).state, _bundle(bundle_id).after_libraries) == ("failed", None)


async def test_a_second_delivery_begins_again_and_only_so_often(
    asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine
) -> None:
    bundle_id = asked[1]
    _set(bundle_id, state="computing", attempt=MAX_ATTEMPTS - 1)
    assert await _run(bundle_id) == "ready"
    assert _bundle(bundle_id).attempt == MAX_ATTEMPTS
    # What has ended is not taken again.
    assert await _run(bundle_id) == "not_taken"
    assert _bundle(bundle_id).state == "ready"
    _set(bundle_id, attempt=1)
    assert await _run(bundle_id) == "not_taken"
    assert (_bundle(bundle_id).state, _bundle(bundle_id).attempt) == ("ready", 1)
    _set(bundle_id, state="computing", attempt=MAX_ATTEMPTS)
    assert await _run(bundle_id) == "not_taken"
    bundle = _bundle(bundle_id)
    assert (bundle.state, bundle.failure_reason) == ("failed", "stopped")


@pytest.mark.parametrize(
    ("values", "ends"),
    [
        ({"state": "computing", "lease_expires_at": sa.text("now() - interval '1 s'")}, "stopped"),
        ({"state": "computing", "lease_expires_at": sa.text("now() + interval '1 h'")}, None),
        ({"queued_at": sa.text("now() - interval '24 h 1 s'")}, "not_started"),
        ({"queued_at": sa.text("now() - interval '23 h'")}, None),
    ],
)
async def test_the_sweep_fails_what_nobody_works_on(
    asked: tuple[uuid.UUID, uuid.UUID], values: dict[str, Any], ends: str | None
) -> None:
    _set(asked[1], **values)
    before = _bundle(asked[1]).state
    counts = task.source_match_preview_sweep_task()
    assert counts == {
        "stopped": int(ends == "stopped"),
        "not_started": int(ends == "not_started"),
    }
    bundle = _bundle(asked[1])
    assert (bundle.state, bundle.failure_reason) == (("failed", ends) if ends else (before, None))


# ---------------------------------------------------------------------------
# The request
# ---------------------------------------------------------------------------


async def test_a_project_computes_one_at_a_time(
    db_factory: Any, world: MatchWorld, asked: tuple[uuid.UUID, uuid.UUID]
) -> None:
    review_id, first = asked
    with pytest.raises(SourceMatchConflict) as refused:
        await _request(db_factory, world, review_id, "1.1")
    assert refused.value.reason == "already_computing"
    # One whose worker is gone does not stand in the way.
    _set(first, state="computing", lease_expires_at=sa.text("now() - interval '1 s'"))
    second = await _request(db_factory, world, review_id, "1.1")
    assert (_bundle(first).state, _bundle(first).failure_reason) == ("failed", "stopped")
    assert _bundle(second).state == "queued"


async def test_a_new_preview_replaces_one_nobody_confirmed(
    db_factory: Any, world: MatchWorld, asked: tuple[uuid.UUID, uuid.UUID]
) -> None:
    review_id, first = asked
    assert await _run(first) == "ready"
    second = await _request(db_factory, world, review_id, "1.1")
    assert _bundle(first).state == "superseded"
    assert await _run(second) == "ready"
    # One that waits for approval stays.
    _set(second, state="pending_approval")
    third = await _request(db_factory, world, review_id, "1.1")
    assert (_bundle(second).state, _bundle(third).state) == ("pending_approval", "queued")


async def test_one_that_cannot_be_queued_fails_at_once(
    db_factory: Any, world: MatchWorld, asked: tuple[uuid.UUID, uuid.UUID]
) -> None:
    review_id, first = asked
    _set(first, state="failed")

    def broken(_bundle_id: uuid.UUID) -> None:
        raise ConnectionError("redis://user:secret@host")

    with pytest.raises(SourceMatchBusy) as refused:
        await _request(db_factory, world, review_id, "1.1", enqueue=broken)
    assert "secret" not in str(refused.value)
    with sync_session_scope() as session:
        states = session.execute(
            select(SourceMatchBundle.state, SourceMatchBundle.failure_reason).where(
                SourceMatchBundle.project_id == world.project_id, SourceMatchBundle.id != first
            )
        ).all()
    assert [tuple(row) for row in states] == [("failed", "not_started")]


async def test_the_task_is_sent_after_the_bundle_is_there(
    db_factory: Any,
    world: MatchWorld,
    asked: tuple[uuid.UUID, uuid.UUID],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    review_id, first = asked
    _set(first, state="failed")
    sent: list[tuple[str, str]] = []

    def send(*, args: tuple[str]) -> None:
        sent.append((args[0], _bundle(uuid.UUID(args[0])).state))

    monkeypatch.setattr(task.source_match_preview_task, "apply_async", send)
    async with db_factory() as session:
        actor = await _person(session, world, "developer")
        bundle = await request_preview(
            session, actor, world.project_id, review_id=review_id, expected="1.1"
        )
        assert sent == [(str(bundle.id), "queued")]


STATES: dict[str, type[SourceMatchError] | None] = {
    "ready": None,
    "replaced": SourceMatchConflict,
    "files deleted": SourceMatchFilesDeleted,
    "stale tag": SourceMatchStale,
    "no decision": SourceMatchConflict,
}
CALLERS = {
    None: SourceMatchReviewNotFound,
    "viewer": SourceMatchForbidden,
    "key": SourceMatchForbidden,
    "developer": None,
}


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("caller", CALLERS)
async def test_who_may_ask_is_answered_before_the_state(
    db_factory: Any, world: MatchWorld, recorded: Engine, caller: str | None, state: str
) -> None:
    review_id = _review(world, _scan(world, "matched"))
    async with db_factory() as session:
        await _register(session)
    tag = "1.0"
    if state != "no decision":
        tag = await _decide(db_factory, world, review_id, ("openssl", "ours", None))
    if state == "replaced":
        _scan(world, "matched", hour=1)
    elif state == "files deleted":
        with sync_session_scope() as session:
            session.execute(
                sa.update(SourceMatchReview)
                .where(SourceMatchReview.id == review_id)
                .values(files_deleted_at=sa.func.now())
            )
            session.commit()
    elif state == "stale tag":
        tag = "1.0"
    async with db_factory() as session:
        actor = await _person(session, world, "developer" if caller == "key" else caller)
        if caller == "key":
            actor = replace(actor, via_api_key=True)
        call = request_preview(
            session,
            actor,
            world.project_id,
            review_id=review_id,
            expected=tag,
            enqueue=lambda _id: None,
        )
        expected = CALLERS[caller] or STATES[state]
        if expected is None:
            assert (await call).state == "queued"
        else:
            assert type(await _refusal(call)) is expected


async def test_a_review_without_all_its_files_is_not_computed(
    db_factory: Any, world: MatchWorld, asked: tuple[uuid.UUID, uuid.UUID]
) -> None:
    review_id, first = asked
    _set(first, state="failed")
    with sync_session_scope() as session:
        review = session.get(SourceMatchReview, review_id)
        assert review is not None
        # As a review of a version that did not keep the match's own list.
        review.files = {
            name: entry
            for name, entry in review.files.items()
            if entry["role"] != "vendored.cyclonedx"
        }
        session.commit()
    with pytest.raises(SourceMatchConflict) as refused:
        await _request(db_factory, world, review_id, "1.1")
    assert refused.value.reason == "rescan_needed"


async def test_the_files_stay_while_a_bundle_needs_them(
    db_factory: Any, world: MatchWorld, asked: tuple[uuid.UUID, uuid.UUID], recorded: Engine
) -> None:
    """A newer scan has taken the review's place and its time is over."""
    from datetime import UTC, datetime, timedelta

    review_id, bundle_id = asked
    _scan(world, "matched", hour=1)
    sweep(datetime.now(UTC) + timedelta(days=40))
    assert _files(world, review_id).is_dir()
    assert await _run(bundle_id) == "ready"


def test_the_failure_reasons_fit_the_column() -> None:
    assert all(len(reason) <= 32 for reason in FAILURE_REASONS)
    assert len(set(FAILURE_REASONS)) == len(FAILURE_REASONS)
    assert set(FAILURE_REASONS) == {
        getattr(source_match_preview, name)
        for name in source_match_preview.__all__
        if isinstance(getattr(source_match_preview, name), str)
    }

