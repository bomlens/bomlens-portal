# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 5-01b without a database: the vocabularies of migration 0142 against
the model (rule 2), the switch on each service, and the decision of
:func:`services.finding_deadlines.decide`."""

from __future__ import annotations

import importlib.util
import uuid
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest

from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_deadline_outcome import (
    OUTCOME_CHECKS,
    SecurityFindingDeadlineOutcome,
)
from models.security_finding_vocab import (
    DEADLINE_OUTCOMES,
    EPISODE_CLOSE_KINDS,
    EPISODE_OPEN_CAUSES,
    RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR,
)
from services import finding_deadlines as fd

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "alembic/versions/0142_security_finding_deadline_outcomes.py"
)


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0142", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _normalized(sql: str) -> str:
    return " ".join(sql.replace("(", " ( ").replace(")", " ) ").replace(",", " , ").split())


def test_the_migration_freezes_the_model_vocabularies() -> None:
    m = _migration()
    assert set(m._CHECK_TYPES) == set(CHECK_TYPE_VALUES)
    assert m._OUTCOMES == DEADLINE_OUTCOMES == ("met", "missed", "closed_by_person", "paused")
    assert (m.revision, m.down_revision) == ("0142", "0141")


def test_the_migration_checks_are_the_model_checks() -> None:
    m = _migration()
    assert set(m.CHECKS) == set(OUTCOME_CHECKS)
    for name, condition in OUTCOME_CHECKS.items():
        if name.endswith("_check_type"):
            continue  # same set, possibly another order (above)
        assert _normalized(m.CHECKS[name]) == _normalized(condition), name


def test_the_episode_column_check_is_the_models() -> None:
    from models.security_finding_episode import EPISODE_CHECKS_0142, SecurityFindingEpisode

    m = _migration()
    assert m.EPISODE_CHECKS == EPISODE_CHECKS_0142
    assert SecurityFindingEpisode.__table__.c.due_on_at_close.nullable
    assert SecurityFindingEpisode.__table__.c.due_on_held.nullable
    text = MIGRATION.read_text()
    # Re-check A: the kept deadline is written once, by a trigger the
    # migration adds with its search path pinned.
    assert "trg_security_finding_episodes_due_on_held_once" in m._HELD_ONCE_TRIGGER
    assert "OLD.due_on_held IS NOT NULL" in m._HELD_ONCE_FUNCTION
    assert "SET search_path = pg_catalog, public, pg_temp" in m._HELD_ONCE_FUNCTION
    assert text.index("op.execute(_HELD_ONCE_TRIGGER)") > text.index("def upgrade")


def test_the_migration_grants_no_delete_or_update() -> None:
    """A row leaves only with its episode (the cascade)."""
    text = MIGRATION.read_text()
    start = text.index("GRANT ", text.index("def _grant"))
    grant = text[start : text.index("ON security_finding_deadline_outcomes", start)]
    assert " ".join(grant.split()) == "GRANT SELECT, INSERT"


def test_only_the_episode_has_a_foreign_key() -> None:
    keys = {
        c.name: [fk.target_fullname for fk in c.foreign_keys]
        for c in SecurityFindingDeadlineOutcome.__table__.columns
        if c.foreign_keys
    }
    assert keys == {"episode_id": ["security_finding_episodes.id"]}
    [fk] = SecurityFindingDeadlineOutcome.__table__.c.episode_id.foreign_keys
    assert fk.ondelete == "CASCADE"


def test_the_judged_closes_and_causes_are_the_episode_vocabulary() -> None:
    assert set(fd.JUDGED_CLOSE_KINDS) == {"fixed_by_scan", "fixed_by_person", "closed_by_person"}
    assert set(fd.JUDGED_CLOSE_KINDS) < set(EPISODE_CLOSE_KINDS)
    assert set(fd.REVERSAL_CAUSES) == {"reversed_by_person", "reversed_by_config"}
    assert set(fd.LATE_START_CAUSES) == {"recurred", "seeded"}
    assert set(fd.REVERSAL_CAUSES) | set(fd.LATE_START_CAUSES) < set(EPISODE_OPEN_CAUSES)


class Refusing:
    def execute(self, *_: object, **__: object) -> object:
        raise AssertionError("a statement was sent")

    def commit(self) -> None:
        raise AssertionError("a commit was sent")


def _closed() -> fd.ClosedEpisode:
    at = datetime(2026, 12, 1, tzinfo=UTC)
    return fd.ClosedEpisode(
        uuid.uuid4(), uuid.uuid4(), 1, at, "first_detected", at, "fixed_by_scan", "general", at
    )


def test_with_the_switch_off_the_close_sends_no_statement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rule 8, each layer on its own; with the switch on the same call does
    use the session (rule 7)."""
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "false")
    assert fd.record_close_outcomes(Refusing(), [_closed()], {}) == fd.Tally(0, 0, 0)  # type: ignore[arg-type]
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    with pytest.raises(AssertionError, match="a statement was sent"):
        fd.record_close_outcomes(Refusing(), [_closed()], {})  # type: ignore[arg-type]


def test_with_the_switch_off_the_judging_sends_no_statement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "false")
    assert fd.judge_deadlines(Refusing(), today=date(2026, 12, 22)).missed == 0  # type: ignore[arg-type]
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    with pytest.raises(AssertionError, match="a statement was sent"):
        fd.judge_deadlines(Refusing(), today=date(2026, 12, 22))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# The decision
# ---------------------------------------------------------------------------

DUE = date(2026, 12, 10)
OPENED = datetime(2026, 12, 1, 9, tzinfo=UTC)
TODAY = date(2026, 12, 22)


def _at(day: date, hour: int = 23) -> datetime:
    return datetime(day.year, day.month, day.day, hour, 59, tzinfo=UTC)


def _close(
    kind: str = "fixed_by_scan",
    *,
    resolved: datetime = _at(DUE),
    cause: str = "first_detected",
    opened: datetime = OPENED,
    chain: fd.Chain = fd.Chain(),
    due: date | None = DUE,
    paused: bool = False,
    paused_on: date | None = None,
    context: str | None = "general",
) -> fd.Decision | None:
    return fd.decide(
        open_cause=cause,
        opened_at=opened,
        chain=chain,
        due_on=due,
        paused=paused,
        paused_on=paused_on,
        today=TODAY,
        close_kind=kind,
        resolution_context=context,
        resolved_at=resolved,
    )


def _open(
    *,
    today: date = TODAY,
    cause: str = "first_detected",
    opened: datetime = OPENED,
    chain: fd.Chain = fd.Chain(),
    due: date | None = DUE,
    paused: bool = False,
    paused_on: date | None = None,
) -> fd.Decision | None:
    return fd.decide(
        open_cause=cause,
        opened_at=opened,
        chain=chain,
        due_on=due,
        paused=paused,
        paused_on=paused_on,
        today=today,
    )


def test_a_fix_on_the_last_day_is_met_and_the_next_day_missed() -> None:
    assert _close(resolved=_at(DUE)) == ("met", DUE, False)
    assert _close("fixed_by_person", resolved=_at(DUE)) == ("met", DUE, False)
    assert _close(resolved=_at(DUE + timedelta(days=1), 0)) == ("missed", DUE, False)


def test_a_persons_other_close_is_never_met() -> None:
    assert _close("closed_by_person") == ("closed_by_person", DUE, False)
    late = _at(DUE + timedelta(days=1))
    assert _close("closed_by_person", resolved=late) == ("missed", DUE, False)


@pytest.mark.parametrize("kind", ["closed_by_config", "closed_unrecorded"])
def test_a_close_that_is_not_judged_writes_nothing(kind: str) -> None:
    assert _close(kind) is None
    assert _close(kind, resolved=_at(TODAY)) is None


@pytest.mark.parametrize("context", RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR)
def test_the_contexts_left_out_of_time_to_remediate_write_nothing(context: str) -> None:
    assert _close(context=context) is None
    assert _close(context="tool_version_changed") == ("met", DUE, False)


def test_a_close_while_paused_is_paused_and_an_open_paused_one_is_not_judged() -> None:
    started = DUE - timedelta(days=3)
    assert _close(paused=True, paused_on=started, due=None) == ("paused", None, False)
    assert _close("closed_by_person", paused=True, due=None) == ("paused", None, False)
    assert _open(paused=True, paused_on=started, due=None) is None
    # A pause that started on the last day still came in time.
    late = _at(DUE + timedelta(days=4))
    assert _close(paused=True, paused_on=DUE, resolved=late) == ("paused", None, False)


def test_a_pause_that_starts_after_the_deadline_does_not_take_it_back() -> None:
    """Review M1, M1/L1: the deadline in force when it passed decides."""
    after = DUE + timedelta(days=1)
    late = _at(DUE + timedelta(days=4))
    # The refresh did not see the pause yet: it starts today, after the due.
    assert _close(paused=True, paused_on=None, resolved=late) == ("missed", DUE, False)
    assert _open(paused=True, paused_on=None) == ("missed", DUE, False)
    # Recorded, but after the deadline; the chain keeps the deadline that
    # the finding no longer shows.
    chain = fd.Chain(root=False, due_on=DUE)
    assert _close(
        paused=True,
        paused_on=after,
        due=None,
        chain=chain,
        cause="reversed_by_person",
        resolved=late,
    ) == ("missed", DUE, False)
    assert _open(paused=True, paused_on=after, due=None, chain=chain) == ("missed", DUE, False)


def test_no_deadline_no_row() -> None:
    assert _close(due=None) is None
    assert _open(due=None) is None


def test_a_chain_deadline_judges_whatever_the_finding_shows_now() -> None:
    """Review L2: a chain with a deadline is judged on it even when the
    finding has none now (a severity without a window, a secondary row)."""
    chain = fd.Chain(root=False, due_on=DUE)
    assert _open(due=None, chain=chain, cause="reversed_by_config") == ("missed", DUE, False)
    assert _open(due=None, chain=chain, today=DUE) is None
    assert _close(
        "fixed_by_scan", due=None, chain=chain, cause="reversed_by_config", resolved=_at(DUE)
    ) == ("met", DUE, False)


def test_an_open_episode_is_missed_the_day_after_the_last_day() -> None:
    assert _open(today=DUE) is None
    assert _open(today=DUE + timedelta(days=1)) == ("missed", DUE, False)


@pytest.mark.parametrize("cause", ["recurred", "seeded"])
def test_a_late_start_is_overdue_at_start(cause: str) -> None:
    late = _at(DUE + timedelta(days=1), 0)
    assert _open(cause=cause, opened=late) == ("missed", DUE, True)
    # Closed at once, even a fix: no time was given.
    assert _close(cause=cause, opened=late, resolved=late) == ("missed", DUE, True)
    # Opened on the last day: time was given.
    assert _open(cause=cause, opened=_at(DUE)) == ("missed", DUE, False)


@pytest.mark.parametrize("cause", ["first_detected", "reversed_by_person", "reversed_by_config"])
def test_other_openings_are_never_overdue_at_start(cause: str) -> None:
    late = _at(DUE + timedelta(days=1), 0)
    assert _open(cause=cause, opened=late) == ("missed", DUE, False)


def test_a_reversal_is_judged_on_its_chains_first_deadline() -> None:
    chain = fd.Chain(root=False, due_on=DUE)
    later = DUE + timedelta(days=60)
    # The finding's deadline moved later; the chain keeps its first one.
    assert _open(cause="reversed_by_person", chain=chain, due=later) == ("missed", DUE, False)
    assert _close(
        "fixed_by_person",
        cause="reversed_by_person",
        chain=chain,
        due=later,
        resolved=_at(DUE + timedelta(days=1)),
    ) == ("missed", DUE, False)
    # Never overdue at start, even after a recurrence began the chain.
    late = _at(DUE + timedelta(days=5))
    assert _open(cause="reversed_by_person", chain=chain, opened=late) == ("missed", DUE, False)
    # Without a written deadline in the chain, the finding's own.
    assert _open(chain=fd.Chain(root=False), cause="reversed_by_config") == ("missed", DUE, False)


def test_a_chain_already_missed_writes_nothing_more() -> None:
    closed = fd.Chain(root=False, closed=True, due_on=DUE)
    assert _open(cause="reversed_by_person", chain=closed) is None
    assert _close("fixed_by_person", cause="reversed_by_person", chain=closed) is None


def test_a_close_in_an_archived_project_is_not_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    """Archived projects take no writes; if one did, the close writes no
    outcome. The same close in a live project inserts one (rule 7)."""

    class Recording:
        def __init__(self) -> None:
            self.statements: list[str] = []

        def execute(self, statement: object, *_: object, **__: object) -> object:
            self.statements.append(str(statement).split()[0])

            class Result:
                def scalar_one(self) -> datetime:
                    return datetime(2026, 12, 5, tzinfo=UTC)

                def all(self) -> list[object]:
                    return []

                def scalars(self) -> list[object]:
                    return []

            return Result()

    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    closed = _closed()
    state = fd.FindingState(
        project_id=uuid.uuid4(),
        group_id=uuid.uuid4(),
        check_type="sast",
        severity="high",
        due_on=date(2026, 12, 10),
        paused_on=None,
        archived=True,
    )
    archived = Recording()
    fd.record_close_outcomes(archived, [closed], {closed.finding_id: state})  # type: ignore[arg-type]
    # The day, the pauses; no INSERT.
    assert archived.statements == ["SELECT", "SELECT"]
    live = Recording()
    fd.record_close_outcomes(  # type: ignore[arg-type]
        live, [closed], {closed.finding_id: state._replace(archived=False)}
    )
    assert live.statements == ["SELECT", "SELECT", "INSERT"]


class _Rows:
    """A session whose one query answers with the given episode rows."""

    def __init__(self, rows: list[tuple[object, ...]]) -> None:
        # An 8-value row has no ``due_on_held``.
        self.rows = [(*r[:6], None, *r[6:]) if len(r) == 8 else r for r in rows]
        self.sent = 0

    def execute(self, *_: object, **__: object) -> object:
        self.sent += 1
        rows = self.rows

        class Result:
            def all(self) -> list[object]:
                from types import SimpleNamespace

                names = (
                    "finding_id",
                    "episode_no",
                    "open_cause",
                    "measured_from",
                    "close_kind",
                    "due_on_at_close",
                    "due_on_held",
                    "outcome",
                    "due_on",
                )
                return [
                    _Tuple(SimpleNamespace(**dict(zip(names, r, strict=True))), r) for r in rows
                ]

        return Result()


class _Tuple(tuple):  # type: ignore[type-arg]
    def __new__(cls, ns: object, values: tuple[object, ...]) -> _Tuple:
        made = super().__new__(cls, values)
        made.__dict__.update(vars(ns))
        return made


def test_a_chain_links_reversals_with_the_same_start_and_keeps_the_first_deadline() -> None:
    finding = uuid.uuid4()
    start = datetime(2026, 11, 1, tzinfo=UTC)
    session = _Rows(
        [
            (
                finding,
                1,
                "first_detected",
                start,
                "fixed_by_person",
                None,
                "met",
                date(2026, 12, 1),
            ),
            (
                finding,
                2,
                "reversed_by_person",
                start,
                "fixed_by_person",
                None,
                "met",
                date(2026, 12, 20),
            ),
            (finding, 3, "reversed_by_person", start, None, None, None, None),
        ]
    )
    episode = uuid.uuid4()
    chains = fd._chains(session, [(episode, finding, 3, "reversed_by_person", start)])  # type: ignore[arg-type]
    assert chains[episode] == fd.Chain(root=False, closed=False, due_on=date(2026, 12, 1))


def test_a_person_reopening_a_scan_fix_continues_its_chain() -> None:
    """Review L3: the scan's fix is not reversed (no ``reversed_at``), but
    the person's reopening carried its start on."""
    finding = uuid.uuid4()
    start = datetime(2026, 11, 1, tzinfo=UTC)
    session = _Rows([(finding, 1, "first_detected", start, "fixed_by_scan", None, "met", DUE)])
    episode = uuid.uuid4()
    found = fd._chains(session, [(episode, finding, 2, "reversed_by_person", start)])  # type: ignore[arg-type]
    assert found[episode] == fd.Chain(root=False, closed=False, due_on=DUE)


def test_a_switch_close_gives_its_chain_the_deadline_in_force_at_the_close() -> None:
    """Review H3: no row for the switch's close, its kept deadline instead."""
    finding = uuid.uuid4()
    start = datetime(2026, 11, 1, tzinfo=UTC)
    session = _Rows([(finding, 1, "first_detected", start, "closed_by_config", DUE, None, None)])
    episode = uuid.uuid4()
    found = fd._chains(session, [(episode, finding, 2, "reversed_by_config", start)])  # type: ignore[arg-type]
    assert found[episode] == fd.Chain(root=False, closed=False, due_on=DUE)
    # An earlier written deadline comes first.
    earlier = date(2026, 11, 20)
    session = _Rows(
        [
            (finding, 1, "first_detected", start, "fixed_by_person", None, "met", earlier),
            (finding, 2, "reversed_by_person", start, "closed_by_config", DUE, None, None),
        ]
    )
    found = fd._chains(session, [(episode, finding, 3, "reversed_by_config", start)])  # type: ignore[arg-type]
    assert found[episode].due_on == earlier


def test_a_deadline_kept_for_a_hold_comes_after_a_row_and_before_a_switch_close() -> None:
    """Re-check A: the deadline an episode kept while a held resolution was
    pending is that episode's, after its row's and before the one a
    switch's close kept."""
    finding = uuid.uuid4()
    start = datetime(2026, 11, 1, tzinfo=UTC)
    held, later = date(2026, 11, 10), date(2026, 12, 30)
    episode = uuid.uuid4()
    session = _Rows(
        [(finding, 1, "first_detected", start, "closed_by_config", later, held, None, None)]
    )
    found = fd._chains(session, [(episode, finding, 2, "reversed_by_config", start)])  # type: ignore[arg-type]
    assert found[episode].due_on == held
    session = _Rows(
        [(finding, 1, "first_detected", start, "fixed_by_scan", None, held, "met", DUE)]
    )
    found = fd._chains(session, [(episode, finding, 2, "reversed_by_person", start)])  # type: ignore[arg-type]
    assert found[episode].due_on == DUE


def test_a_chain_stops_where_no_reopening_continues_the_episodes() -> None:
    finding = uuid.uuid4()
    start = datetime(2026, 11, 1, tzinfo=UTC)
    back = datetime(2026, 12, 2, tzinfo=UTC)
    episode = uuid.uuid4()
    # A close the record did not see, even from the same (unknown) start.
    unseen = _Rows([(finding, 1, "seeded", None, "closed_unrecorded", None, "missed", DUE)])
    found = fd._chains(unseen, [(episode, finding, 2, "reversed_by_person", None)])  # type: ignore[arg-type]
    assert found[episode] == fd.Chain()
    # Still open (no close to continue).
    still_open = _Rows([(finding, 1, "first_detected", start, None, None, "missed", DUE)])
    found = fd._chains(still_open, [(episode, finding, 2, "reversed_by_person", start)])  # type: ignore[arg-type]
    assert found[episode] == fd.Chain()
    # Another start: not the same remediation.
    other = _Rows([(finding, 1, "first_detected", start, "closed_by_person", None, "missed", DUE)])
    found = fd._chains(other, [(episode, finding, 2, "reversed_by_person", back)])  # type: ignore[arg-type]
    assert found[episode] == fd.Chain()
    # The same with the link intact: the earlier miss closes the chain.
    linked = _Rows([(finding, 1, "first_detected", start, "closed_by_person", None, "missed", DUE)])
    found = fd._chains(linked, [(episode, finding, 2, "reversed_by_person", start)])  # type: ignore[arg-type]
    assert found[episode] == fd.Chain(root=False, closed=True, due_on=DUE)


def test_no_query_for_an_episode_that_is_not_a_reversal() -> None:
    session = _Rows([])
    episode = uuid.uuid4()
    found = fd._chains(session, [(episode, uuid.uuid4(), 2, "recurred", None)])  # type: ignore[arg-type]
    assert (found[episode], session.sent) == (fd.Chain(), 0)


def test_the_guide_states_when_the_judging_runs() -> None:
    """Rule 4: the hour the guide names is the beat's."""
    from tasks.celery_app import _build_beat_schedule

    entry = _build_beat_schedule()["security-finding-sla-refresh-hourly"]
    assert entry["task"] == "trustedoss.security_finding_sla_refresh"
    assert entry["schedule"].minute == {5}  # type: ignore[attr-defined]
    repo = Path(__file__).resolve().parents[4]
    ko = repo / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"
    for page, words in (
        (
            repo / "docs-site/docs/admin-guide/finding-history.md",
            ("(at minute 5)", "{#deadline-outcomes}"),
        ),
        (ko / "admin-guide/finding-history.md", ("매시 5분", "{#deadline-outcomes}")),
    ):
        text = page.read_text()
        for word in words:
            assert word in text, (page, word)
