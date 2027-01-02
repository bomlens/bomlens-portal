# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Apply the decisions about a source match to the scan that has just been stored.

The scan is stored without any decision first, and is still running: nobody reads
it. Then the same steps a preview does (:mod:`tasks.source_match_compute`) say what
stays, and one transaction puts that in the place of the first result. Whatever
goes wrong leaves the scan as it was stored: it succeeds, and is stricter.

Which decisions:

* those of the bundle in force for the scan's own ref and origin, when it has one;
* else those in force for the default branch that hold here and let nothing go that
  is held against the project. An approval is for the ref it was given for.

An own bundle is judged again. What disappears has to be among what was allowed when
it was confirmed. One that nobody approved must not need an approval by today's
settings. Otherwise none of it is applied (``held``).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Final

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.db import build_engine, sync_session_scope
from integrations.bomlens.contract import BomLensContractError
from integrations.bomlens.engine import BomLensEngineError
from integrations.bomlens.match_review import ReviewFolders
from models import Organization, Project, Scan, Team
from models.source_match import (
    MATCH_VERIFIED,
    ORIGIN_BRANCH,
    ORIGIN_UNREADABLE,
    OUTCOME_APPLIED,
    OUTCOME_FAILED,
    OUTCOME_HELD,
    OUTCOME_NONE,
    STATE_DECIDED,
    STATE_RECHECK,
    TIER_DECIDE,
    SourceMatchBundle,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from services.purl_build import purl_without_version
from services.source_match import (
    EvidenceTooLarge,
    carried_now,
    evidence_key,
    fits,
    found_by,
    known_default_branch,
    left_out_entry,
    note_decisions,
    of_another_commit,
    with_critical_cves,
)
from services.source_match_effect import (
    Facts,
    Hit,
    approval_needed,
    entries,
    gone_purls,
    hits_in,
    kept_findings,
    let_go,
    load,
    unchecked,
)
from services.source_match_premises import connected
from services.source_match_preview import ENGINE_FAILED, INTERNAL_ERROR, effective_bundle
from services.source_match_switch import lock_project, lock_registration, why_off
from tasks._scan_pipeline import ScanSaveDeferred, run_save_step
from tasks.source_match_before import Before
from tasks.source_match_compute import (
    Applied,
    ComputeFailed,
    Decisions,
    Inputs,
    check_size,
    copy_files,
    inputs_of,
    rechecks,
    reviewed_by_engine,
    to_check,
    undecided,
    with_decisions,
    workspace,
)
from tasks.source_match_rebuild import MatchFiles, chosen_sbom, library_key, read_files
from tasks.source_match_result import outcome_of
from tasks.source_match_run import seconds_left
from tasks.source_match_trivy import Answer, ask, new_purls

log = structlog.get_logger("source_match.apply")

#: Seconds the scan has to have left: two runs of the engine at their limit, and the
#: steps after this one.
MIN_SECONDS_LEFT: Final = 900.0
#: Of that, what the steps after Trivy need, and its own end when it is stuck.
_SECONDS_AFTER_TRIVY: Final = 600.0
#: How long to look for decisions of the default branch that let nothing go, where
#: all of them together do.
_CHOOSING_SECONDS: Final = 60.0

#: ``review_detail["reason"]`` besides ``services.source_match_preview.FAILURE_REASONS``.
#: Failed:
NO_TIME_LEFT: Final = "no_time_left"
TOO_LARGE: Final = "evidence_too_large"
CHANGED: Final = "changed_meanwhile"
#: Held:
NOT_ALLOWED: Final = "not_allowed"
NEEDS_APPROVAL: Final = "needs_approval"
NEW_ADDRESS: Final = "new_address"


@dataclass(frozen=True)
class Chosen:
    """What the scan becomes with the decisions."""

    applied: Applied
    #: The SBOM the scan has from now on, and its bytes where the engine wrote them.
    sbom: dict[str, Any]
    data: bytes | None
    #: The package URLs the scan has only by the decisions, and the ``Results`` of
    #: Trivy about them.
    new_purls: frozenset[str] = frozenset()
    trivy: Sequence[dict[str, Any]] = ()


#: Puts it in the place of what is stored, in the given transaction.
Swap = Callable[[Session, Chosen], None]


class _Changed(Exception):
    """The bundle or the evidence is not the one the decisions were judged with."""


@dataclass(frozen=True)
class _Found:
    bundle_id: uuid.UUID
    #: Of the scan's own ref and origin, not of the default branch.
    own: bool
    place: tuple[str | None, str]


@dataclass(frozen=True)
class _Given:
    bundle_id: uuid.UUID
    decisions: Decisions
    allowed: Sequence[dict[str, Any]]
    approved: bool
    #: As in :class:`_Found`.
    own: bool
    place: tuple[str | None, str]


@dataclass(frozen=True)
class _Worked:
    """What the decisions make of the scan, before the last look at the policies."""

    given: _Given
    inputs: Inputs
    #: The approval setting they were chosen under.
    mode: str
    before: list[dict[str, Any]]
    #: The decisions that are applied, by their place.
    places: Collection[int]
    recheck: Mapping[int, str]
    #: Of the default branch: they hold here and would let something go.
    proposals: Sequence[int]
    chosen: Chosen

    @property
    def changed(self) -> bool:
        """Whether anything is different with them, also only what is said of a
        library or of a hidden one."""
        applied = self.chosen.applied
        changes = applied.changes
        carried = sum("carried" in x for x in applied.libraries)
        return bool(changes.gone or changes.reviewed) or carried != len(self.inputs.carried)


def _bundle_for(session: Session, scan: Scan, generation: int) -> _Found | None:
    """The bundle whose decisions the scan gets."""
    ref, origin = evidence_key(scan)
    own = None
    if not of_another_commit(scan) and (ref is not None or origin != ORIGIN_UNREADABLE):
        own = (ref, origin)
    places = [own] if own is not None else []
    # The name of the branch as somebody or git gave it. Nothing is applied by a guess.
    default = known_default_branch(session, scan.project_id)
    if default is not None and (default, ORIGIN_BRANCH) != own:
        places.append((default, ORIGIN_BRANCH))
    for place in places:
        bundle_id = session.scalar(effective_bundle(scan.project_id, *place, generation))
        if bundle_id is not None:
            return _Found(bundle_id, place == own, place)
    return None


def _mode(session: Session, project_id: uuid.UUID) -> str:
    return session.scalars(
        select(Organization.policy_change_approval)
        .join(Team, Team.organization_id == Organization.id)
        .join(Project, Project.team_id == Team.id)
        .where(Project.id == project_id)
        .execution_options(populate_existing=True)
    ).one()


def _load(scan_uuid: uuid.UUID) -> tuple[_Given, Inputs, str] | None:
    """The decisions for the scan and what they are about. ``None`` without any."""
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        result = session.get(SourceMatchResult, scan_uuid)
        if scan is None or result is None or result.status != MATCH_VERIFIED:
            return None
        if why_off(session, scan.project_id, result.generation) is not None:
            return None
        review = session.scalar(
            select(SourceMatchReview).where(SourceMatchReview.scan_id == scan_uuid)
        )
        found = _bundle_for(session, scan, result.generation) if review is not None else None
        if review is None or found is None or review.problem is not None:
            return None
        check_size(session, review, (found.bundle_id,))
        bundle = session.get(SourceMatchBundle, found.bundle_id)
        if bundle is None:
            return None
        given = _Given(
            bundle.id,
            Decisions.of(bundle),
            bundle.allowed or (),
            bundle.approved,
            found.own,
            found.place,
        )
        ref, origin = given.place
        inputs = inputs_of(
            session,
            review,
            generation=result.generation,
            carried=carried_now(session, scan, result.evidence or {}),
            new=given.decisions,
            scope=None if given.own else {"ref": ref, "origin": origin},
        )
        mode = _mode(session, scan.project_id)
        session.expunge_all()
    return given, inputs, mode


def _facts(
    project_id: uuid.UUID, scan_id: uuid.UUID, lists: Sequence[list[dict[str, Any]]]
) -> Facts:
    async def read() -> Facts:
        engine = build_engine()
        try:
            async with AsyncSession(engine) as session:
                return await load(
                    session,
                    project_id=project_id,
                    scan_id=scan_id,
                    lists=lists,
                    now=datetime.now(UTC),
                )
        finally:
            await engine.dispose()

    return asyncio.run(read())


def _harmless(
    inputs: Inputs,
    given: Decisions,
    valid: Sequence[int],
    files: MatchFiles,
    kept: Before,
    before: list[dict[str, Any]],
    answer: Answer,
    approved: bool,
) -> list[int]:
    """The decisions that let nothing go: all, or as many as can be found in time,
    always with those they depend on. Without an approval, none that brings in a
    library whose CVEs cannot be looked up."""

    def libraries(places: Sequence[int]) -> list[dict[str, Any]]:
        return answer.noted(with_decisions(inputs, given, places, files, kept).libraries)

    facts = _facts(inputs.project_id, inputs.scan_id, (before, libraries(valid)))

    def lets_go(places: Sequence[int]) -> bool:
        after = libraries(places)
        if not approved and unchecked(before, after):
            return True
        return any(let_go(before, after, facts))

    if not lets_go(valid):
        return list(valid)
    until = time.monotonic() + _CHOOSING_SECONDS
    chosen: list[int] = []
    for group in connected(given.decisions, given.document, inputs.items, valid):
        if time.monotonic() > until:
            log.warning("source_match_decisions_not_all_tried", scan_id=str(inputs.scan_id))
            break
        # With those before it: one more can take away the last known score.
        if not lets_go([*chosen, *group]):
            chosen += group
    return sorted(chosen)


def _work_out(
    given: _Given, inputs: Inputs, mode: str, left: Callable[[], float]
) -> _Worked:
    decisions = given.decisions
    with workspace() as folder:
        folders = ReviewFolders(work=folder, inputs=folder / "inputs")
        kept = copy_files(inputs.review, folders.inputs)
        files = read_files(folders.inputs, kept)
        before = undecided(inputs, files, kept)
        recheck = to_check(inputs, decisions, kept, folders)
        valid = [place for place in range(len(decisions.document)) if place not in recheck]
        # Under ``all`` every confirmation needs an approval, and this one has none.
        places = [] if not given.own and mode == "all" else valid
        applied = with_decisions(inputs, decisions, places, files, kept)
        seconds = left() - _SECONDS_AFTER_TRIVY
        answer = ask(folder, before, [applied.libraries], seconds=seconds)
        before = answer.noted(before)
        if not given.own and places:
            places = _harmless(
                inputs, decisions, places, files, kept, before, answer, given.approved
            )
            applied = with_decisions(inputs, decisions, places, files, kept)
        reviewed = reviewed_by_engine(
            inputs, decisions, places, applied.changes, files, folders
        )
    applied = replace(applied, libraries=answer.noted(applied.libraries))
    new = new_purls(before, [applied.libraries])
    engine_sbom = files.sbom if reviewed is None else reviewed.document
    sbom = chosen_sbom(files, engine_sbom, applied.changes)
    data = reviewed.data if reviewed is not None and sbom is engine_sbom else None
    return _Worked(
        given,
        inputs,
        mode,
        before,
        places,
        recheck,
        sorted(set(valid) - set(places)),
        Chosen(applied, sbom, data, frozenset(new), answer.report_of(new)),
    )


def _made_by(worked: _Worked, item: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The decisions about the libraries of ``item``."""
    names = {library_key(part["name"]) for part in (item, *item.get("also", ()))}
    found = []
    for place in worked.places:
        entry = worked.given.decisions.document[place]
        decision = worked.given.decisions.decisions[place]
        if names & set(worked.inputs.items[decision["item_number"]].libraries):
            found.append(
                {
                    "sequence": decision["sequence"],
                    "item_number": decision["item_number"],
                    "decision": entry["decision"],
                }
            )
    return found


def _without_data(
    facts: Facts, gone: Collection[str], let_go: Collection[Hit]
) -> list[dict[str, Any]]:
    """Of a block for data that is missing altogether, which is of no package: the
    CVEs of the packages that go, for each of which there was none."""
    rules = sorted(hit.rule for hit in let_go if hit.purl is None)
    return [
        {"rule": rule, "purl": row.purl, "value": row.cve}
        for rule in rules
        for row in (*facts.findings, *facts.of_lists, *facts.replaced)
        if row.purl in gone
    ]


def _excluded(
    worked: _Worked,
    of: tuple[str | None, str],
    before: Sequence[dict[str, Any]],
    after: Sequence[dict[str, Any]],
    dropped: Sequence[dict[str, Any]],
    without_data: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """What the decisions took out of the components (``before`` and ``after`` as the
    evidence has them) and of the evidence that is carried on (``dropped``)."""
    allowed = [*(worked.given.allowed if worked.given.own else ()), *without_data]

    def allowed_of(purl: str) -> list[dict[str, Any]]:
        return [x for x in allowed if x["purl"] in (purl, purl_without_version(purl))]

    def names_of(item: Mapping[str, Any]) -> set[str]:
        return {library_key(part["name"]) for part in (item, *item.get("also", ()))}

    stays = {item["purl"]: item for item in after}
    #: With a corrected version, by the package URL before.
    moved: dict[str, list[dict[str, Any]]] = {}
    for library in worked.chosen.applied.libraries:
        for purl in library.get("replaces", ()):
            if library["purl"] in stays:
                moved.setdefault(purl, []).append(stays[library["purl"]])
    gone: list[dict[str, Any]] = []
    for item in before:
        now = stays.get(item["purl"])
        others = moved.get(item["purl"], ())
        if now is None:
            if not others:
                gone.append(item)
                continue
            # It is there in another version, and its licences are judged with that.
            left = {**item, "licenses": _less(item["licenses"], others)}
            if left["licenses"] or allowed_of(item["purl"]):
                gone.append(left)
            continue
        names = names_of(now).union(*map(names_of, others))
        parts = [
            part
            for part in (item, *item.get("also", ()))
            if library_key(part["name"]) not in names
        ]
        if not parts:
            continue
        # Another library has the address, and its CVEs. Only what is not there any
        # more is missing.
        gone.append(
            {
                **{key: value for key, value in parts[0].items() if key != "also"},
                "purl": item["purl"],
                "licenses": _less(item["licenses"], (now, *others)),
                "critical_cves": [],
                **({"also": parts[1:]} if parts[1:] else {}),
            }
        )
    return [
        left_out_entry(
            item,
            of=of,
            bundle_id=worked.given.bundle_id,
            decisions=_made_by(worked, item),
            allowed=allowed_of(item["purl"]),
        )
        for item in (
            *gone,
            # What a decision put in is a library of the scan where it is applied.
            *(x for x in dropped if x["purl"] not in stays or not x.get("put_in")),
        )
    ]


def _less(licenses: Sequence[str], others: Iterable[Mapping[str, Any]]) -> list[str]:
    there = {name for other in others for name in other["licenses"]}
    return [name for name in licenses if name not in there]


def _numbers(worked: _Worked, places: Collection[int]) -> list[str]:
    decisions = worked.given.decisions.decisions
    return [decisions[place]["item_number"] for place in places]


def _start_items(
    session: Session, worked: _Worked, result: SourceMatchResult, *, applied: bool
) -> None:
    """Say of each item what became of the decision about it, and count what is
    left. One that is held is to be decided again."""
    row = SourceMatchItem
    review_id = worked.inputs.review.id
    states = {STATE_DECIDED: _numbers(worked, worked.places) if applied else []}
    if worked.given.own:
        everything = range(len(worked.given.decisions.document))
        states[STATE_RECHECK] = _numbers(worked, worked.recheck if applied else everything)
    for state, numbers in states.items():
        if numbers:
            session.execute(
                update(row)
                .where(row.review_id == review_id, row.item_number.in_(numbers))
                .values(first_state=state)
                .execution_options(synchronize_session=False)
            )
    result.review_count = session.scalar(
        select(func.count())
        .select_from(row)
        .where(
            row.review_id == review_id,
            row.tier == TIER_DECIDE,
            row.first_state.is_distinct_from(STATE_DECIDED),
        )
    )


def _judge(
    worked: _Worked, facts: Facts, gone: set[Hit], new: set[str], mode: str
) -> dict[str, Any] | None:
    """Why the decisions are held, or ``None``."""
    if new:
        return {"reason": NEW_ADDRESS, "purls": sorted(new)}
    if not worked.given.own:
        # Chosen because nothing went. A policy has changed since.
        return {"reason": NOT_ALLOWED, "beyond": entries(gone)} if gone else None
    gone = gone | unchecked(worked.before, worked.chosen.applied.libraries)
    beyond = gone - hits_in(worked.given.allowed)
    if beyond:
        return {"reason": NOT_ALLOWED, "beyond": entries(beyond)}
    if not worked.given.approved and approval_needed(gone, mode):
        return {"reason": NEEDS_APPROVAL, "beyond": entries(gone)}
    return None


def _save(scan_uuid: uuid.UUID, worked: _Worked, swap: Swap) -> bool:
    """Judge what the decisions do by the policies of now, and put it in place.
    Whether it was. The locks are held against a confirmation and against another
    scan that leaves evidence."""
    applied, inputs = worked.chosen.applied, worked.inputs
    with sync_session_scope() as session:
        session.execute(lock_registration(exclusive=False))
        session.execute(lock_project(inputs.project_id, exclusive=False))
        scan = session.get(Scan, scan_uuid)
        result = session.get(SourceMatchResult, scan_uuid)
        if scan is None or result is None or scan.status != "running":
            return False
        now = _bundle_for(session, scan, result.generation)
        seen = carried_now(session, scan, result.evidence or {})
        if now is None or now.bundle_id != worked.given.bundle_id or seen != inputs.carried:
            raise _Changed
        if why_off(session, scan.project_id, result.generation) is not None:
            raise _Changed
        mode = _mode(session, scan.project_id)
        if not worked.given.own and mode != worked.mode:
            # Which of the default branch's decisions are taken depends on it.
            raise _Changed
        facts = _facts(scan.project_id, scan_uuid, (worked.before, applied.libraries))
        gone, new = let_go(worked.before, applied.libraries, facts)
        held = _judge(worked, facts, gone, new, mode)
        detail: dict[str, Any] = held or {}
        if worked.given.own and worked.recheck:
            detail["recheck"] = rechecks(worked.given.decisions, worked.recheck)
        if worked.proposals:
            detail["proposals"] = _numbers(worked, worked.proposals)
        result.bundle_id = worked.given.bundle_id
        result.review_outcome = (
            OUTCOME_HELD if held else OUTCOME_APPLIED if worked.places else OUTCOME_NONE
        )
        result.review_detail = detail or None
        _start_items(session, worked, result, applied=held is None)
        changes = held is None and worked.changed
        if changes:
            _note(session, scan, result, worked, facts, seen, gone)
            swap(session, worked.chosen)
        session.commit()
    return changes


def _note(
    session: Session,
    scan: Scan,
    result: SourceMatchResult,
    worked: _Worked,
    facts: Facts,
    seen: list[dict[str, Any]],
    let_go: Collection[Hit],
) -> None:
    applied = worked.chosen.applied
    before = with_critical_cves(session, scan.id, (result.evidence or {})["components"])
    gone = gone_purls(applied.libraries, worked.before, facts.rules)
    outcome = outcome_of(
        applied.matched,
        worked.inputs.digests,
        generation=result.generation,
        host=result.host,
        review_count=None,
    )
    found = found_by(outcome)
    for item in found["components"]:
        names = {library_key(part["name"]) for part in (item, *item.get("also", ()))}
        if put_in := sorted(names & applied.put_in):
            item["put_in"] = put_in
    stay = [item for item in applied.libraries if "carried" in item]
    kept = [place for place, item in enumerate(seen) if item in stay]
    excluded = _excluded(
        worked,
        evidence_key(scan),
        before,
        found["components"],
        [item for item in seen if item not in stay],
        _without_data(facts, gone, let_go),
    )
    cves = {item["purl"]: item["critical_cves"] for item in before}
    if not fits(
        [
            *({**x, "critical_cves": cves.get(x["purl"], [])} for x in found["components"]),
            *stay,
            *excluded,
        ]
    ):
        raise EvidenceTooLarge
    note_decisions(
        session,
        result,
        components=found["components"],
        gone=sorted(applied.changes.gone),
        seen=seen,
        kept=kept,
        excluded=excluded,
        open_findings=kept_findings(facts.stored, gone),
        new_purls=sorted(worked.chosen.new_purls),
    )
    result.included_count = sum(not x.declared for x in outcome.components)
    session.flush()


class _Unanswered(Exception):
    """Whether it was saved could not be asked."""

    def __init__(self, worked: _Worked) -> None:
        super().__init__()
        self.worked = worked


def _saved(scan_uuid: uuid.UUID, worked: _Worked) -> bool | None:
    """Whether :func:`_save` put the decisions in place. ``None``: it saved nothing.
    Each run starts with a row that names no bundle."""
    with sync_session_scope() as session:
        result = session.get(SourceMatchResult, scan_uuid)
        if result is None or result.bundle_id != worked.given.bundle_id:
            return None
        return result.review_outcome in (OUTCOME_APPLIED, OUTCOME_NONE) and worked.changed


def _failed(scan_uuid: uuid.UUID, reason: str, cause: str | None) -> bool:
    """Say why nothing was applied. ``False``: something was."""
    log.warning(
        "source_match_decisions_not_applied",
        scan_id=str(scan_uuid),
        reason=reason,
        cause=cause,
    )
    with sync_session_scope() as session:
        noted = session.scalar(
            update(SourceMatchResult)
            # One that names a bundle has been saved, whatever went wrong after that.
            .where(SourceMatchResult.scan_id == scan_uuid, SourceMatchResult.bundle_id.is_(None))
            .values(review_outcome=OUTCOME_FAILED, review_detail={"reason": reason})
            .returning(SourceMatchResult.scan_id)
            .execution_options(synchronize_session=False)
        )
        session.commit()
    return noted is not None


def _try(scan_uuid: uuid.UUID, swap: Swap) -> Chosen | None:
    loaded = _load(scan_uuid)
    if loaded is None:
        return None
    left = seconds_left(scan_uuid)
    if left() < MIN_SECONDS_LEFT:
        raise ComputeFailed(NO_TIME_LEFT)
    worked = _work_out(*loaded, left)
    try:
        changed = run_save_step(scan_uuid, lambda: _save(scan_uuid, worked, swap))
    except (SoftTimeLimitExceeded, ScanSaveDeferred, _Changed):
        raise
    except Exception as exc:  # noqa: BLE001 - raised again unless it was saved
        # The answer to a commit can be lost, and the scan is as it says then.
        try:
            saved = _saved(scan_uuid, worked)
        except SoftTimeLimitExceeded:
            raise
        except Exception as again:  # noqa: BLE001 - asked once more when it is noted
            raise _Unanswered(worked) from again
        if saved is None:
            raise
        log.warning("source_match_apply_answer_lost", error=type(exc).__name__)
        changed = saved
    return worked.chosen if changed else None


def apply_decisions(scan_uuid: uuid.UUID, swap: Swap) -> Chosen | None:
    """Apply what was decided to the scan. ``None``: it is as it was stored."""
    unanswered: _Worked | None = None
    cause: str | None = None
    try:
        try:
            return _try(scan_uuid, swap)
        except _Changed:
            return _try(scan_uuid, swap)
    except (SoftTimeLimitExceeded, ScanSaveDeferred):
        raise
    except ComputeFailed as exc:
        reason, cause = str(exc), exc.cause
    except _Changed:
        reason = CHANGED
    except EvidenceTooLarge:
        reason = TOO_LARGE
    except (BomLensEngineError, BomLensContractError) as exc:
        log.warning("source_match_apply_engine_failed", error=type(exc).__name__)
        reason = ENGINE_FAILED
    except _Unanswered as exc:
        log.error("source_match_apply_unanswered", error=type(exc.__cause__).__name__)
        reason, unanswered = INTERNAL_ERROR, exc.worked
    except Exception as exc:  # noqa: BLE001 - the scan succeeds without the decisions
        # The message can quote file names and licences of the source.
        log.error("source_match_apply_failed", error=type(exc).__name__)
        reason = INTERNAL_ERROR
    if not _failed(scan_uuid, reason, cause) and unanswered is not None:
        return unanswered.chosen if _saved(scan_uuid, unanswered) else None
    return None


__all__ = ["MIN_SECONDS_LEFT", "Chosen", "Swap", "apply_decisions"]
