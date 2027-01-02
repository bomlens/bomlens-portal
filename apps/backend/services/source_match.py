# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Store what a source match said about a scan.

Two steps, both on the worker's session and committed by its caller:

1. :func:`record_result`, in the transaction that saves the scan's components.
2. :func:`settle_on_success`, in the transaction that marks the scan succeeded.
   A confirmed match then replaces the evidence of its ref and origin
   (:func:`evidence_key`); any other result
   gets a copy of the evidence it is judged on. A scan that fails or is
   cancelled reaches neither, so it changes no evidence.

A scan that was not matched has no result row, and both steps leave it alone.

What evidence is judged by is decided when it is read, not here. The one part
that would go stale is the list of critical CVEs. A re-match of the scan the evidence
came from brings it up to date (:func:`refresh_critical_cves`). Once that scan is
no longer re-matched the last list stands, and so does the copy a scan was given.
"""

from __future__ import annotations

import json
import string
import unicodedata
import uuid
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import chain
from typing import Any, Final

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import (
    ColumnElement,
    String,
    Text,
    and_,
    case,
    cast,
    delete,
    exists,
    func,
    literal,
    literal_column,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.orm import Session
from sqlalchemy.sql.selectable import ScalarSelect

from integrations.bomlens.contract import EngineResult, storable_text
from models import (
    ComponentVersion,
    License,
    LicenseFinding,
    Project,
    Scan,
    Vulnerability,
    VulnerabilityFinding,
)
from models.source_match import (
    MATCH_UNVERIFIED,
    MATCH_VERIFIED,
    MATCH_WITHDRAWN,
    ORIGIN_BRANCH,
    ORIGIN_FALLBACK,
    ORIGIN_OTHER_REF,
    ORIGIN_UNREADABLE,
    ORIGIN_UPLOAD,
    REASON_EVIDENCE_TOO_LARGE,
    REVIEW_UNREADABLE,
    UNVERIFIED_REASONS,
    WITHDRAWN_REASONS,
    SourceMatchEvidence,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from models.source_match_registration import SourceMatchRegistration
from services.baseline_scan import (
    REF_WHITESPACE,
    TAGS,
    is_baseline_scan,
    is_shared_tag_name,
    is_uploaded_archive,
    main_line_ref,
)
from services.engine_login import FETCHED_REF_KEY
from services.license_expression import ExpressionParseError, fold_expression
from services.purl_build import purl_without_version
from services.source_match_files import KeptReview
from services.source_match_items import ReviewItem, digests_of
from services.source_match_switch import (
    evidence_state,
    lock_project,
    lock_registration,
    why_off,
)

log = structlog.get_logger("source_match")

#: Evidence over either limit is not cut: the match counts as not confirmed and
#: the evidence there is stays.
MAX_EVIDENCE_COMPONENTS: Final = 5_000
MAX_EVIDENCE_BYTES: Final = 2 * 1024 * 1024

#: How long the files of a review stay after a newer one took its place.
REPLACED_REVIEW_DAYS: Final = 30

#: The run record of the engine on a scan (``tasks.scan_source_bomlens``).
ENGINE_RUN: Final = "scan_engine_run"

_REASONS: Final[Mapping[str, tuple[str | None, ...]]] = {
    MATCH_VERIFIED: (None,),
    MATCH_UNVERIFIED: UNVERIFIED_REASONS,
    MATCH_WITHDRAWN: WITHDRAWN_REASONS,
}


#: Why an item of evidence was carried on (:func:`_carried`).
CARRIED_NAME_DECLARED: Final = "name_declared"
CARRIED_DECLARED_OTHERWISE: Final = "declared_otherwise"
#: It is there by a decision alone, and the scan did not get the decision.
CARRIED_PUT_IN: Final = "decision_not_applied"
#: What a library that decisions took out has in ``excluded`` beside its entry
#: (:func:`left_out_entry`).
_MARKS: Final = frozenset({"of", "bundle_id", "decisions", "allowed"})
_ASCII_LOWER: Final = {ord(c): c.lower() for c in string.ascii_uppercase}


class EvidenceTooLarge(Exception):
    """The components do not fit the limits above."""


@dataclass(frozen=True)
class MatchedComponent:
    """A component the match put into the SBOM, as the scan stores it.

    ``purl`` carries the version. ``licenses`` all apply; they are not a choice.
    """

    purl: str
    name: str
    version: str | None = None
    licenses: tuple[str, ...] = ()
    #: Other libraries recognised under the same package URL. The SBOM has one of
    #: them; ``licenses`` has those of all.
    also: tuple[SameAddress, ...] = ()
    #: A package manager declared it, without a licence. The match gave it one,
    #: and nothing else is known by the match alone.
    declared: bool = False
    #: Of the files it was recognised by (``services.source_match_items``).
    files_sha256: str | None = None


@dataclass(frozen=True)
class SameAddress:
    """A library that shares its package URL with the one the SBOM has."""

    name: str
    version: str | None = None
    licenses: tuple[str, ...] = ()
    files_sha256: str | None = None


@dataclass(frozen=True)
class LeftOut:
    """A library the engine recognised and kept out of the SBOM, because a
    declared package has its name."""

    name: str
    licenses: tuple[str, ...] = ()


@dataclass(frozen=True)
class AlsoDeclared:
    """A library that a package manager declared too."""

    purl: str
    name: str
    licenses: tuple[str, ...]
    #: As the declared component is stored.
    declared_purl: str
    #: Whether the match's licences count for it, because it was declared without
    #: any. Otherwise they are only compared with its own.
    counts: bool = False
    #: The names it was declared with that nobody could read. They are not stored,
    #: and the match can have the same ones.
    declared_unread: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceMatchOutcome:
    """What was decided about one scan's source match, for :func:`record_result`."""

    status: str
    generation: int
    host: str
    reason: str | None = None
    #: Of a confirmed match only. Empty when nothing was put into the SBOM.
    components: tuple[MatchedComponent, ...] = ()
    #: Items in the review queue, or ``None`` when the engine wrote none.
    review_count: int | None = None
    #: Of a confirmed match only.
    left_out: tuple[LeftOut, ...] = ()
    also_declared: tuple[AlsoDeclared, ...] = ()

    def __post_init__(self) -> None:
        if self.reason not in _REASONS.get(self.status, ()):
            raise ValueError(f"not a source match status and reason: {self.status}, {self.reason}")
        if self.status != MATCH_VERIFIED and (
            self.components
            or self.left_out
            or self.also_declared
            or self.review_count is not None
        ):
            raise ValueError("only a confirmed source match has components or a review")


def _raw_ref_key(raw: Any) -> str | None:
    """The key of a ref ``scans.ref`` has no room for (``한국어``, ``fix#1``), or
    ``None`` for one git has no name for.

    The name as git compares it, byte for byte: a composed and a decomposed form
    of one Hangul name are two branches to git, and only the form a host has can
    be fetched. ``refs/heads/x`` and ``x`` are one branch; a tag keeps its prefix.
    What the worker refuses to fetch (white space, ``..``, a leading dash, over
    255 characters) gets the default branch's code, so it has no key of its own.
    """
    if not isinstance(raw, str):
        return None
    value = raw.strip(REF_WHITESPACE)
    if not value or len(value) > 255 or value.startswith("-") or ".." in value:
        return None
    if any(ch.isspace() or unicodedata.category(ch) in ("Cc", "Cs") for ch in value):
        return None
    return value.removeprefix("refs/heads/") or None


def evidence_key(scan: Scan) -> tuple[str | None, str]:
    """The ref and origin (``models.source_match.SCAN_ORIGINS``) that a scan's
    evidence and review are kept under.

    A ``branch`` scan is one :mod:`services.baseline_scan` would count if its ref
    were the default branch, and whose name git did not take for a tag's. Its rule
    for a pinned commit is left out: that is about the scan's age, and only a ref's
    current result leaves evidence. One that asked for no ref is of the branch git
    gave it, when that is known. A tag called like the key of a change request
    (``pr-12``) keeps its prefix.
    """
    metadata = dict(scan.scan_metadata or {})
    if scan.sha_source is not None:
        # What the last run recorded with the commit. The note can be an earlier run's.
        metadata.pop("ref_fallback", None)
    asked = metadata.get("ref")
    ref = scan.ref
    if asked is not None and ref is None:
        ref = _raw_ref_key(asked)
        if ref is None:
            return None, ORIGIN_UNREADABLE
    if is_uploaded_archive(kind=scan.kind, metadata=metadata):
        return ref, ORIGIN_UPLOAD
    # The commit's record says so too when the note in the metadata was lost, and
    # a ref the worker would not fetch got the default branch without one.
    if (
        metadata.get("ref_fallback") is not None
        or scan.sha_source == "ref_fallback"
        or (asked is not None and scan.sha_source == "default_branch")
    ):
        return ref, ORIGIN_FALLBACK
    if ref is not None and scan.ref is None:
        return ref, ORIGIN_UNREADABLE
    fetched = metadata.get(FETCHED_REF_KEY)
    for name in (fetched, asked):
        # A bare name can be a tag's: git said so.
        if isinstance(name, str) and name.strip(REF_WHITESPACE).startswith(TAGS):
            shared = is_shared_tag_name(f"{TAGS}{ref}")
            return f"{TAGS}{ref}" if shared else ref, ORIGIN_OTHER_REF
    names_its_branch = is_baseline_scan(
        kind=scan.kind,
        metadata=metadata,
        scan_ref=scan.ref,
        default_branch=scan.ref,
        requested_sha=None,
        scanned_sha=None,
        ref_tip_sha=None,
    )
    if not names_its_branch:
        return ref, ORIGIN_OTHER_REF
    return ref or scan.fetched_branch, ORIGIN_BRANCH


def scan_ref_of(ref: str | None) -> str | None:
    """``Scan.ref`` of the scans whose :func:`evidence_key` has ``ref``."""
    return None if ref is None else ref.removeprefix(TAGS)


def of_another_commit(scan: Scan) -> bool:
    """Whether the scan was asked for a commit that its ref did not hold then, so
    that it does not speak for the ref, whatever its name."""
    return scan.requested_sha is not None and (
        scan.scanned_sha is None or scan.scanned_sha != scan.ref_tip_sha
    )


def _branch_scanned(ref: str | None, fetched: str | None, asked: Any) -> str | None:
    """The branch the scan behind a nameless row was of, or ``None`` when git could
    not say: the one it got, or the one it asked for by name."""
    return fetched or ref or _raw_ref_key(asked)


def scan_of_ref(project_id: Any, ref: Any) -> ColumnElement[bool]:
    """Whether the project has a scan of ``ref``, of any origin. A scan has it in one
    of three ways (:func:`evidence_key`)."""
    asked = func.btrim(Scan.scan_metadata["ref"].astext, REF_WHITESPACE)
    return exists().where(
        Scan.project_id == project_id,
        or_(
            Scan.ref.is_not_distinct_from(ref),
            literal(TAGS) + Scan.ref == ref,
            Scan.fetched_branch == ref,
            and_(Scan.ref.is_(None), or_(asked == ref, asked == literal("refs/heads/") + ref)),
        ),
    )


def last_fetched_branch(project_id: Any) -> ScalarSelect[str | None]:
    """The default branch as git last gave it to a scan that asked for none."""
    return (
        select(Scan.fetched_branch)
        .where(Scan.project_id == project_id, Scan.fetched_branch.is_not(None))
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
        .scalar_subquery()
    )


def default_branch_name(configured: str | None, fetched: str | None) -> str:
    """The project's default branch: the one set on it, else the one git last
    gave (:func:`last_fetched_branch`), else ``main``."""
    return main_line_ref((configured or "").strip(REF_WHITESPACE) or fetched)


def on_default_branch(origin: str, ref: str | None, name: str) -> bool:
    """Whether a key is the default branch's, ``name`` being
    :func:`default_branch_name`. The key without a ref always is."""
    if origin == ORIGIN_UNREADABLE:
        return ref is not None and ref == name
    return origin == ORIGIN_BRANCH and ref in (None, name)


def _library(library: MatchedComponent | SameAddress | LeftOut | AlsoDeclared) -> dict[str, Any]:
    return {
        "name": storable_text(library.name),
        "licenses": [storable_text(item) for item in library.licenses],
    }


def _versioned(library: MatchedComponent | SameAddress) -> dict[str, Any]:
    version = library.version
    stored = {
        **_library(library),
        "version": None if version is None else storable_text(version),
    }
    if library.files_sha256 is not None:
        # Evidence without it cannot be compared with the files of a later scan.
        stored["files_sha256"] = library.files_sha256
    return stored


def left_out_entry(
    library: Mapping[str, Any],
    *,
    of: tuple[str | None, str],
    bundle_id: uuid.UUID,
    decisions: list[dict[str, Any]],
    allowed: list[dict[str, Any]],
) -> dict[str, Any]:
    """A library that decisions took out, as the evidence keeps it.

    ``allowed`` is what it may be without blocking (``services.source_match_effect``);
    ``None`` in its place: nothing. ``of`` is the key of the scan it was taken out
    of, as an approval is for one ref."""
    return {
        **library,
        "of": list(of),
        "bundle_id": str(bundle_id),
        "decisions": decisions,
        "allowed": allowed,
    }


def as_found(item: Mapping[str, Any]) -> dict[str, Any]:
    """An item of ``excluded`` as it was before decisions took it out."""
    return {key: value for key, value in item.items() if key not in _MARKS}


def excluded_of(evidence: SourceMatchEvidence) -> list[dict[str, Any]]:
    """What decisions took out of the scan the evidence is of. A list an older
    release left behind is of another one."""
    return evidence.excluded if evidence.excluded_scan_id == evidence.scan_id else []


def carried_before_decisions(evidence: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """What a finished scan would have carried on without any decision."""
    stored = evidence or {}
    return [
        *(stored.get("carried") or ()),
        *(
            as_found(item)
            for item in stored.get("excluded") or ()
            if "carried" in item and not item.get("put_in")
        ),
    ]


def _component(component: MatchedComponent) -> dict[str, Any]:
    stored = {
        "purl": storable_text(component.purl),
        **_versioned(component),
        "critical_cves": [],
    }
    if component.also:
        stored["also"] = [_versioned(library) for library in component.also]
    if component.declared:
        stored["declared"] = True
    return stored


def name_key(name: str) -> str:
    """A name as the engine compares it: only ASCII letters lose their case."""
    return name.translate(_ASCII_LOWER)


def _within_limits(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The items, without their digests where they do not fit otherwise."""
    if len(components) > MAX_EVIDENCE_COMPONENTS:
        raise EvidenceTooLarge
    if _stored_bytes(components) > MAX_EVIDENCE_BYTES:
        # Without the digests a later scan compares less, and the match counts.
        components = [_without_digests(component) for component in components]
        if _stored_bytes(components) > MAX_EVIDENCE_BYTES:
            raise EvidenceTooLarge
    return components


def _stored_bytes(components: list[dict[str, Any]]) -> int:
    return len(json.dumps(components, ensure_ascii=False).encode())


def _without_digests(component: dict[str, Any]) -> dict[str, Any]:
    kept = {key: value for key, value in component.items() if key != "files_sha256"}
    if "also" in kept:
        kept["also"] = [_without_digests(library) for library in kept["also"]]
    return kept


def found_by(outcome: SourceMatchOutcome) -> dict[str, Any]:
    """What a confirmed match found, as its result keeps it until the scan
    succeeds. Raises :class:`EvidenceTooLarge`."""
    return {
        "components": _within_limits([_component(c) for c in outcome.components]),
        "left_out": _within_limits([_library(item) for item in outcome.left_out]),
        "also_declared": _within_limits(
            [
                {
                    "purl": storable_text(item.purl),
                    "declared_purl": storable_text(item.declared_purl),
                    "counts": item.counts,
                    "unread": [storable_text(name) for name in item.declared_unread],
                    **_library(item),
                }
                for item in outcome.also_declared
            ]
        ),
    }


def record_result(
    session: Session,
    *,
    scan_id: uuid.UUID,
    outcome: SourceMatchOutcome,
    result: EngineResult,
    kept: KeptReview | None,
) -> None:
    """Write the scan's result row, and its review when files were kept.

    A scan that runs again replaces both.
    """
    clear_result(session, scan_id)
    scan = session.get(Scan, scan_id)
    if scan is None:
        return
    status, reason = outcome.status, outcome.reason
    evidence: dict[str, Any] | None = None
    if status == MATCH_VERIFIED:
        try:
            evidence = found_by(outcome)
        except EvidenceTooLarge:
            status, reason = MATCH_UNVERIFIED, REASON_EVIDENCE_TOO_LARGE
            log.warning(
                "source_match_evidence_too_large",
                scan_id=str(scan_id),
                components=len(outcome.components),
            )
    reviewable = status == MATCH_VERIFIED and kept is not None
    ref, origin = evidence_key(scan)
    session.add(
        SourceMatchResult(
            scan_id=scan_id,
            status=status,
            reason=reason,
            generation=outcome.generation,
            host=outcome.host,
            included_count=(
                sum(not c.declared for c in outcome.components)
                if status == MATCH_VERIFIED
                else None
            ),
            review_count=outcome.review_count if reviewable else None,
            evidence=evidence,
        )
    )
    if reviewable:
        assert kept is not None
        review = SourceMatchReview(
            id=kept.review_id,
            project_id=scan.project_id,
            scan_id=scan_id,
            ref=ref,
            origin=origin,
            commit_sha=scan.scanned_sha,
            engine_version=storable_text(result.engine_version or "")[:200] or None,
            files=kept.files,
            total_bytes=kept.total_bytes,
            repository_sha256=kept.repository_sha256,
            problem=kept.review.problem,
            # It becomes the ref's latest review when the scan succeeds.
            expires_at=datetime.now(UTC) + timedelta(days=REPLACED_REVIEW_DAYS),
        )
        session.add(review)
        session.flush()
        _store_items(session, review, kept.review.items)
    session.flush()


def _store_items(
    session: Session, review: SourceMatchReview, items: Iterable[ReviewItem]
) -> None:
    """The items, or a review that says it has none: the scan succeeds either way."""
    try:
        with session.begin_nested():
            rows = [
                {
                    "id": uuid.uuid4(),
                    "review_id": review.id,
                    "item_number": item.number,
                    "kind": item.kind,
                    "key": item.key,
                    "name": item.name,
                    "tier": item.tier,
                    "reasons": list(item.reasons),
                    "licenses": list(item.licenses),
                    "versions": item.versions,
                    "candidates": list(item.candidates),
                    "file_count": len({file["path"] for file in item.files}),
                    "files": list(item.files),
                    "blocked": item.blocked,
                    # Until the scan has looked for decisions.
                    "first_state": item.tier,
                }
                for item in items
            ]
            if rows:
                session.execute(insert(SourceMatchItem), rows)
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 - a review must not fail the scan
        # The type only: a database error quotes the row.
        log.warning("source_match_items_not_stored", error=type(exc).__name__)
        review.problem = REVIEW_UNREADABLE


def clear_result(session: Session, scan_id: uuid.UUID) -> None:
    """Forget what an earlier run of the same scan stored. Its files go with
    the next clean-up, which finds no row for them."""
    session.execute(delete(SourceMatchReview).where(SourceMatchReview.scan_id == scan_id))
    session.execute(delete(SourceMatchResult).where(SourceMatchResult.scan_id == scan_id))


def _could_have_evidence(session: Session, scan: Scan) -> bool:
    """Whether a scan without a match result can have to be judged on evidence:
    one of the engine, where a match service has ever been registered."""
    return (
        scan.kind == "source"
        and ENGINE_RUN in (scan.scan_metadata or {})
        and session.scalar(select(SourceMatchRegistration.id).limit(1)) is not None
    )


def _withdrawn_meanwhile(session: Session, scan: Scan) -> SourceMatchResult | None:
    """The result of a scan that had no evidence to be judged on when it started,
    and has now: a scan that was still matched ended in between."""
    evidence = evidence_for(session, scan)
    if evidence is None or not (evidence.components or excluded_of(evidence)):
        return None
    host = session.scalar(
        select(SourceMatchRegistration.host).where(
            SourceMatchRegistration.generation == evidence.generation
        )
    )
    result = SourceMatchResult(
        scan_id=scan.id,
        status=MATCH_WITHDRAWN,
        reason=why_off(session, scan.project_id, evidence.generation) or "project_disabled",
        generation=evidence.generation,
        host=host or "",
    )
    session.add(result)
    return result


def settle_on_success(session: Session, scan: Scan, *, current: Callable[[], bool]) -> None:
    """Finish the source match of a scan that has just succeeded.

    ``current`` says whether the scan becomes its ref's current result
    (``tasks._scan_pipeline.replaces_ref_result``). A re-scan of an older commit
    does not, however late it runs, and leaves the evidence and the latest
    review as they are.
    """
    result = session.get(SourceMatchResult, scan.id)
    if result is None and not _could_have_evidence(session, scan):
        return
    session.execute(lock_registration(exclusive=False))
    # A scan that was not matched waits for one that is about to leave evidence.
    session.execute(lock_project(scan.project_id, exclusive=result is None))
    result = result or _withdrawn_meanwhile(session, scan)
    if result is None:
        return
    pending = result.evidence or {}
    # What the match recognised and the scan is not judged on.
    left_out = pending.get("left_out") or []
    also_declared = _with_stored_licenses(
        session, scan.id, pending.get("also_declared") or []
    )
    gone = set(pending.get("gone") or ())

    def stays(item: dict[str, Any]) -> bool:
        # Decided that it is not that library.
        return storable_text(item["name"].lower()) not in gone

    differs = [
        {key: item[key] for key in ("purl", "declared_purl", "name", "licenses")}
        for item in also_declared
        if stays(item)
        # A name nobody could read is only shown to be the same one.
        if not licenses_cover([*item["stored"], *(item.get("unread") or ())], item["licenses"])
    ]
    noted = {
        "left_out": [item for item in left_out if stays(item)],
        "differs": differs,
        "open_findings": pending.get("open_findings"),
        "new_purls": pending.get("new_purls"),
    }
    if result.status == MATCH_VERIFIED:
        try:
            components = with_critical_cves(session, scan.id, pending.get("components") or [])
            counted = pending["undecided"] if "undecided" in pending else components
            carried = _carried(
                evidence_for(session, scan),
                counted,
                left_out,
                also_declared,
                _still_there(session, scan),
            )
            carried, excluded = _after_decisions(pending, carried)
            kept = _within_limits([*components, *carried, *excluded])
            components = kept[: len(kept) - len(excluded)]
            excluded = kept[len(components) :]
        except EvidenceTooLarge:
            log.warning("source_match_evidence_too_large", scan_id=str(scan.id))
            result.status, result.reason = MATCH_UNVERIFIED, REASON_EVIDENCE_TOO_LARGE
            result.included_count = result.review_count = None
        else:
            noted |= {"carried": carried, "excluded": excluded}
            result.evidence = {key: items for key, items in noted.items() if items} or None
            if current() and _replace_evidence(
                session, scan, result.generation, components, excluded
            ):
                _make_latest_review(session, scan)
    if result.status != MATCH_VERIFIED:
        copy = _evidence_copy(evidence_for(session, scan), scan, result.generation) or {}
        result.evidence = {**copy, **{k: items for k, items in noted.items() if items}} or None
    session.flush()
    _note_copy(session, scan.id)


def _after_decisions(
    pending: Mapping[str, Any], carried: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """What stays of ``carried`` and what decisions took out, by what the scan
    was given (:func:`note_decisions`).

    When another scan has replaced the evidence since, the decisions were not
    judged with what is carried on now. All of that stays, and nothing of what
    was taken out is allowed: the components are gone, but the gate goes on."""
    excluded = pending.get("excluded") or []
    if "seen" not in pending:
        return carried, excluded
    if carried == pending["seen"]:
        return [carried[place] for place in pending["kept"]], excluded
    return carried, [
        {**item, "allowed": None} for item in excluded if "carried" not in item
    ]


def carried_now(session: Session, scan: Scan, pending: dict[str, Any]) -> list[dict[str, Any]]:
    """What the scan would carry on if it succeeded now, without a decision.
    ``pending`` is its evidence as :func:`record_result` wrote it."""
    return _carried(
        evidence_for(session, scan),
        pending["components"],
        pending["left_out"],
        _with_stored_licenses(session, scan.id, pending["also_declared"]),
        _still_there(session, scan),
    )


def note_decisions(
    session: Session,
    result: SourceMatchResult,
    *,
    components: list[dict[str, Any]],
    gone: list[str],
    seen: list[dict[str, Any]],
    kept: list[int],
    excluded: list[dict[str, Any]],
    open_findings: dict[str, list[Any]],
    new_purls: list[str],
) -> None:
    """Say in the pending evidence of a scan what decisions left of it. ``seen``
    is what it carried on when they were judged, and ``kept`` the places of those
    that stay. ``gone`` are the libraries, as the review's items name them.
    ``open_findings`` and ``new_purls``, those the scan has by the decisions only, are
    kept for a later comparison (``services.source_match_effect``). Call it before the
    licences of the match are changed."""
    pending = dict(result.evidence or {})
    also_declared = _with_stored_licenses(session, result.scan_id, pending["also_declared"])
    result.evidence = {
        **pending,
        "also_declared": [{**x, "stored": sorted(x["stored"])} for x in also_declared],
        "undecided": pending["components"],
        "components": components,
        "gone": gone,
        "seen": seen,
        "kept": kept,
        "excluded": excluded,
        "open_findings": open_findings,
        "new_purls": new_purls,
    }


def fits(items: list[dict[str, Any]]) -> bool:
    """Whether the evidence can hold all of them."""
    try:
        _within_limits(items)
    except EvidenceTooLarge:
        return False
    return True


_NOTHING: Final = literal_column("'[]'::jsonb", JSONB)
#: What a finished scan is judged on besides its own components.
copied: Final[ColumnElement[Any]] = func.coalesce(
    case(
        (SourceMatchResult.status == MATCH_VERIFIED, SourceMatchResult.evidence["carried"]),
        else_=SourceMatchResult.evidence["components"],
    ),
    _NOTHING,
    type_=JSONB,
).concat(func.coalesce(SourceMatchResult.evidence["excluded"], _NOTHING, type_=JSONB))
#: The same of an evidence row, when a scan is given a copy of it.
evidence_held: Final[ColumnElement[Any]] = cast(SourceMatchEvidence.components, JSONB).concat(
    case(
        (
            SourceMatchEvidence.excluded_scan_id == SourceMatchEvidence.scan_id,
            SourceMatchEvidence.excluded,
        ),
        else_=_NOTHING,
    )
)


def digest_of(items: Any) -> ColumnElement[str]:
    """Of a JSONB list, the same wherever it is stored."""
    return func.encode(func.sha256(func.convert_to(cast(items, Text), "UTF8")), "hex")


def _note_copy(session: Session, scan_id: uuid.UUID) -> None:
    """Write down which earlier evidence the finished scan is judged on, by the
    database's own text of it: that is what a release compares."""
    row = SourceMatchResult
    session.execute(
        update(row)
        .where(row.scan_id == scan_id, func.jsonb_array_length(copied) > 0)
        .values(copy_sha256=digest_of(copied), copy_count=func.jsonb_array_length(copied))
        .execution_options(synchronize_session=False)
    )


_Clauses = frozenset[frozenset[str]]


def _clauses(licenses: Iterable[str]) -> set[frozenset[str]]:
    """Licences that all apply, each as the ones a user may choose from."""

    def combine(left: _Clauses, right: _Clauses, operator: str) -> _Clauses:
        if operator == "AND":
            return left | right
        if operator == "OR":
            return frozenset(one | other for one in left for other in right)
        names = (" ".join(sorted(chain.from_iterable(side))) for side in (left, right))
        return frozenset({frozenset({" with ".join(names)})})

    def named(name: str) -> _Clauses:
        return frozenset({frozenset({name.lower()})})

    found: set[frozenset[str]] = set()
    for text in licenses:
        try:
            clauses: _Clauses = fold_expression(text, resolve_id=named, combine=combine)
            found |= clauses
        except ExpressionParseError:
            found |= named(text)
    return found


def licenses_cover(stored: Iterable[str], matched: Iterable[str]) -> bool:
    """Whether every licence of ``matched`` applies by what ``stored`` says.

    ``stored`` are a component's licences and all apply; a choice between two
    (``OR``) is not the same as either.
    """
    applying = _clauses(stored)
    return all(any(one <= wanted for one in applying) for wanted in _clauses(matched))


def _with_stored_licenses(
    session: Session, scan_id: uuid.UUID, also_declared: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Each with the licences (``stored``) its declared component has. A name that
    could not be stored is not one of them: nothing judges the scan by it.

    Read from what the scan stored: a registry can have answered since with
    other licences than the SBOM had.
    """
    if not also_declared or "stored" in also_declared[0]:
        return also_declared
    stored: dict[str, set[str]] = defaultdict(set)
    rows = session.execute(
        select(ComponentVersion.purl_with_version, License.spdx_id)
        .join(LicenseFinding, LicenseFinding.component_version_id == ComponentVersion.id)
        .join(License, License.id == LicenseFinding.license_id)
        .where(
            LicenseFinding.scan_id == scan_id,
            ComponentVersion.purl_with_version.in_({i["declared_purl"] for i in also_declared}),
        )
    )
    for purl, spdx_id in rows:
        stored[purl].add(spdx_id or "")
    return [{**item, "stored": stored[item["declared_purl"]]} for item in also_declared]


def _still_there(session: Session, scan: Scan) -> Callable[[dict[str, Any]], bool]:
    """Whether a library that is there by a decision alone (``put_in``) can still be in
    the source: the scan recognised the same files as it. Where that cannot be told, it
    can. Nothing is read before there is one to ask about."""
    found: list[tuple[set[str], dict[str, str]] | None] = []

    def read() -> tuple[set[str], dict[str, str]] | None:
        review = session.execute(
            select(SourceMatchReview.id, SourceMatchReview.problem).where(
                SourceMatchReview.scan_id == scan.id
            )
        ).one_or_none()
        if review is None or review.problem is not None:
            return None
        rows = session.scalars(
            select(SourceMatchItem).where(SourceMatchItem.review_id == review.id)
        ).all()
        names = {candidate["name_key"] for row in rows for candidate in row.candidates}
        return names, digests_of(rows)

    def still_there(item: dict[str, Any]) -> bool:
        if not found:
            found.append(read())
        if found[0] is None:
            return True
        names, digests = found[0]
        had = {
            storable_text(x["name"].lower()): x.get("files_sha256")
            for x in (item, *item.get("also", ()))
        }
        return any(
            name in names
            and (None in (had.get(name), digests.get(name)) or had[name] == digests[name])
            for name in item["put_in"]
        )

    return still_there


def _carried(
    evidence: SourceMatchEvidence | None,
    components: list[dict[str, Any]],
    left_out: list[dict[str, Any]],
    also_declared: list[dict[str, Any]],
    still_there: Callable[[dict[str, Any]], bool] = lambda _put_in: True,
) -> list[dict[str, Any]]:
    """The evidence so far that this match found again and does not count.

    What blocked is still in the source. Declaring a package of that name, or
    that package with another licence, is no reason to forget it. Nor is an
    answer that names fewer licences than an earlier one: the declared ones are
    compared with those of the evidence. Nor is a decision that took it out, which
    can be taken back. What was there by a decision alone is not found without it, and
    is carried on while its files are the same. Each keeps where it was last counted
    (``carried``), however often it is carried on.
    """
    if evidence is None:
        return []
    before = [
        *evidence.components,
        # A decision that put one in and was taken back leaves nothing to carry on.
        *(as_found(x) for x in excluded_of(evidence) if not x.get("put_in")),
    ]
    names = {name_key(item["name"]) for item in left_out}
    counted = {item["purl"]: item["licenses"] for item in components}

    def declared_otherwise(item: dict[str, Any], own: set[str]) -> bool:
        # In any version: the copy and the declaration can both have moved on.
        purl = purl_without_version(item["purl"]).casefold()
        return any(
            (
                name_key(other["name"]) in own
                or purl_without_version(other["purl"]).casefold() == purl
            )
            # Where the match's licences count they replace the evidence's, but
            # not those of one that is only carried on.
            and (not other["counts"] or "carried" in item)
            and not licenses_cover(other["stored"], item["licenses"])
            for other in also_declared
        )

    found = []
    for item in before:
        own = {name_key(library["name"]) for library in (item, *item.get("also", ()))}
        if item.get("put_in") and still_there(item):
            why = CARRIED_PUT_IN
        elif own & names:
            why = CARRIED_NAME_DECLARED
        elif declared_otherwise(item, own):
            why = CARRIED_DECLARED_OTHERWISE
        else:
            continue
        now = counted.get(item["purl"])
        if now is not None and licenses_cover(now, item["licenses"]):
            # It counts as another library of that package URL.
            continue
        origin = {
            "scan_id": str(evidence.scan_id),
            "scan_created_at": evidence.scan_created_at.isoformat(),
        }
        found.append({**item, "carried": {**origin, **item.get("carried", {}), "why": why}})
    return found


def with_critical_cves(
    session: Session, scan_id: uuid.UUID, components: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """``components`` with the critical CVEs the scan has for each of them,
    whatever a person has decided about those: that is read with the evidence."""
    found: dict[str, set[str]] = defaultdict(set)
    if components:
        rows = session.execute(
            select(ComponentVersion.purl_with_version, Vulnerability.external_id)
            .join(
                VulnerabilityFinding,
                VulnerabilityFinding.component_version_id == ComponentVersion.id,
            )
            .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
            .where(
                VulnerabilityFinding.scan_id == scan_id,
                cast(Vulnerability.severity, String) == "critical",
            )
        )
        for purl, external_id in rows:
            found[purl].add(external_id)
    return _within_limits(
        [{**item, "critical_cves": sorted(_critical(item, found))} for item in components]
    )


def _critical(item: dict[str, Any], found: Mapping[str, set[str]]) -> set[str]:
    if item.get("carried"):
        # From the scan it was counted in. This one can have the component without
        # counting it.
        new = () if item.get("declared") else found.get(item["purl"], ())
        return {*item["critical_cves"], *new}
    # Those of a declared component are its own, with or without a match.
    return set() if item.get("declared") else found.get(item["purl"], set())


def _replace_evidence(
    session: Session,
    scan: Scan,
    generation: int,
    components: list[dict[str, Any]],
    excluded: list[dict[str, Any]],
) -> bool:
    """Whether the evidence of the scan's key is now this scan's.

    A scan of the default branch also leaves it under the key without a ref: that
    row says what the default branch held, whatever it is called, and outlives
    the scans that know the name. A scan that names the branch counts when the
    project or an earlier scan says it is the default one; ``main`` as a guess is
    not enough, as the row may be of another branch.
    """
    ref, origin = evidence_key(scan)
    replaced = _write_evidence(session, scan, ref, origin, generation, components, excluded)
    if ref is not None and _is_the_default_branch(session, scan, ref, origin):
        _write_evidence(session, scan, None, ORIGIN_BRANCH, generation, components, excluded)
    if not replaced:
        log.info("source_match_evidence_kept_newer", scan_id=str(scan.id))
    return replaced


def named_default_branch(configured: str | None, fetched: str | None) -> str | None:
    """The default branch when the project or git named one, and no guess."""
    known = bool((configured or "").strip(REF_WHITESPACE) or fetched)
    return default_branch_name(configured, fetched) if known else None


def known_default_branch(session: Session, project_id: uuid.UUID) -> str | None:
    """:func:`named_default_branch` of the project."""
    configured, fetched = session.execute(
        select(Project.default_branch, last_fetched_branch(project_id)).where(
            Project.id == project_id
        )
    ).one()
    return named_default_branch(configured, fetched)


def decision_places(
    scan: Scan, default: str | None
) -> list[tuple[tuple[str | None, str], bool]]:
    """Whose confirmed decisions ``scan`` takes, the first that has any: the ref
    and origin, and whether they are the scan's own. A scan of a commit its ref
    did not hold has none of its own. ``default`` is
    :func:`named_default_branch`; nothing is applied by a guess."""
    ref, origin = evidence_key(scan)
    own = None
    if not of_another_commit(scan) and (ref is not None or origin != ORIGIN_UNREADABLE):
        own = (ref, origin)
    places = [(own, True)] if own is not None else []
    if default is not None and (default, ORIGIN_BRANCH) != own:
        places.append(((default, ORIGIN_BRANCH), False))
    return places


def _is_the_default_branch(session: Session, scan: Scan, ref: str, origin: str) -> bool:
    if origin == ORIGIN_BRANCH and scan.ref is None:
        return True
    name = known_default_branch(session, scan.project_id)
    return name is not None and on_default_branch(origin, ref, name)


def _write_evidence(
    session: Session,
    scan: Scan,
    ref: str | None,
    origin: str,
    generation: int,
    components: list[dict[str, Any]],
    excluded: list[dict[str, Any]],
) -> bool:
    values = {
        "components": components,
        "excluded": excluded,
        "excluded_scan_id": scan.id,
        "scan_id": scan.id,
        "scan_created_at": scan.created_at,
        "generation": generation,
        # The match may have been turned off while the scan ran.
        "state": evidence_state(scan.project_id),
        "updated_at": func.now(),
    }
    statement = insert(SourceMatchEvidence).values(
        project_id=scan.project_id, ref=ref, origin=origin, **values
    )
    written = session.execute(
        statement.on_conflict_do_update(
            index_elements=["project_id", "ref", "origin"],
            set_=values,
            where=SourceMatchEvidence.scan_created_at <= scan.created_at,
        ).returning(SourceMatchEvidence.id)
    ).first()
    return written is not None


def _make_latest_review(session: Session, scan: Scan) -> None:
    """The scan's review, if it has one, is the latest of its ref and origin from
    now on. The ones before it keep their files for a while."""
    review_id = session.scalar(
        select(SourceMatchReview.id).where(SourceMatchReview.scan_id == scan.id)
    )
    if review_id is None:
        return
    ref, origin = evidence_key(scan)
    session.execute(
        update(SourceMatchReview)
        .where(SourceMatchReview.id == review_id)
        .values(expires_at=None)
        .execution_options(synchronize_session=False)
    )
    session.execute(
        update(SourceMatchReview)
        .where(
            SourceMatchReview.project_id == scan.project_id,
            SourceMatchReview.ref.is_not_distinct_from(ref),
            SourceMatchReview.origin == origin,
            SourceMatchReview.id != review_id,
            SourceMatchReview.expires_at.is_(None),
        )
        .values(expires_at=func.now() + timedelta(days=REPLACED_REVIEW_DAYS))
        .execution_options(synchronize_session=False)
    )


def evidence_for(session: Session, scan: Scan) -> SourceMatchEvidence | None:
    """The evidence ``scan`` is judged on when its own match is not confirmed.

    * A scan of the default branch: the newest that branch left.
    * A scan whose ref could not be fetched holds the default branch's code too:
      the newer of its own and the default branch's.
    * Another scan: that of its own key, else the default branch's. A ref that is
      not known (``unreadable`` without a ref) has none of its own.

    The default branch's evidence is that of its name. The row without a name
    counts beside it only while its scan is there and was of that branch, or of one
    git could not name. It counts alone when the name has no evidence: the default
    branch was renamed, or set to one never matched.

    An upload falls back on the default branch too. ``services.baseline_scan`` only
    says that an upload cannot speak for that branch, and so what it leaves is
    never another scan's evidence; how the source came in is no reason to judge
    it on nothing.

    The components can be 2 MiB a row, so only those of the row chosen are read.
    """
    name = default_branch_name(
        *session.execute(
            select(Project.default_branch, last_fetched_branch(scan.project_id)).where(
                Project.id == scan.project_id
            )
        ).one()
    )
    rows = session.execute(
        select(
            SourceMatchEvidence.id,
            SourceMatchEvidence.ref,
            SourceMatchEvidence.origin,
            Scan.id.label("left_scan_id"),
            Scan.ref.label("scan_ref"),
            Scan.fetched_branch,
            Scan.scan_metadata["ref"].astext.label("asked"),
        )
        .outerjoin(Scan, Scan.id == SourceMatchEvidence.scan_id)
        .where(SourceMatchEvidence.project_id == scan.project_id)
        .order_by(
            SourceMatchEvidence.scan_created_at.desc(),
            SourceMatchEvidence.scan_id.desc(),
            # Two rows of one scan hold the same: the one with a name is shown.
            SourceMatchEvidence.ref.asc().nulls_last(),
            SourceMatchEvidence.id,
        )
    ).all()
    of_default = [row for row in rows if on_default_branch(row.origin, row.ref, name)]
    if any(row.ref is not None for row in of_default):
        of_default = [
            row
            for row in of_default
            if row.ref is not None
            or (
                row.left_scan_id is not None
                and _branch_scanned(row.scan_ref, row.fetched_branch, row.asked) in (None, name)
            )
        ]
    ref, origin = evidence_key(scan)
    known = ref is not None or origin != ORIGIN_UNREADABLE
    own = [row for row in rows if known and (row.ref, row.origin) == (ref, origin)]
    if origin == ORIGIN_FALLBACK or on_default_branch(origin, ref, name):
        usable = {row.id for row in own + of_default}
        chosen = [row for row in rows if row.id in usable]
    else:
        chosen = own or of_default
    if not chosen:
        return None
    return session.get(SourceMatchEvidence, chosen[0].id, populate_existing=True)


def _evidence_copy(
    evidence: SourceMatchEvidence | None, scan: Scan, generation: int
) -> dict[str, Any] | None:
    """``borrowed`` says that what was allowed there is not allowed for ``scan``:
    it is of another ref, of a commit its ref did not hold, or matched under
    another registration."""
    if evidence is None:
        return None
    excluded = excluded_of(evidence)
    own = (
        not of_another_commit(scan)
        and evidence.generation == generation
        and all(item["of"] == list(evidence_key(scan)) for item in excluded)
    )
    return {
        **({"excluded": excluded} if excluded else {}),
        **({"borrowed": True} if excluded and not own else {}),
        "ref": evidence.ref,
        "origin": evidence.origin,
        "scan_id": str(evidence.scan_id),
        "scan_created_at": evidence.scan_created_at.isoformat(),
        "generation": evidence.generation,
        "state": evidence.state,
        "components": evidence.components,
    }


def refresh_critical_cves(session: Session, scan_id: uuid.UUID) -> None:
    """After a re-match of a scan, in its transaction: the evidence that came
    from it lists the critical CVEs it has now.

    Evidence somebody else holds is left alone. A newer scan of the ref is
    replacing it, and waiting would deadlock: that scan goes on to supersede the
    one whose row the re-match holds.
    """
    rows = session.scalars(
        select(SourceMatchEvidence)
        .where(SourceMatchEvidence.scan_id == scan_id)
        .order_by(SourceMatchEvidence.id)
        .with_for_update(skip_locked=True)
    ).all()
    if not rows:
        return
    # Two rows of one scan hold the same components (_replace_evidence).
    try:
        components = with_critical_cves(session, scan_id, rows[0].components)
    except EvidenceTooLarge:
        log.warning("source_match_evidence_not_refreshed", scan_id=str(scan_id))
        return
    for evidence in rows:
        if components != evidence.components:
            evidence.components = components
            evidence.updated_at = datetime.now(UTC)


__all__ = [
    "decision_places",
    "with_critical_cves",
    "MAX_EVIDENCE_BYTES",
    "MAX_EVIDENCE_COMPONENTS",
    "REPLACED_REVIEW_DAYS",
    "AlsoDeclared",
    "EvidenceTooLarge",
    "LeftOut",
    "MatchedComponent",
    "SameAddress",
    "SourceMatchOutcome",
    "as_found",
    "carried_before_decisions",
    "carried_now",
    "clear_result",
    "copied",
    "default_branch_name",
    "digest_of",
    "evidence_for",
    "evidence_held",
    "evidence_key",
    "found_by",
    "excluded_of",
    "fits",
    "known_default_branch",
    "named_default_branch",
    "last_fetched_branch",
    "licenses_cover",
    "left_out_entry",
    "name_key",
    "note_decisions",
    "of_another_commit",
    "on_default_branch",
    "record_result",
    "refresh_critical_cves",
    "settle_on_success",
]
