# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the build gate makes of the libraries a source match found earlier.

Three kinds of scan look cleaner than their source is, and are judged on such
libraries as well (:mod:`services.source_match` leaves them with the scan):

* one whose match is not confirmed, on the last confirmed match;
* one with a confirmed match that found a library again and did not count it, as
  a package is declared with its name or address, on that library;
* one that people's decisions took libraries out of, on what was not allowed then.

The build is blocked while any of them still would. That is decided on every read,
with the license policy, the exceptions, the malicious-package list and the CVE
verdicts of the moment: an exception releases the build without a scan, and its
end blocks it.

End of life never blocks here. A match gives an estimate of the version and
there is no exception to release it with, so it is only counted.

``services.policy_gate`` puts the pieces together; it has the policies.
"""

from __future__ import annotations

import asyncio
import heapq
import json
import uuid
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, Literal, NamedTuple

import structlog
from sqlalchemy import (
    ARRAY,
    ColumnElement,
    String,
    Text,
    and_,
    case,
    cast,
    func,
    literal_column,
    null,
    or_,
    select,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession

from models import Component, ComponentVersion, Project, Scan, SecurityFinding
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from models.source_match import (
    MATCH_VERIFIED,
    ORIGIN_BRANCH,
    ORIGIN_OTHER_REF,
    SourceMatchResult,
)
from services.baseline_scan import TAGS, baseline_scan_condition, is_shared_tag_name
from services.license_expression import license_ids
from services.malicious import malicious_catalog
from services.portal_finding_identity import portal_identity
from services.source_match import CARRIED_PUT_IN
from services.source_match_switch import matching_on

log = structlog.get_logger("source_match.gate")

SOURCE_MATCH_UNVERIFIED: Final = "source_match_unverified"
#: The kind of scan that is matched. An image and an uploaded SBOM never are.
_MATCHED_KIND: Final = "source"
#: A person's verdict that closes a CVE, on every scan of the project.
_CLOSED: Final = ("not_affected", "false_positive")
#: Closes it on a scan of the default branch only, where the fix was seen.
_FIXED: Final = "fixed"

#: Of what a scan is no longer held to when decisions take a library out
#: (``services.source_match_effect``), those that are judged here again.
FORBIDDEN_LICENSE: Final = "forbidden_license"
MALICIOUS: Final = "malicious"
CRITICAL_CVE: Final = "critical_cve"
EPSS: Final = "epss"
KEV: Final = "kev"
#: What the per-gate check counts besides: its severity, or a stored priority.
CHECK_CVE: Final = "check_cve"
#: No data at all, where that blocks. Kept with each CVE there was none for.
EPSS_NO_DATA: Final = "epss_no_data"
KEV_NO_DATA: Final = "kev_no_data"
_CVE_RULES: Final = frozenset({CRITICAL_CVE, EPSS, KEV, CHECK_CVE, EPSS_NO_DATA, KEV_NO_DATA})
#: ``hidden_by`` of a library that decisions took out.
EXCLUDED_BY_DECISION: Final = "excluded_by_decision"

#: Blocking libraries a verdict names. It counts them all.
MAX_NAMED_LIBRARIES: Final = 50
#: Scans whose evidence is held at once, and as how many stored (compressed)
#: bytes: one can have 2 MiB of it, and a portfolio a thousand scans.
BATCH_SCANS: Final = 50
BATCH_BYTES: Final = 1024 * 1024

#: What to do about a build this blocks, in English like the gate's ``reason``.
RESOLVE_UNCONFIRMED: Final = (
    "Scan again once the match service answers, or add an exception for the license or "
    "package, or record a verdict on a CVE that the project's vulnerabilities list. An "
    "exception needs no new scan."
    " Matching can pause for up to a day after repeated failures."
)
RESOLVE_RELEASE_PENDING: Final = (
    "Ask a group administrator to release the evidence of the earlier match, or add an "
    "exception for the license or package, or record a verdict on a CVE that the project's "
    "vulnerabilities list. None of them needs a new scan."
)
RESOLVE_HIDDEN: Final = (
    "Remove the copy from the source and scan again, or add an exception for the license "
    "or package, or record a verdict on a CVE that the project's vulnerabilities list. An "
    "exception needs no new scan."
)
RESOLVE_EXCLUDED: Final = (
    "Preview the decisions about the library and confirm them again, then scan again, or "
    "take them back, or add an exception for the license or package. An exception needs no "
    "new scan."
)


RESOLVE_NOT_APPLIED: Final = (
    "Preview the decisions of the branch again and confirm them, then scan again, or take "
    "the decision about the library back, or add an exception for the license or package, or "
    "record a verdict on a CVE that the project's vulnerabilities list. An exception needs "
    "no new scan."
)


VerdictState = Literal[
    "unconfirmed",
    "hidden_by_declaration",
    "excluded_by_decision",
    "decision_not_applied",
    "release_pending",
]
_RESOLVE: Final[Mapping[VerdictState, str]] = {
    "unconfirmed": RESOLVE_UNCONFIRMED,
    "hidden_by_declaration": RESOLVE_HIDDEN,
    "excluded_by_decision": RESOLVE_EXCLUDED,
    "decision_not_applied": RESOLVE_NOT_APPLIED,
    "release_pending": RESOLVE_RELEASE_PENDING,
}


@dataclass(frozen=True)
class BlockingLibrary:
    """A library of the evidence that blocks the build, and what for."""

    purl: str
    name: str
    version: str | None
    licenses: tuple[str, ...]
    forbidden_licenses: tuple[str, ...]
    critical_cves: tuple[str, ...]
    malicious: bool
    #: The scan it was found by, which is an older one than the evidence's when
    #: a later match found it but could not judge it.
    scan_id: uuid.UUID | None
    scan_created_at: datetime | None
    #: Set when a later match found it and did not count it: a package of its
    #: name is declared, or its package with other licenses
    #: (``services.source_match.CARRIED_*``), or decisions took it out, or it was
    #: there by a decision that the scan did not get.
    hidden_by: str | None = None
    #: The single licenses that make them forbidden: what an exception can name.
    exception_licenses: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvidenceVerdict:
    """The verdict on the libraries an earlier match found."""

    #: ``source_match_results.reason``: why the match is not confirmed. None for
    #: a confirmed one with a library that a declaration or a decision hides.
    reason: str | None
    #: Matching is off now, and its evidence waits to be released.
    release_pending: bool
    #: Where the evidence comes from; all None when there is none.
    evidence_ref: str | None = None
    evidence_scan_id: uuid.UUID | None = None
    evidence_scan_created_at: datetime | None = None
    #: The first of them by name, and how many there are besides.
    blocking: tuple[BlockingLibrary, ...] = ()
    unnamed: int = 0

    @property
    def blocking_count(self) -> int:
        return len(self.blocking) + self.unnamed

    @property
    def state(self) -> VerdictState:
        if self.release_pending:
            return "release_pending"
        if self.reason is not None:
            return "unconfirmed"
        hidden_by = {b.hidden_by for b in self.blocking}
        if CARRIED_PUT_IN in hidden_by:
            return "decision_not_applied"
        if hidden_by == {EXCLUDED_BY_DECISION}:
            return "excluded_by_decision"
        return "hidden_by_declaration"

    @property
    def how_to_resolve(self) -> str:
        return _RESOLVE[self.state]


@dataclass(frozen=True)
class MatchRecord:
    """The source match of one scan, as stored."""

    project_id: uuid.UUID
    #: None for a confirmed match.
    reason: str | None
    matching_on: bool
    on_default_branch: bool
    #: What the scan is judged on, under ``components``. None without anything,
    #: and once it was released.
    evidence: Mapping[str, Any] | None
    #: Judge it as if nothing had been allowed when decisions took libraries out.
    without_approvals: bool = False

    def _list(self, name: str) -> list[dict[str, Any]]:
        found = (self.evidence or {}).get(name)
        return found if isinstance(found, list) else []

    @property
    def components(self) -> list[dict[str, Any]]:
        return self._list("components")

    @property
    def excluded(self) -> list[dict[str, Any]]:
        """What decisions took out."""
        return self._list("excluded")

    @property
    def libraries(self) -> list[dict[str, Any]]:
        return [*self.components, *self.excluded]

    @property
    def license_pairs(self) -> set[tuple[str, str]]:
        return {(name, item["purl"]) for item in self.libraries for name in item["licenses"]}

    def cves_of(self, item: Mapping[str, Any]) -> list[str]:
        """The CVEs it is judged on. Where what was approved does not count, also the
        others the gate blocked on then."""
        found = set(item["critical_cves"])
        if self.without_approvals:
            allowed = item.get("allowed") or ()
            found |= {entry["value"] for entry in allowed if entry["rule"] in _CVE_RULES}
        return sorted(found)

    def allowed_of(self, item: Mapping[str, Any]) -> set[tuple[str, str | None]] | None:
        """The rule and value of all that was allowed when decisions took ``item``
        out. ``None``: it is judged as if they never had."""
        allowed = item.get("allowed")
        if self.without_approvals or allowed is None or (self.evidence or {}).get("borrowed"):
            return None
        return {
            (entry["rule"], entry["value"])
            for entry in allowed
            if entry["rule"] in (FORBIDDEN_LICENSE, MALICIOUS)
        }


@dataclass(frozen=True)
class LibraryFacts:
    """What is known now about the libraries of the evidence."""

    #: By package URL with the version, as each version is flagged on its own.
    malicious: frozenset[str] = frozenset()
    end_of_life: frozenset[str] = frozenset()
    #: ``(project, purl, CVE)`` a person closed, and those they called fixed.
    closed: frozenset[tuple[uuid.UUID, str, str]] = frozenset()
    fixed: frozenset[tuple[uuid.UUID, str, str]] = frozenset()


def approved_in(row: Any) -> ColumnElement[bool]:
    """Whether something was allowed for a library that decisions took out of a scan,
    by its ``source_match_results`` row."""
    return func.jsonb_path_exists(
        row.evidence, literal_column("'$.excluded[*].allowed[*]'::jsonpath")
    )


#: The origin of a tag whose name change requests share. Never stored.
ORIGIN_TAG: Final = "tag"


def origin_named(ref: str | None) -> str | None:
    """The origin (``models.source_match.SCAN_ORIGINS``) of a ref as a caller names
    it. ``None`` for a bare name, which a branch and a tag can both have."""
    name = (ref or "").strip()
    if name.startswith("refs/heads/"):
        return ORIGIN_BRANCH
    if is_shared_tag_name(name):
        return ORIGIN_TAG
    return ORIGIN_OTHER_REF if name.startswith("refs/") else None


def asked_key(ref: str | None, origin: str | None) -> list[str | None]:
    """The key (``services.source_match.evidence_key``) of a ref as a caller names it."""
    if origin == ORIGIN_TAG:
        return [f"{TAGS}{ref}", ORIGIN_OTHER_REF]
    return [ref, origin]


def approved_key(row: Any) -> ColumnElement[Any]:
    """The ref and origin the approvals of :func:`approved_in` were given for."""
    of: ColumnElement[Any] = row.evidence["excluded"][0]["of"]
    return of


def approvals_left_out(
    approved: bool, key: Sequence[Any] | None, ref: str | None, origin: str | None, *, commit: bool
) -> bool:
    """Whether a scan is judged without its approvals (:func:`approved_key`) for who
    asks about ``ref``. Asked by a commit (``commit``), only those of that ref count.
    Else the scan is that ref's or was named itself, and they count unless ``ref`` was
    given in full and they are of something else of its name: a tag for a branch or the
    other way round, an upload, or the default branch's code in place of a ref that was
    gone (``models.source_match.SCAN_ORIGINS``)."""
    of = list(key or ())
    if not approved or of == asked_key(ref, origin):
        return False
    return commit or (origin is not None and of[:1] in ([ref], [f"{TAGS}{ref}"]))


async def left_out_for(
    session: AsyncSession, scan_id: uuid.UUID, ref: str | None, origin: str | None
) -> bool:
    """:func:`approvals_left_out` of a scan that nobody asked for by a commit."""
    if ref is None or origin is None:
        return False
    row = SourceMatchResult
    found = (
        await session.execute(
            select(func.coalesce(approved_in(row), False), approved_key(row)).where(
                row.scan_id == scan_id
            )
        )
    ).one_or_none()
    return found is not None and approvals_left_out(found[0], found[1], ref, origin, commit=False)


def _array(values: Collection[Any], kind: Any) -> Any:
    return cast(list(values), ARRAY(kind))


async def matched_scans(
    session: AsyncSession, scan_ids: Collection[uuid.UUID]
) -> tuple[frozenset[uuid.UUID], dict[uuid.UUID, int]]:
    """Those of the scans that have a source match, and for the ones that may be
    judged on earlier evidence how many bytes are stored of it. The evidence
    itself is not read."""
    row = SourceMatchResult
    rows = await session.execute(
        select(
            row.scan_id,
            or_(
                row.status != MATCH_VERIFIED,
                row.evidence.has_key("carried"),
                row.evidence.has_key("excluded"),
            ),
            func.coalesce(func.pg_column_size(row.evidence), 0),
        )
        .join(Scan, Scan.id == row.scan_id)
        .where(
            row.scan_id == func.any(_array(scan_ids, PG_UUID(as_uuid=True))),
            cast(Scan.kind, String) == _MATCHED_KIND,
        )
        .order_by(row.scan_id)
    )
    found = rows.all()
    return (
        frozenset(scan_id for scan_id, _, _ in found),
        {scan_id: stored for scan_id, asked, stored in found if asked},
    )


def batches(stored: Mapping[uuid.UUID, int]) -> Iterator[list[uuid.UUID]]:
    """The scans of :func:`matched_scans`, as many at a time as may be held."""
    batch: list[uuid.UUID] = []
    held = 0
    for scan_id, size in stored.items():
        if batch and (len(batch) == BATCH_SCANS or held + size > BATCH_BYTES):
            yield batch
            batch, held = [], 0
        batch.append(scan_id)
        held += size
    if batch:
        yield batch


async def load_records(
    session: AsyncSession, scan_ids: Collection[uuid.UUID], *, without_approvals: bool = False
) -> dict[uuid.UUID, MatchRecord]:
    """The source match of each scan that has one, in one statement."""
    row = SourceMatchResult
    kept = ~row.copy_released
    judged_on = case(
        (
            and_(kept, row.status != MATCH_VERIFIED, row.evidence.has_key("components")),
            row.evidence,
        ),
        (
            and_(
                kept,
                row.status == MATCH_VERIFIED,
                or_(row.evidence.has_key("carried"), row.evidence.has_key("excluded")),
            ),
            func.jsonb_build_object(
                "components",
                func.coalesce(row.evidence["carried"], func.jsonb_build_array()),
                "excluded",
                func.coalesce(row.evidence["excluded"], func.jsonb_build_array()),
            ),
        ),
        else_=null(),
    )
    rows = await session.execute(
        select(
            row.scan_id,
            Scan.project_id,
            row.reason,
            matching_on(Scan.project_id),
            baseline_scan_condition(
                kind=Scan.kind,
                metadata=Scan.scan_metadata,
                scan_ref=Scan.ref,
                default_branch=Project.default_branch,
                pins=Scan,
            ),
            # As text: a thread makes objects of it, not the event loop.
            cast(judged_on, Text),
        )
        .join(Scan, Scan.id == row.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(row.scan_id == func.any(_array(scan_ids, PG_UUID(as_uuid=True))))
    )
    found = rows.all()
    return await asyncio.to_thread(
        lambda: {
            scan_id: MatchRecord(
                project_id,
                reason,
                on,
                on_default,
                None if text is None else json.loads(text),
                without_approvals,
            )
            for scan_id, project_id, reason, on, on_default, text in found
        }
    )


def _verdict_keys(
    records: Collection[MatchRecord], known: Mapping[str, Any], check_type: str
) -> dict[tuple[uuid.UUID, str], set[tuple[uuid.UUID, str, str]]]:
    """Under which project and fingerprint a person's verdict on each critical CVE
    is kept. That is the finding's identity, so it outlives the scan."""
    asked: dict[tuple[uuid.UUID, str], set[tuple[uuid.UUID, str, str]]] = {}
    for record in records:
        for item in record.libraries:
            stored = known.get(item["purl"])
            if stored is None:
                continue
            for cve in record.cves_of(item):
                identity = portal_identity(
                    check_type,
                    purl_with_version=item["purl"],
                    reported=None,
                    package_type=stored.package_type,
                    namespace=stored.namespace,
                    name=stored.name,
                    version=stored.version,
                    vulnerability_id=cve,
                )
                asked.setdefault((record.project_id, identity.fingerprint), set()).add(
                    (record.project_id, item["purl"], cve)
                )
    return asked


async def load_facts(session: AsyncSession, records: Collection[MatchRecord]) -> LibraryFacts:
    """In at most two statements, whatever the number of scans."""
    purls = {item["purl"] for record in records for item in record.libraries}
    if not purls:
        return LibraryFacts()
    version = ComponentVersion
    known: dict[str, Any] = {}
    malicious: set[str] = set()
    end_of_life: set[str] = set()
    for row in await session.execute(
        select(
            version.purl_with_version,
            version.version,
            Component.package_type,
            Component.namespace,
            Component.name,
            version.malicious_state,
            version.eol_state,
        )
        .join(Component, Component.id == version.component_id)
        .where(version.purl_with_version == func.any(_array(purls, String)))
    ):
        known[row.purl_with_version] = row
        if row.malicious_state == "flagged":
            malicious.add(row.purl_with_version)
        if row.eol_state == "eol":
            end_of_life.add(row.purl_with_version)

    check_type = CHECK_TYPE_BY_SCAN_KIND[_MATCHED_KIND]
    # Off the event loop: a hash for each CVE of each library.
    asked = await asyncio.to_thread(_verdict_keys, records, known, check_type)
    closed: set[tuple[uuid.UUID, str, str]] = set()
    fixed: set[tuple[uuid.UUID, str, str]] = set()
    if asked:
        finding = SecurityFinding
        for project_id, fingerprint, verdict in await session.execute(
            select(
                finding.project_id, finding.fingerprint, cast(finding.verdict_status, String)
            ).where(
                finding.project_id
                == func.any(_array({p for p, _ in asked}, PG_UUID(as_uuid=True))),
                finding.check_type == check_type,
                finding.fingerprint == func.any(_array({f for _, f in asked}, String)),
                or_(
                    cast(finding.verdict_status, String).in_(_CLOSED),
                    cast(finding.verdict_status, String) == _FIXED,
                ),
            )
        ):
            named = asked.get((project_id, fingerprint), set())
            (fixed if verdict == _FIXED else closed).update(named)
    return LibraryFacts(
        frozenset(malicious), frozenset(end_of_life), frozenset(closed), frozenset(fixed)
    )


def _when(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _scan(value: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


class BlockingItem(NamedTuple):
    """An item of the evidence that blocks, and what for."""

    item: dict[str, Any]
    licenses: tuple[str, ...]
    cves: tuple[str, ...]
    malicious: bool


def blocking_items(
    record: MatchRecord,
    facts: LibraryFacts,
    *,
    forbidden: Collection[tuple[str, str]],
    malicious_blocks: bool,
    waived: Collection[str],
) -> list[BlockingItem]:
    """Every one of them, in the order of the evidence. :func:`judge` names only
    the first few, so a comparison of two verdicts starts from here.

    A library that decisions took out does not block by what was allowed then. Its
    CVEs were judged with it, and no scan looks for new ones without it."""
    settled = facts.closed | facts.fixed if record.on_default_branch else facts.closed
    blocking = []
    taken_out = [(item, record.allowed_of(item)) for item in record.excluded]
    for item, allowed in [*((item, None) for item in record.components), *taken_out]:
        purl = item["purl"]
        licenses = tuple(name for name in item["licenses"] if (name, purl) in forbidden)
        cves = tuple(
            cve for cve in record.cves_of(item) if (record.project_id, purl, cve) not in settled
        )
        malicious = (
            malicious_blocks
            and purl in facts.malicious
            and malicious_catalog.base_purl(purl) not in waived
        )
        if allowed is not None:
            licenses = tuple(x for x in licenses if (FORBIDDEN_LICENSE, x) not in allowed)
            cves = ()
            # A declared package is there without the match, and is judged as itself.
            malicious = (
                malicious and (MALICIOUS, None) not in allowed and not item.get("declared")
            )
        if licenses or cves or malicious:
            blocking.append(BlockingItem(item, licenses, cves, malicious))
    return blocking


def judge(
    record: MatchRecord,
    facts: LibraryFacts,
    *,
    forbidden: Collection[tuple[str, str]],
    malicious_blocks: bool,
    waived: Collection[str],
) -> EvidenceVerdict | None:
    """The verdict on one scan's evidence. None when there is nothing to say: a
    confirmed match without a blocking library, and a project that is off and has
    nothing left to be judged on."""
    pending = not record.matching_on
    evidence = record.evidence
    if pending and not record.libraries:
        # Nothing is left to release, nor to judge.
        return None
    if evidence is None:
        if record.reason is None:
            return None
        return EvidenceVerdict(record.reason, release_pending=False)
    blocking = blocking_items(
        record, facts, forbidden=forbidden, malicious_blocks=malicious_blocks, waived=waived
    )

    def named(
        item: dict[str, Any], licenses: tuple[str, ...], cves: tuple[str, ...], malicious: bool
    ) -> BlockingLibrary:
        carried = item.get("carried") or {}
        found = carried or evidence
        return BlockingLibrary(
            purl=item["purl"],
            name=item["name"],
            version=item["version"],
            licenses=tuple(item["licenses"]),
            forbidden_licenses=licenses,
            exception_licenses=tuple(
                dict.fromkeys(
                    name
                    for given in licenses
                    for name in license_ids(given)
                    if (name, item["purl"]) in forbidden
                )
            ),
            critical_cves=cves,
            malicious=malicious,
            scan_id=_scan(found.get("scan_id")),
            scan_created_at=_when(found.get("scan_created_at")),
            hidden_by=EXCLUDED_BY_DECISION if "allowed" in item else carried.get("why"),
        )

    if record.reason is None and not blocking:
        return None
    first = heapq.nsmallest(
        MAX_NAMED_LIBRARIES, blocking, key=lambda b: (b[0]["name"], b[0]["purl"])
    )
    return EvidenceVerdict(
        reason=record.reason,
        release_pending=pending,
        evidence_ref=evidence.get("ref"),
        evidence_scan_id=_scan(evidence.get("scan_id")),
        evidence_scan_created_at=_when(evidence.get("scan_created_at")),
        blocking=tuple(named(*library) for library in first),
        unnamed=len(blocking) - len(first),
    )


def blocking_clause(match: EvidenceVerdict) -> str:
    """The gate's ``reason`` for a blocked build. It counts and does not name:
    the names come from the match service."""
    count = match.blocking_count
    libraries = "1 library" if count == 1 else f"{count} libraries"
    blocks = "blocks" if count == 1 else "block"
    if match.release_pending:
        return (
            f"source matching is off, and {libraries} an earlier match found still {blocks} "
            "this build until the evidence is released"
        )
    if match.state == "excluded_by_decision":
        return (
            f"{libraries} left out by a review of the source match {blocks} this build for a "
            "reason the review did not cover"
        )
    if match.state == "decision_not_applied":
        return (
            f"a decision about the source match was not used in this scan, and {libraries} of "
            f"the last confirmed match still {blocks} this build"
        )
    if match.reason is None:
        return (
            f"{libraries} source matching found again {'is' if count == 1 else 'are'} hidden by "
            f"a declared package and still {blocks} this build"
        )
    return (
        "the source match of this scan could not be confirmed, and "
        f"{libraries} of the last confirmed match still {blocks} this build"
    )


def note(match: EvidenceVerdict) -> str:
    """Said of an unconfirmed scan nothing in the evidence blocks, on a pass too."""
    if match.release_pending:
        return "source matching is off and the evidence of an earlier match is not released yet"
    return "the source match of this scan could not be confirmed"


__all__ = [
    "CHECK_CVE",
    "CRITICAL_CVE",
    "EPSS",
    "KEV",
    "EPSS_NO_DATA",
    "KEV_NO_DATA",
    "approvals_left_out",
    "approved_in",
    "approved_key",
    "left_out_for",
    "origin_named",
    "EXCLUDED_BY_DECISION",
    "FORBIDDEN_LICENSE",
    "MALICIOUS",
    "SOURCE_MATCH_UNVERIFIED",
    "BlockingItem",
    "BlockingLibrary",
    "LibraryFacts",
    "MatchRecord",
    "EvidenceVerdict",
    "batches",
    "blocking_clause",
    "blocking_items",
    "judge",
    "load_facts",
    "load_records",
    "matched_scans",
    "note",
]
