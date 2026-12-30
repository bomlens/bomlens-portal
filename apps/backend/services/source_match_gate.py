# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the build gate makes of the libraries a source match found earlier.

Two kinds of scan look cleaner than their source is, and are judged on such
libraries as well (:mod:`services.source_match` leaves them with the scan):

* one whose match is not confirmed, on the last confirmed match;
* one with a confirmed match that found a library again and did not count it, as
  a package is declared with its name or address, on that library.

The build is blocked while any of them still would. That is decided on every read,
with the license policy, the exceptions, the malicious-package list and the CVE
verdicts of the moment: an exception releases the build without a scan, and its
end blocks it.

End of life never blocks here. A match gives an estimate of the version and
there is no exception to release it with, so it is only counted.

``services.policy_gate`` puts the pieces together; it has the policies.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, Literal

import structlog
from sqlalchemy import ARRAY, String, and_, case, cast, func, null, or_, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession

from models import Component, ComponentVersion, Project, Scan, SecurityFinding
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from models.source_match import EVIDENCE_RELEASED, MATCH_VERIFIED, SourceMatchResult
from services.baseline_scan import baseline_scan_condition
from services.malicious import malicious_catalog
from services.portal_finding_identity import portal_identity
from services.source_match_switch import matching_on

log = structlog.get_logger("source_match.gate")

SOURCE_MATCH_UNVERIFIED: Final = "source_match_unverified"
#: The kind of scan that is matched. An image and an uploaded SBOM never are.
_MATCHED_KIND: Final = "source"
#: A person's verdict that closes a CVE, on every scan of the project.
_CLOSED: Final = ("not_affected", "false_positive")
#: Closes it on a scan of the default branch only, where the fix was seen.
_FIXED: Final = "fixed"

#: What to do about a build this blocks, in English like the gate's ``reason``.
RESOLVE_UNCONFIRMED: Final = (
    "Scan again once the match service answers, or add an exception for the license or "
    "package, or record a verdict on the CVE. An exception needs no new scan."
)
RESOLVE_RELEASE_PENDING: Final = (
    "Ask a group administrator to release the evidence of the earlier match, or add an "
    "exception for the license or package, or record a verdict on the CVE. None of them "
    "needs a new scan."
)
RESOLVE_HIDDEN: Final = (
    "Remove the copy from the source and scan again, or add an exception for the license "
    "or package, or record a verdict on the CVE. An exception needs no new scan."
)


VerdictState = Literal["unconfirmed", "hidden_by_declaration", "release_pending"]
_RESOLVE: Final[Mapping[VerdictState, str]] = {
    "unconfirmed": RESOLVE_UNCONFIRMED,
    "hidden_by_declaration": RESOLVE_HIDDEN,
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
    #: (``services.source_match.CARRIED_*``).
    hidden_by: str | None = None


@dataclass(frozen=True)
class EvidenceVerdict:
    """The verdict on the libraries an earlier match found."""

    #: ``source_match_results.reason``: why the match is not confirmed. None for
    #: a confirmed one with a library that a declaration hides.
    reason: str | None
    #: Matching is off now, and its evidence waits to be released.
    release_pending: bool
    #: Where the evidence comes from; all None when there is none.
    evidence_ref: str | None = None
    evidence_scan_id: uuid.UUID | None = None
    evidence_scan_created_at: datetime | None = None
    blocking: tuple[BlockingLibrary, ...] = ()

    @property
    def state(self) -> VerdictState:
        if self.release_pending:
            return "release_pending"
        return "hidden_by_declaration" if self.reason is None else "unconfirmed"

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

    @property
    def components(self) -> list[dict[str, Any]]:
        found = (self.evidence or {}).get("components")
        return found if isinstance(found, list) else []

    @property
    def license_pairs(self) -> set[tuple[str, str]]:
        return {(name, item["purl"]) for item in self.components for name in item["licenses"]}


@dataclass(frozen=True)
class LibraryFacts:
    """What is known now about the libraries of the evidence."""

    #: By package URL with the version, as each version is flagged on its own.
    malicious: frozenset[str] = frozenset()
    end_of_life: frozenset[str] = frozenset()
    #: ``(project, purl, CVE)`` a person closed, and those they called fixed.
    closed: frozenset[tuple[uuid.UUID, str, str]] = frozenset()
    fixed: frozenset[tuple[uuid.UUID, str, str]] = frozenset()


def _array(values: Collection[Any], kind: Any) -> Any:
    return cast(list(values), ARRAY(kind))


async def load_records(
    session: AsyncSession, scan_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, MatchRecord]:
    """The source match of each scan that has one, in one statement."""
    row = SourceMatchResult
    # Without a state it still counts: only a release lets it go.
    kept = func.coalesce(row.evidence["state"].astext, "") != EVIDENCE_RELEASED
    judged_on = case(
        (
            and_(kept, row.status != MATCH_VERIFIED, row.evidence.has_key("components")),
            row.evidence,
        ),
        (
            and_(kept, row.status == MATCH_VERIFIED, row.evidence.has_key("carried")),
            func.jsonb_build_object("components", row.evidence["carried"]),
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
            judged_on,
        )
        .join(Scan, Scan.id == row.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(
            row.scan_id == func.any(_array(scan_ids, PG_UUID(as_uuid=True))),
            cast(Scan.kind, String) == _MATCHED_KIND,
        )
    )
    return {scan_id: MatchRecord(*values) for scan_id, *values in rows}


async def load_facts(session: AsyncSession, records: Collection[MatchRecord]) -> LibraryFacts:
    """In at most two statements, whatever the number of scans."""
    purls = {item["purl"] for record in records for item in record.components}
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

    # A verdict is kept with the finding's identity, so it outlives the scan.
    check_type = CHECK_TYPE_BY_SCAN_KIND[_MATCHED_KIND]
    asked: dict[tuple[uuid.UUID, str], set[tuple[uuid.UUID, str, str]]] = {}
    for record in records:
        for item in record.components:
            stored = known.get(item["purl"])
            if stored is None:
                continue
            for cve in item["critical_cves"]:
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
    if evidence is None:
        if pending or record.reason is None:
            return None
        return EvidenceVerdict(record.reason, release_pending=False)
    settled = facts.closed | facts.fixed if record.on_default_branch else facts.closed
    blocking: list[BlockingLibrary] = []
    for item in record.components:
        purl = item["purl"]
        licenses = tuple(name for name in item["licenses"] if (name, purl) in forbidden)
        cves = tuple(
            cve for cve in item["critical_cves"] if (record.project_id, purl, cve) not in settled
        )
        malicious = (
            malicious_blocks
            and purl in facts.malicious
            and malicious_catalog.base_purl(purl) not in waived
        )
        if not (licenses or cves or malicious):
            continue
        carried = item.get("carried") or {}
        found = carried or evidence
        blocking.append(
            BlockingLibrary(
                purl=purl,
                name=item["name"],
                version=item["version"],
                licenses=tuple(item["licenses"]),
                forbidden_licenses=licenses,
                critical_cves=cves,
                malicious=malicious,
                scan_id=_scan(found.get("scan_id")),
                scan_created_at=_when(found.get("scan_created_at")),
                hidden_by=carried.get("why"),
            )
        )
    if record.reason is None and not blocking:
        return None
    return EvidenceVerdict(
        reason=record.reason,
        release_pending=pending,
        evidence_ref=evidence.get("ref"),
        evidence_scan_id=_scan(evidence.get("scan_id")),
        evidence_scan_created_at=_when(evidence.get("scan_created_at")),
        blocking=tuple(sorted(blocking, key=lambda b: (b.name, b.purl))),
    )


def blocking_clause(match: EvidenceVerdict) -> str:
    """The gate's ``reason`` for a blocked build. It counts and does not name:
    the names come from the match service."""
    count = len(match.blocking)
    libraries = "1 library" if count == 1 else f"{count} libraries"
    blocks = "blocks" if count == 1 else "block"
    if match.release_pending:
        return (
            f"source matching is off, and {libraries} an earlier match found still {blocks} "
            "this build until the evidence is released"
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
    "SOURCE_MATCH_UNVERIFIED",
    "BlockingLibrary",
    "LibraryFacts",
    "MatchRecord",
    "EvidenceVerdict",
    "blocking_clause",
    "judge",
    "load_facts",
    "load_records",
    "note",
]
