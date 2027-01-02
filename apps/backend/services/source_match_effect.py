# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a source match review changes for the controls of a project.

:func:`compare` takes the libraries of one scan three times: without a decision
(``before``), with the decisions in force (``base``) and with the new ones
(``after``). What is held against the project on one of the first two and no longer
on the third is ``allowed``, and what starts to be is ``newly_blocking``.

Both lists hold what the gate and the approval queue look at, one entry for each
package URL, rule and licence or CVE:

* forbidden licences, by the policy and exceptions of the moment;
* malicious packages, while the gate blocks on them;
* CVEs the gate blocks on: critical ones, those over the EPSS threshold, those known
  to be exploited, and what the per-gate check counts by severity or priority;
* EPSS or KEV data that is missing altogether, where that blocks;
* libraries past end of life that a person has said are there, where that blocks;
* components with a conditional licence, as the approval queue counts them;
* every open vulnerability, where a person alone may not close one.

A library is compared by its package URL, never by its name. One whose version a
decision corrects has another one: what is held against it in the new version as in
the old is the same thing (``replaces``). About a package URL the scan does not have
without decisions, the lists themselves say which CVEs there are (``cves``,
:mod:`tasks.source_match_trivy`), and what is new is judged by those alone: both
sides come from one answer. What goes is also all the scan itself has found. A
library whose CVEs cannot be looked up (``unchecked``) is among what has to be
allowed. A library of the
evidence that is only carried on counts too. Nothing is cut to a number, and nothing
is written.

A scan that decisions were applied to has no findings of what they took out. It
keeps which there were (:func:`kept_findings`), so that a later comparison starts
from the scan as it was without them.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Final, NamedTuple

from sqlalchemy import ARRAY, String, cast, func, null, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from core.config import (
    dependency_scope_excluded_enabled,
    eol_enabled,
    gate_checks_enabled,
    malicious_enabled,
    priority_storage_enabled,
)
from models import (
    Component,
    ComponentApproval,
    ComponentVersion,
    KevSyncState,
    License,
    LicenseFinding,
    SecurityFinding,
    Vulnerability,
    VulnerabilityFinding,
)
from models.source_match import SourceMatchResult
from services import gate_checks, policy_gate
from services.eol import eol_catalog
from services.epss_gate_outcome import classify_epss_gate_outcome, epss_gate_blocks
from services.gate_axis_outcome import axis_blocks, classify_axis_outcome
from services.gate_policy_service import statuses_requiring_approval
from services.license_expression import license_ids
from services.malicious import malicious_catalog
from services.policy_change_gate import needs_request
from services.purl_build import purl_without_version
from services.security_check_policy import resolve_check_policy
from services.source_match_gate import (
    CHECK_CVE,
    CRITICAL_CVE,
    EPSS,
    EPSS_NO_DATA,
    FORBIDDEN_LICENSE,
    KEV,
    KEV_NO_DATA,
    MALICIOUS,
    LibraryFacts,
    MatchRecord,
    blocking_items,
    load_facts,
    load_records,
)

COMPONENT_APPROVAL: Final = "component_approval"
OPEN_VULNERABILITY: Final = "open_vulnerability"
END_OF_LIFE: Final = "end_of_life"
#: A package URL the scan did not have, so nothing is known about its CVEs.
NOT_MATCHED: Final = "not_matched"
#: A library that is there by a decision and whose CVEs Trivy cannot look up.
UNCHECKED: Final = "unchecked"
RULES: Final = (
    FORBIDDEN_LICENSE,
    MALICIOUS,
    CRITICAL_CVE,
    EPSS,
    KEV,
    CHECK_CVE,
    EPSS_NO_DATA,
    KEV_NO_DATA,
    END_OF_LIFE,
    COMPONENT_APPROVAL,
    OPEN_VULNERABILITY,
    NOT_MATCHED,
    UNCHECKED,
)
#: Verdicts that close a vulnerability as decisions do: it does not apply here.
_NOT_APPLICABLE: Final = frozenset({"not_affected", "false_positive"})
_MATCHED_SOURCE: Final = "scanoss"
_RANKS: Final = {"forbidden": 3, "conditional": 2, "allowed": 1}


class Hit(NamedTuple):
    rule: str
    #: Without the version for a component approval. ``None``: about the whole scan.
    purl: str | None
    #: A licence, a CVE, or the sorted licences of a component, one a line.
    value: str | None

    def entry(self, decided: Collection[Hit]) -> dict[str, Any]:
        if self.rule != COMPONENT_APPROVAL:
            return {"rule": self.rule, "purl": self.purl, "value": self.value}
        return {
            "rule": self.rule,
            "purl": self.purl,
            "value": (self.value or "").split("\n"),
            # Whether somebody has answered for these licences already.
            "decided": self in decided,
        }


class Finding(NamedTuple):
    """An open finding of the scan."""

    purl: str
    cve: str
    severity: str
    reachable: bool | None
    epss_score: float | None
    kev: bool
    kev_known: bool
    priority: str | None


class LicenseRow(NamedTuple):
    purl: str
    license: str
    category: str
    #: Stored for the source match.
    matched: bool


@dataclass(frozen=True)
class Effect:
    allowed: list[dict[str, Any]]
    newly_blocking: list[dict[str, Any]]


@dataclass(frozen=True)
class Rules:
    """What the project is judged with."""

    epss_threshold: float | None = None
    epss_on_missing_data: str = "allow"
    kev: bool = False
    kev_on_missing_data: str = "allow"
    reachable_critical_only: bool = False
    malicious_blocks: bool = True
    #: Of the per-gate check. ``None`` while it is off.
    block_severity: str | None = None
    block_priority: str | None = None
    priorities_stored: bool = True
    #: A person alone may not close a vulnerability as not applicable.
    closing_needs_approval: bool = False
    excluded_scope: bool = False
    #: A component past end of life blocks.
    eol_blocks: bool = False


@dataclass(frozen=True)
class Facts:
    """What the database says about the scan and the three lists."""

    rules: Rules
    record: MatchRecord
    #: Of the package URLs the lists say nothing about themselves.
    findings: Sequence[Finding] = ()
    #: All the scan had without decisions.
    stored: Sequence[Finding] = ()
    #: The package URLs the lists have CVEs of, and those with any the scan has only
    #: by decisions. They count for a list that has the package URL.
    asked: Collection[str] = frozenset()
    of_lists: Sequence[Finding] = ()
    #: What the scan found of those package URLs and the lists do not say.
    replaced: Sequence[Finding] = ()
    licenses: Sequence[LicenseRow] = ()
    #: The category of each licence of the lists, for one the scan does not have.
    categories: Mapping[str, str] = field(default_factory=dict)
    libraries: LibraryFacts = field(default_factory=LibraryFacts)
    forbidden: Collection[tuple[str, str]] = frozenset()
    waived: Collection[str] = frozenset()


def _is_carried(library: Mapping[str, Any]) -> bool:
    return "carried" in library


def _counted(libraries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Those that are components of the scan."""
    return [x for x in libraries if not _is_carried(x) and x["absent"] is None]


def _applying(library: Mapping[str, Any]) -> Sequence[str]:
    licenses: Sequence[str] = library["licenses"]
    return licenses if _is_carried(library) or library["counts"] else ()


def gone_purls(
    libraries: Sequence[dict[str, Any]], before: Sequence[dict[str, Any]], rules: Rules
) -> set[str]:
    """The package URLs of ``before`` of which nothing stays with ``libraries``. Of a
    declared package only the match goes. Where that alone kept it from being left
    out, everything about it goes."""
    present = {x["purl"] for x in _counted(libraries)}
    return {
        x["purl"]
        for x in _counted(before)
        if x["purl"] not in present
        and (not x["declared"] or (rules.excluded_scope and x["excluded_scope"]))
    }


def kept_findings(findings: Iterable[Finding], gone: Collection[str]) -> dict[str, list[Any]]:
    """The CVE, reachability and priority of each open finding of ``gone``: what no
    catalog says. Read again by :func:`load`."""
    kept: dict[str, list[Any]] = {}
    for row in findings:
        if row.purl in gone:
            kept.setdefault(row.purl, []).append([row.cve, row.reachable, row.priority])
    return kept


def approval_needed(gone: Collection[Hit], policy_change_approval: str) -> bool:
    """Whether a person alone may not let go of ``gone``. An open vulnerability is
    only among them where closing one needs an approval."""
    rules = {hit.rule for hit in gone}
    return OPEN_VULNERABILITY in rules or needs_request(policy_change_approval, bool(rules))


def split_unchecked(
    allowed: Iterable[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The ``allowed`` of a bundle as people read it: what is not held against the
    project any more, and the libraries whose CVEs cannot be looked up."""
    parts: tuple[list[dict[str, Any]], list[dict[str, Any]]] = ([], [])
    for entry in allowed:
        parts[entry["rule"] == UNCHECKED].append(entry)
    return parts


def hits_in(allowed: Iterable[Mapping[str, Any]]) -> set[Hit]:
    """The ``allowed`` of a bundle, as :meth:`Hit.entry` wrote it."""
    return {
        Hit(
            entry["rule"],
            entry["purl"],
            "\n".join(entry["value"])
            if entry["rule"] == COMPONENT_APPROVAL
            else entry["value"],
        )
        for entry in allowed
    }


def _finding_hits(rows: Sequence[Finding], rules: Rules) -> set[Hit]:
    hits: set[Hit] = set()
    for row in rows:
        found = []
        # The gate relaxes only where a critical one was analysed, and this one was.
        unreachable = (
            rules.reachable_critical_only
            and row.severity == "critical"
            and row.reachable is False
        )
        if row.severity == "critical" and not unreachable:
            found.append(CRITICAL_CVE)
        if (
            rules.epss_threshold is not None
            and row.epss_score is not None
            and row.epss_score >= rules.epss_threshold
        ):
            found.append(EPSS)
        if rules.kev and row.kev:
            found.append(KEV)
        if rules.block_severity is not None and not unreachable and _check_counts(row, rules):
            found.append(CHECK_CVE)
        if rules.closing_needs_approval:
            found.append(OPEN_VULNERABILITY)
        hits.update(Hit(rule, row.purl, row.cve) for rule in found)
    if rules.epss_threshold is not None and epss_gate_blocks(
        classify_epss_gate_outcome(
            threshold=rules.epss_threshold,
            open_findings=len(rows),
            findings_with_score=sum(row.epss_score is not None for row in rows),
        ),
        rules.epss_on_missing_data,
    ):
        hits.add(Hit(EPSS_NO_DATA, None, None))
    if rules.kev and axis_blocks(
        classify_axis_outcome(
            configured=True, candidates=len(rows), with_data=sum(row.kev_known for row in rows)
        ),
        rules.kev_on_missing_data,
    ):
        hits.add(Hit(KEV_NO_DATA, None, None))
    return hits


def _check_counts(row: Finding, rules: Rules) -> bool:
    """Whether the per-gate check does not pass with this finding. One without a
    priority it can rely on keeps it from passing. An exception for the finding is
    not looked at, so it counts here."""
    assert rules.block_severity is not None
    if gate_checks.counts_against(row.severity, rules.block_severity):
        return True
    return rules.block_priority is not None and (
        gate_checks.priority_counts_against(row.priority, rules.block_priority)
        or row.priority is None
        or not rules.priorities_stored
    )


def _approval_hits(rows: Iterable[LicenseRow]) -> set[Hit]:
    """As ``tasks.scan_source`` asks for approvals: the strictest licence of a
    component is a conditional one."""
    licenses: dict[str, dict[str, int]] = {}
    for row in rows:
        own = licenses.setdefault(purl_without_version(row.purl), {})
        own[row.license] = max(own.get(row.license, 0), _RANKS.get(row.category, 0))
    return {
        Hit(COMPONENT_APPROVAL, purl, "\n".join(sorted(own)))
        for purl, own in licenses.items()
        if max(own.values()) == _RANKS["conditional"]
    }


def hits_of(
    libraries: Sequence[dict[str, Any]],
    before: Sequence[dict[str, Any]],
    facts: Facts,
) -> set[Hit]:
    """What is held against a scan whose match has ``libraries``. ``before`` are
    those the scan was stored with, which is what its rows in ``facts`` are of."""
    rules = facts.rules
    counted = _counted(libraries)
    # A declared package is there, and as malicious, with or without the match.
    by_match = {x["purl"] for x in counted if not x["declared"]}
    stored = _counted(before)
    known = {x["purl"] for x in stored}
    gone = gone_purls(libraries, before, rules)

    licensed = {(name, x["purl"]) for x in counted for name in _applying(x)}
    kept = [
        row
        for row in facts.licenses
        if row.purl not in gone
        # The match's own licences go with the library they came from.
        and (not row.matched or (row.license, row.purl) in licensed)
    ]
    had = {(row.license, row.purl) for row in kept}
    kept += [
        LicenseRow(purl, name, facts.categories.get(name, "unknown"), True)
        for name, purl in sorted(licensed - had)
    ]
    hits = {
        Hit(FORBIDDEN_LICENSE, row.purl, row.license)
        for row in kept
        if (row.license, row.purl) in facts.forbidden
    }
    hits |= _approval_hits(kept)
    hits |= _finding_hits(
        [
            *(row for row in facts.findings if row.purl not in gone),
            *(row for row in facts.of_lists if row.purl in by_match),
        ],
        rules,
    )
    hits |= {
        Hit(END_OF_LIFE, x["purl"], None)
        for x in counted
        if rules.eol_blocks
        and x.get("reviewed")
        # A declared package counts with or without the match.
        and not x["declared"]
        and x["purl"] in facts.libraries.end_of_life
    }
    hits |= {
        Hit(MALICIOUS, purl, None)
        for purl in by_match
        if rules.malicious_blocks
        and purl in facts.libraries.malicious
        and malicious_catalog.base_purl(purl) not in facts.waived
    }
    hits |= {Hit(NOT_MATCHED, purl, None) for purl in by_match - known - set(facts.asked)}

    carried = replace(
        facts.record, evidence={"components": [x for x in libraries if _is_carried(x)]}
    )
    for item, licenses, cves, malicious in blocking_items(
        carried,
        facts.libraries,
        forbidden=facts.forbidden,
        malicious_blocks=rules.malicious_blocks,
        waived=facts.waived,
    ):
        hits.update(Hit(FORBIDDEN_LICENSE, item["purl"], name) for name in licenses)
        hits.update(Hit(CRITICAL_CVE, item["purl"], cve) for cve in cves)
        if rules.closing_needs_approval:
            hits.update(Hit(OPEN_VULNERABILITY, item["purl"], cve) for cve in cves)
        if malicious:
            hits.add(Hit(MALICIOUS, item["purl"], None))
    return hits


def _purls(values: Collection[str]) -> Any:
    return func.any(cast(sorted(values), ARRAY(String)))


async def _findings(
    session: AsyncSession, project_id: uuid.UUID, scan_id: uuid.UUID, *, priority: bool
) -> list[Finding]:
    """Every open finding the gate judges, so that missing data can be told."""
    identity = aliased(SecurityFinding, name="sca_identity")
    vulnerability = Vulnerability
    synced = select(KevSyncState.last_synced_at).limit(1).scalar_subquery()
    rows = await session.execute(
        gate_checks.open_rows(
            select(
                ComponentVersion.purl_with_version,
                vulnerability.external_id,
                cast(vulnerability.severity, String),
                VulnerabilityFinding.reachable,
                vulnerability.epss_score,
                vulnerability.kev,
                func.coalesce(vulnerability.created_at <= synced, False),
                gate_checks.tier_to_judge(identity, project_id) if priority else null(),
            ),
            scan_id,
            identity,
        ).join(ComponentVersion, ComponentVersion.id == VulnerabilityFinding.component_version_id)
    )
    return [
        Finding(purl, cve, severity, reachable, None if s is None else float(s), kev, known, tier)
        for purl, cve, severity, reachable, s, kev, known, tier in rows
    ]


async def _applied(
    session: AsyncSession, scan_id: uuid.UUID
) -> tuple[dict[str, dict[str, tuple[bool | None, str | None]]], set[str]]:
    """What decisions did to the scan: :func:`kept_findings` by package URL and CVE,
    and the package URLs it has only by them."""
    stored = SourceMatchResult.evidence
    row = (
        await session.execute(
            select(stored["open_findings"], stored["new_purls"]).where(
                SourceMatchResult.scan_id == scan_id
            )
        )
    ).one_or_none()
    kept, new = row or (None, None)
    return {
        purl: {cve: (reachable, priority) for cve, reachable, priority in rows}
        for purl, rows in (kept or {}).items()
    }, set(new or ())


def _cves_of(
    lists: Iterable[Sequence[Mapping[str, Any]]],
) -> dict[str, dict[str, str]]:
    """What the lists say of a package URL themselves: the severity of each CVE."""
    return {
        library["purl"]: dict(library["cves"])
        for of_list in lists
        for library in of_list
        if "cves" in library
    }


def _by_catalog(versions: Mapping[str, str | None]) -> tuple[set[str], set[str]]:
    """Those of the package URLs that the catalogs have as malicious and as past end
    of life. No scan has stored the new ones yet."""
    malicious = malicious_catalog.build_evaluator() if malicious_enabled() else None
    ended = eol_catalog.build_evaluator() if eol_enabled() else None
    flagged: set[str] = set()
    past: set[str] = set()
    for purl, version in versions.items():
        if malicious is not None:
            own = malicious_catalog.version_from_purl(purl)
            if malicious.verdict_for(purl, own).state == "flagged":
                flagged.add(purl)
        if ended is not None and version is not None:
            verdict = ended.verdict_for(purl, version)
            if verdict is not None and verdict.state == "eol":
                past.add(purl)
    return flagged, past


class _Known(NamedTuple):
    """What the catalogue says of a CVE."""

    severity: str
    epss_score: float | None
    kev: bool
    kev_known: bool


async def _known_cves(session: AsyncSession, cves: Collection[str]) -> dict[str, _Known]:
    if not cves:
        return {}
    vulnerability = Vulnerability
    synced = select(KevSyncState.last_synced_at).limit(1).scalar_subquery()
    return {
        cve: _Known(severity, None if score is None else float(score), kev, known)
        for cve, severity, score, kev, known in await session.execute(
            select(
                vulnerability.external_id,
                cast(vulnerability.severity, String).label("severity"),
                vulnerability.epss_score,
                vulnerability.kev,
                func.coalesce(vulnerability.created_at <= synced, False).label("kev_known"),
            ).where(vulnerability.external_id == _purls(cves))
        )
    }


def _open(
    rows: Iterable[tuple[str, str, _Known, bool | None, str | None]],
    there: Iterable[Finding],
    closed: Collection[tuple[str, str]],
) -> list[Finding]:
    """The rows that are not ``there`` yet. One a person has closed is not open."""
    seen = {(row.purl, row.cve) for row in there}
    return [
        Finding(
            purl,
            cve,
            known.severity,
            reachable,
            known.epss_score,
            known.kev,
            known.kev_known,
            priority,
        )
        for purl, cve, known, reachable, priority in rows
        if (purl, cve) not in seen and (purl, cve) not in closed
    ]


async def _licenses(
    session: AsyncSession, scan_id: uuid.UUID, purls: Collection[str]
) -> list[LicenseRow]:
    """The licences of every version of those components in the scan."""
    named = func.coalesce(
        func.nullif(func.btrim(License.spdx_id), ""), func.btrim(License.name)
    )
    source = func.coalesce(LicenseFinding.raw_data["source"].astext, "")
    components = select(ComponentVersion.component_id).where(
        ComponentVersion.purl_with_version == _purls(purls)
    )
    rows = await session.execute(
        select(
            ComponentVersion.purl_with_version,
            named,
            cast(License.category, String),
            source == _MATCHED_SOURCE,
        )
        .select_from(LicenseFinding)
        .join(License, License.id == LicenseFinding.license_id)
        .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
        .where(LicenseFinding.scan_id == scan_id, ComponentVersion.component_id.in_(components))
        .distinct()
    )
    return [LicenseRow(*row) for row in rows if row[1]]


async def load(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    lists: Iterable[Sequence[dict[str, Any]]],
    now: datetime,
) -> Facts:
    lists = list(lists)
    libraries = [library for of_list in lists for library in of_list]
    judged = await policy_gate.judging_of(session, project_id)
    closing = await statuses_requiring_approval(session, project_id)
    severity = priority = None
    if gate_checks_enabled():
        check = await resolve_check_policy(session, project_id, gate_checks.SCA)
        severity, priority = check.block_severity, gate_checks.priority_threshold(check)
    rules = Rules(
        epss_threshold=judged.epss_threshold,
        epss_on_missing_data=judged.epss_on_missing_data,
        kev=judged.kev,
        kev_on_missing_data=judged.kev_on_missing_data,
        reachable_critical_only=judged.reachable_critical_only,
        malicious_blocks=judged.malicious_gate_enabled,
        block_severity=severity,
        block_priority=priority,
        priorities_stored=priority_storage_enabled(),
        closing_needs_approval=bool(closing & _NOT_APPLICABLE),
        excluded_scope=dependency_scope_excluded_enabled(),
        eol_blocks=judged.eol,
    )
    purls = {library["purl"] for library in libraries}
    record = replace((await load_records(session, [scan_id]))[scan_id], evidence=None)
    taken_out, new = await _applied(session, scan_id)
    of_lists = _cves_of(lists)
    # As evidence each library has the CVEs the scan that counted it had.
    asked = replace(
        record,
        evidence={
            "components": [
                *({"critical_cves": [], **library} for library in libraries),
                *(
                    {"purl": x, "critical_cves": list(cves)}
                    for found in (taken_out, of_lists)
                    for x, cves in found.items()
                ),
            ]
        },
    )
    known = await load_facts(session, [asked])
    if of_lists:
        versions = {x["purl"]: x.get("version") for x in libraries if x["purl"] in of_lists}
        flagged, past = await asyncio.to_thread(_by_catalog, versions)
        known = replace(
            known, malicious=known.malicious | flagged, end_of_life=known.end_of_life | past
        )
    settled = known.closed | known.fixed if record.on_default_branch else known.closed
    closed = {(purl, cve) for _, purl, cve in settled}
    stored_rows = await _findings(session, project_id, scan_id, priority=priority is not None)
    catalogue = await _known_cves(
        session, {cve for found in (taken_out, of_lists) for of in found.values() for cve in of}
    )
    had = [row for row in stored_rows if row.purl not in new]
    had += _open(
        (
            (purl, cve, catalogue[cve], reachable, tier)
            for purl, of_purl in taken_out.items()
            for cve, (reachable, tier) in of_purl.items()
            if cve in catalogue
        ),
        had,
        closed,
    )
    # What no vulnerability database says of a CVE the scan has as well.
    marks = {
        (row.purl, row.cve): (row.reachable, row.priority) for row in (*stored_rows, *had)
    }
    by_decisions = [
        row for row in stored_rows if row.purl in new and row.purl not in of_lists
    ]
    by_decisions += _open(
        (
            (
                purl,
                cve,
                catalogue.get(cve, _Known(said, None, False, False)),
                *marks.get((purl, cve), (None, None)),
            )
            for purl, of_purl in of_lists.items()
            for cve, said in of_purl.items()
        ),
        (),
        closed,
    )
    rows = await _licenses(session, scan_id, purls)
    pairs = {(row.license, row.purl) for row in rows} | {
        (name, library["purl"]) for library in libraries for name in library["licenses"]
    }
    # Each licence of an expression too: an exception is for one of them.
    pairs |= {(name, purl) for given, purl in pairs for name in license_ids(given)}
    stored = await policy_gate.stored_license_categories(session, {name for name, _ in pairs})
    forbidden = await asyncio.to_thread(
        policy_gate.forbidden_pairs, pairs, judged.policy, stored
    )
    return Facts(
        rules=rules,
        record=record,
        findings=[row for row in had if row.purl not in of_lists],
        stored=had,
        asked=frozenset(of_lists),
        of_lists=by_decisions,
        replaced=[
            row
            for row in {(x.purl, x.cve): x for x in (*had, *stored_rows)}.values()
            if row.purl in of_lists and row.cve not in of_lists[row.purl]
        ],
        licenses=rows,
        categories=stored,
        libraries=known,
        forbidden=forbidden,
        waived=policy_gate.active_malicious_waivers(judged.policy, now),
    )


async def _decided(
    session: AsyncSession, project_id: uuid.UUID, hits: Collection[Hit]
) -> frozenset[Hit]:
    """The component approvals the queue would not ask about again."""
    asked = {hit.purl: hit for hit in hits if hit.rule == COMPONENT_APPROVAL}
    if not asked:
        return frozenset()
    row = ComponentApproval
    rows = await session.execute(
        select(Component.purl, row.decided_license_ids)
        .join(Component, Component.id == row.component_id)
        .where(
            row.project_id == project_id,
            Component.purl == _purls([purl for purl in asked if purl is not None]),
            cast(row.status, String).in_(("approved", "rejected")),
        )
        .distinct(row.component_id)
        .order_by(
            row.component_id,
            row.decided_at.desc().nullslast(),
            row.created_at.desc(),
            row.id.desc(),
        )
    )
    answered = {purl: licenses for purl, licenses in rows if licenses is not None}
    return frozenset(
        hit
        for hit in hits
        if hit.rule == COMPONENT_APPROVAL
        and hit.purl in answered
        and "\n".join(answered[hit.purl]) == hit.value
    )


def entries(hits: Collection[Hit], decided: Collection[Hit] = ()) -> list[dict[str, Any]]:
    order = sorted(hits, key=lambda h: (RULES.index(h.rule), h.purl or "", h.value or ""))
    return [hit.entry(decided) for hit in order]


def differences(
    before: Sequence[dict[str, Any]],
    base: Sequence[dict[str, Any]],
    after: Sequence[dict[str, Any]],
    facts: Facts,
) -> tuple[set[Hit], set[Hit]]:
    """What ``after`` allows and what it starts to block. Something that only the
    base blocks is allowed by it too, and what the base has allowed already has to
    be allowed again. That is so of libraries nobody can check as well."""
    had = _with_replaced(facts)
    first, second, third = (_Held(hits_of(x, before, had), x) for x in (before, base, after))
    allowed = first.beyond(third) | second.beyond(third) | unchecked(before, after)
    was, now = (_Held(hits_of(x, before, facts), x) for x in (base, after))
    return allowed, now.beyond(was)


def _with_replaced(facts: Facts) -> Facts:
    """With what the gate holds against the scan, whether or not it is found again."""
    return replace(facts, of_lists=[*facts.of_lists, *facts.replaced])


def unchecked(
    before: Sequence[dict[str, Any]], after: Sequence[dict[str, Any]]
) -> set[Hit]:
    """The libraries of ``after`` whose CVEs cannot be looked up, and that the scan does
    not have without decisions."""
    known = {x["purl"] for x in _counted(before)}
    return {
        Hit(UNCHECKED, x["purl"], None)
        for x in _counted(after)
        if x.get("unchecked") and x["purl"] not in known
    }


@dataclass(frozen=True)
class _Held:
    """The hits of one list. A library with a corrected version is the same one."""

    hits: set[Hit]
    libraries: Sequence[Mapping[str, Any]]

    def beyond(self, other: _Held) -> set[Hit]:
        """Those that ``other`` has not, neither as they are nor of the library in
        another version. What both have as it is stands for itself alone: of two
        libraries with one package URL, one can stay there."""
        there = {form for forms in other._forms(self.hits).values() for form in forms}
        return {hit for hit, forms in self._forms(other.hits).items() if not forms & there}

    def _forms(self, same: Collection[Hit]) -> dict[Hit, set[Hit]]:
        """Each hit that is not among the ``same``, in every version it is of."""
        replaces = {x["purl"]: x["replaces"] for x in self.libraries if "replaces" in x}
        return {
            hit: {hit, *(hit._replace(purl=purl) for purl in replaces.get(hit.purl, ()))}
            for hit in self.hits.difference(same)
        }


def let_go(
    before: Sequence[dict[str, Any]], after: Sequence[dict[str, Any]], facts: Facts
) -> tuple[set[Hit], set[str]]:
    """What is no longer held against the scan with ``after``, and the package URLs
    nothing is known of."""
    had = _with_replaced(facts)
    first, second = (_Held(hits_of(x, before, had), x) for x in (before, after))
    unknown = {hit.purl or "" for hit in second.hits if hit.rule == NOT_MATCHED}
    return first.beyond(second), unknown


async def compare(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    before: Sequence[dict[str, Any]],
    base: Sequence[dict[str, Any]],
    after: Sequence[dict[str, Any]],
    now: datetime,
) -> Effect:
    """The two lists, by what the policies, exceptions and verdicts are now."""
    facts = await load(
        session, project_id=project_id, scan_id=scan_id, lists=(before, base, after), now=now
    )

    allowed, newly = await asyncio.to_thread(differences, before, base, after, facts)
    decided = await _decided(session, project_id, allowed | newly)
    return Effect(entries(allowed, decided), entries(newly, decided))


__all__ = [
    "CHECK_CVE",
    "COMPONENT_APPROVAL",
    "CRITICAL_CVE",
    "END_OF_LIFE",
    "EPSS",
    "EPSS_NO_DATA",
    "FORBIDDEN_LICENSE",
    "KEV",
    "KEV_NO_DATA",
    "MALICIOUS",
    "NOT_MATCHED",
    "OPEN_VULNERABILITY",
    "RULES",
    "UNCHECKED",
    "Effect",
    "Facts",
    "Finding",
    "Hit",
    "LicenseRow",
    "Rules",
    "approval_needed",
    "compare",
    "differences",
    "entries",
    "gone_purls",
    "hits_in",
    "hits_of",
    "kept_findings",
    "let_go",
    "load",
    "split_unchecked",
    "unchecked",
]
