# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The verdict on the evidence of a scan whose source match is not confirmed
(``services.source_match_gate.judge``), and the words for it."""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Any, get_args

import pytest

from models.source_match import UNVERIFIED_REASONS, WITHDRAWN_REASONS
from schemas.policy_gate import (
    MAX_BLOCKING_LIBRARIES,
    GateBlockingLibrary,
    GateSourceMatch,
    SourceMatchReason,
)
from services.host_text import TEXT
from services.source_match import (
    CARRIED_DECLARED_OTHERWISE,
    CARRIED_NAME_DECLARED,
    CARRIED_PUT_IN,
)
from services.source_match_gate import (
    BATCH_BYTES,
    EXCLUDED_BY_DECISION,
    MAX_NAMED_LIBRARIES,
    EvidenceVerdict,
    LibraryFacts,
    MatchRecord,
    VerdictState,
    batches,
    blocking_clause,
    judge,
    note,
)

PROJECT = uuid.uuid4()
SCAN, OLDER = str(uuid.uuid4()), str(uuid.uuid4())
PURL = "pkg:github/acme/matched@1.2"
CVE = "CVE-2099-1"


def _item(purl: str = PURL, **values: Any) -> dict[str, Any]:
    return {
        "purl": purl,
        "name": "matched",
        "version": "1.2",
        "licenses": ["GPL-3.0-only", "MIT"],
        "critical_cves": [CVE],
        **values,
    }


def _record(*items: dict[str, Any], **values: Any) -> MatchRecord:
    evidence = {
        "ref": "main",
        "scan_id": SCAN,
        "scan_created_at": "2026-05-01T00:00:00+00:00",
        "components": list(items),
    }
    return MatchRecord(
        **{
            "project_id": PROJECT,
            "reason": "service_unavailable",
            "matching_on": True,
            "on_default_branch": True,
            "evidence": evidence,
            **values,
        }
    )


def _judge(record: MatchRecord, facts: LibraryFacts | None = None, **rules: Any) -> Any:
    defaults: dict[str, Any] = {"forbidden": (), "malicious_blocks": True, "waived": ()}
    return judge(record, facts or LibraryFacts(), **{**defaults, **rules})


def test_the_answer_has_the_words_of_the_model() -> None:
    assert set(get_args(SourceMatchReason)) == {*UNVERIFIED_REASONS, *WITHDRAWN_REASONS}
    hidden_by = GateBlockingLibrary.model_fields["hidden_by"].annotation
    assert set(get_args(get_args(hidden_by)[0])) == {
        CARRIED_NAME_DECLARED,
        CARRIED_DECLARED_OTHERWISE,
        CARRIED_PUT_IN,
        EXCLUDED_BY_DECISION,
    }
    states = GateSourceMatch.model_fields["state"].annotation
    assert get_args(states) == get_args(VerdictState)
    for text in TEXT.values():
        for state in get_args(VerdictState):
            for key in ("", "title_", "resolve_"):
                assert text[f"source_match_{key}{state}"]


GPL = {"rule": "forbidden_license", "purl": PURL, "value": "GPL-3.0-only"}
EVIL = {"rule": "malicious", "purl": PURL, "value": None}


@pytest.mark.parametrize(
    ("allowed", "more", "blocks"),
    [
        ([GPL, EVIL], {}, None),
        ([GPL], {}, ((), (), True)),
        ([EVIL], {}, (("GPL-3.0-only",), (), False)),
        ([], {}, (("GPL-3.0-only",), (), True)),
        # The package is declared too, and judged as itself.
        ([GPL], {"declared": True}, None),
        (None, {}, (("GPL-3.0-only",), (CVE,), True)),
    ],
)
@pytest.mark.parametrize("reason", [None, "service_unavailable"])
def test_a_library_decisions_took_out(
    allowed: Any, more: dict[str, Any], blocks: Any, reason: str | None
) -> None:
    """It blocks for what was not allowed, in its scan and in one without an answer."""
    record = _record(reason=reason)
    evidence = record.evidence
    assert evidence is not None
    excluded = [_item(allowed=allowed, decisions=[], **more)]
    record = replace(record, evidence={**evidence, "excluded": excluded})
    facts = LibraryFacts(malicious=frozenset({PURL}))
    match = _judge(record, facts, forbidden={("GPL-3.0-only", PURL)})
    if blocks is None:
        assert match is None if reason is None else match.blocking == ()
    else:
        (library,) = match.blocking
        found = (library.forbidden_licenses, library.critical_cves, library.malicious)
        assert found == blocks and library.hidden_by == EXCLUDED_BY_DECISION
        assert match.state == ("unconfirmed" if reason else "excluded_by_decision")

    # As if nothing had been approved, also what else was open then.
    kev = {"rule": "kev", "purl": PURL, "value": "CVE-2099-2"}
    excluded = [_item(allowed=[*(allowed or ()), kev], decisions=[], critical_cves=[])]
    record = replace(
        record, evidence={**evidence, "excluded": excluded}, without_approvals=True
    )
    (library,) = _judge(record, facts, forbidden={("GPL-3.0-only", PURL)}).blocking
    assert library.critical_cves == ("CVE-2099-2",)
    assert library.malicious and library.forbidden_licenses == ("GPL-3.0-only",)


def test_a_library_blocks_for_each_reason_of_its_own() -> None:
    match = _judge(
        _record(_item(), _item("pkg:github/acme/clean@1", critical_cves=[])),
        LibraryFacts(malicious=frozenset({PURL})),
        forbidden={("GPL-3.0-only", PURL)},
    )
    (library,) = match.blocking
    assert (library.purl, library.name, library.version) == (PURL, "matched", "1.2")
    assert library.licenses == ("GPL-3.0-only", "MIT")
    assert library.forbidden_licenses == ("GPL-3.0-only",)
    assert library.critical_cves == (CVE,)
    assert library.malicious
    assert str(library.scan_id) == str(match.evidence_scan_id) == SCAN
    assert library.scan_created_at == match.evidence_scan_created_at
    assert (match.reason, match.evidence_ref) == ("service_unavailable", "main")


@pytest.mark.parametrize(
    ("given", "forbidden", "named"),
    [
        ("GPL-3.0-only", ["GPL-3.0-only"], ("GPL-3.0-only",)),
        ("GPL-3.0-only AND MIT", ["GPL-3.0-only"], ("GPL-3.0-only",)),
        (
            "(GPL-3.0-only OR AGPL-3.0-only) AND GPL-3.0-only",
            ["GPL-3.0-only", "AGPL-3.0-only"],
            ("GPL-3.0-only", "AGPL-3.0-only"),
        ),
        (
            "GPL-2.0-only WITH Classpath-exception-2.0",
            ["GPL-2.0-only"],
            ("GPL-2.0-only",),
        ),
        # Nothing an exception could name.
        ("GPL-3.0-only AND (", [], ()),
    ],
)
def test_an_exception_is_for_a_single_license(
    given: str, forbidden: list[str], named: tuple[str, ...]
) -> None:
    match = _judge(
        _record(_item(licenses=[given], critical_cves=[])),
        forbidden={(name, PURL) for name in (given, *forbidden)},
    )
    (library,) = match.blocking
    assert library.forbidden_licenses == (given,)
    assert library.exception_licenses == named


def test_a_library_carried_over_names_the_scan_that_found_it() -> None:
    carried = {"scan_id": OLDER, "scan_created_at": "2026-04-01T00:00:00+00:00"}
    match = _judge(_record(_item(carried=carried)))
    assert str(match.blocking[0].scan_id) == OLDER
    assert match.blocking[0].scan_created_at.month == 4


@pytest.mark.parametrize(
    ("facts", "on_default_branch", "blocks"),
    [
        (LibraryFacts(), True, True),
        (LibraryFacts(closed=frozenset({(PROJECT, PURL, CVE)})), True, False),
        (LibraryFacts(closed=frozenset({(PROJECT, PURL, CVE)})), False, False),
        (LibraryFacts(fixed=frozenset({(PROJECT, PURL, CVE)})), True, False),
        # Somebody fixed it on the default branch, which says nothing here.
        (LibraryFacts(fixed=frozenset({(PROJECT, PURL, CVE)})), False, True),
        (LibraryFacts(closed=frozenset({(uuid.uuid4(), PURL, CVE)})), True, True),
        (LibraryFacts(closed=frozenset({(PROJECT, "pkg:github/acme/x@1", CVE)})), True, True),
    ],
)
def test_a_verdict_closes_the_cve_it_was_given_for(
    facts: LibraryFacts, on_default_branch: bool, blocks: bool
) -> None:
    match = _judge(_record(_item(), on_default_branch=on_default_branch), facts)
    assert bool(match.blocking) is blocks


@pytest.mark.parametrize(
    ("rules", "blocks"),
    [
        ({}, True),
        ({"malicious_blocks": False}, False),
        ({"waived": {"pkg:github/acme/matched"}}, False),
        ({"waived": {"pkg:github/acme/other"}}, True),
    ],
)
def test_a_malicious_package_blocks_unless_the_policy_lets_it(
    rules: dict[str, Any], blocks: bool
) -> None:
    facts = LibraryFacts(malicious=frozenset({PURL}))
    match = _judge(_record(_item(critical_cves=[])), facts, **rules)
    assert bool(match.blocking) is blocks


def test_end_of_life_does_not_block() -> None:
    facts = LibraryFacts(end_of_life=frozenset({PURL}))
    assert _judge(_record(_item(critical_cves=[])), facts).blocking == ()


@pytest.mark.parametrize("matching_on", [True, False])
def test_the_evidence_blocks_whether_or_not_matching_is_on(matching_on: bool) -> None:
    match = _judge(_record(_item(), matching_on=matching_on))
    assert match.release_pending is not matching_on
    assert len(match.blocking) == 1
    assert ("release the evidence" in match.how_to_resolve) is not matching_on


def test_only_the_first_libraries_are_named_and_all_are_counted() -> None:
    items = [_item(f"pkg:github/acme/l{n:03}@1", name=f"l{n:03}") for n in range(60)]
    match = _judge(_record(*reversed(items)))
    assert (len(match.blocking), match.blocking_count) == (MAX_NAMED_LIBRARIES, 60)
    assert [library.name for library in match.blocking] == [f"l{n:03}" for n in range(50)]
    assert "60 libraries" in blocking_clause(match)
    assert MAX_NAMED_LIBRARIES == MAX_BLOCKING_LIBRARIES


@pytest.mark.parametrize(
    ("sizes", "expected"),
    [
        ([], []),
        ([0] * 120, [50, 50, 20]),
        ([BATCH_BYTES, 1, 1], [1, 2]),
        # One that is too large by itself is still judged.
        ([1, 3 * BATCH_BYTES, 1], [1, 1, 1]),
        ([3 * BATCH_BYTES, 1], [1, 1]),
        ([BATCH_BYTES // 2, BATCH_BYTES // 2, 1], [2, 1]),
    ],
)
def test_no_more_evidence_is_held_than_a_batch(sizes: list[int], expected: list[int]) -> None:
    stored = {uuid.uuid4(): size for size in sizes}
    found = list(batches(stored))
    assert [len(batch) for batch in found] == expected
    assert [scan_id for batch in found for scan_id in batch] == list(stored)


@pytest.mark.parametrize("evidence", [None, {"components": [], "scan_id": SCAN}])
def test_nothing_is_waiting_to_be_released_without_a_library(evidence: Any) -> None:
    assert _judge(_record(matching_on=False, evidence=evidence)) is None
    assert _judge(_record(matching_on=True, evidence=evidence)) is not None


def test_what_is_said_of_a_scan_without_evidence() -> None:
    assert _judge(_record(reason=None)) is None
    without = _judge(_record(evidence=None))
    assert without == EvidenceVerdict("service_unavailable", release_pending=False)
    # Off, and nothing left to release: the scan is as any other.
    assert _judge(_record(evidence=None, matching_on=False)) is None


def test_a_confirmed_match_is_judged_on_what_a_declaration_hides() -> None:
    carried = {
        "scan_id": OLDER,
        "scan_created_at": "2026-04-01T00:00:00+00:00",
        "why": "name_declared",
    }
    hidden = {"components": [_item(carried=carried)]}
    match = _judge(_record(reason=None, evidence=hidden))
    assert (match.state, match.reason) == ("hidden_by_declaration", None)
    assert (str(match.blocking[0].scan_id), match.blocking[0].hidden_by) == (OLDER, "name_declared")
    assert "hidden by a declared package" in blocking_clause(match)
    assert "Remove the copy" in match.how_to_resolve
    off = _judge(_record(reason=None, evidence=hidden, matching_on=False))
    assert off.state == "release_pending"
    # Nothing to say of a confirmed match when none of them blocks.
    closed = LibraryFacts(closed=frozenset({(PROJECT, PURL, CVE)}))
    assert _judge(_record(reason=None, evidence=hidden), closed) is None


def test_damaged_evidence_does_not_fail_the_gate_call() -> None:
    record = _record(_item(carried={"scan_id": "x", "scan_created_at": 3}))
    assert (_judge(record).blocking[0].scan_id, _judge(record).blocking[0].scan_created_at) == (
        None,
        None,
    )


@pytest.mark.parametrize("pending", [False, True])
def test_the_reason_counts_and_does_not_name(pending: bool) -> None:
    items = [_item(f"pkg:github/acme/l{i}@1", name=f"secret-{i}") for i in range(2)]
    one = _judge(_record(items[0], matching_on=not pending))
    two = _judge(_record(*items, matching_on=not pending))
    assert "1 library" in blocking_clause(one) and "still blocks" in blocking_clause(one)
    assert "2 libraries" in blocking_clause(two) and "still block " in blocking_clause(two)
    for text in (blocking_clause(one), blocking_clause(two), note(one)):
        assert "secret" not in text
        assert ("source matching is off" in text) is pending
