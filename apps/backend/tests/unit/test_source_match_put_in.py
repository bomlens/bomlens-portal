# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan keeps of a library that is there by a decision, or in another version:
what is carried on, and what the evidence says is out."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from services import source_match
from services.source_match import CARRIED_PUT_IN, carried_before_decisions
from services.source_match_effect import Finding, Hit, _Known, _open
from tasks import source_match_apply

OLD, NEW = "pkg:github/example/a@1.0", "pkg:github/example/a@2.0"
OTHER = "pkg:github/example/b@1.0"
MAIN = ("main", "branch")


def _item(name: str, purl: str, *licenses: str, **more: Any) -> dict[str, Any]:
    return {
        "name": name,
        "purl": purl,
        "version": purl.rpartition("@")[2],
        "licenses": list(licenses),
        "critical_cves": [],
        **more,
    }


# ---------------------------------------------------------------------------
# What is out
# ---------------------------------------------------------------------------


def _out(
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    *,
    dropped: tuple[dict[str, Any], ...] = (),
    allowed: tuple[dict[str, Any], ...] = (),
    moved: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    worked: Any = SimpleNamespace(
        given=SimpleNamespace(allowed=allowed, own=True, bundle_id=uuid.uuid4()),
        places=(),
        chosen=SimpleNamespace(
            applied=SimpleNamespace(
                libraries=[
                    {"purl": new, "replaces": [old]} for old, new in (moved or {}).items()
                ]
            )
        ),
    )
    return source_match_apply._excluded(worked, MAIN, before, after, dropped, ())


def test_a_library_in_another_version_is_not_out() -> None:
    old, new = _item("a", OLD, "MIT"), _item("a", NEW, "MIT")
    assert _out([old], [new], moved={OLD: NEW}) == []
    # Without the correction it would be.
    assert [x["purl"] for x in _out([old], [new])] == [OLD]


def test_what_was_allowed_of_the_version_before_is_kept() -> None:
    cve = {"rule": "critical_cve", "purl": OLD, "value": "CVE-1"}
    old, new = _item("a", OLD, "MIT"), _item("a", NEW, "MIT")
    [out] = _out([old], [new], moved={OLD: NEW}, allowed=(cve,))
    assert (out["purl"], out["licenses"], out["allowed"]) == (OLD, [], [cve])


def test_carried_evidence_that_is_out_is_noted_also_beside_another_library() -> None:
    """One that a decision put in is the component itself, and is not noted."""
    hidden = _item("hidden", OLD, "GPL-3.0-only", carried={"why": "name_declared"})
    component = _item("a", OLD, "MIT")
    assert [x["name"] for x in _out([component], [component], dropped=(hidden,))] == ["hidden"]
    put_in = {**hidden, "put_in": ["a"]}
    assert _out([component], [component], dropped=(put_in,)) == []
    # Taken back, it is out as any other.
    assert [x["name"] for x in _out([], [], dropped=(put_in,))] == ["hidden"]


def _finding(purl: str, cve: str) -> Finding:
    return Finding(purl, cve, "high", None, None, False, False, None)


def test_missing_data_is_of_the_cves_of_both_lists() -> None:
    facts: Any = SimpleNamespace(
        findings=[_finding(OLD, "CVE-1")],
        of_lists=[_finding(NEW, "CVE-2"), _finding(OTHER, "CVE-3")],
        replaced=[_finding(NEW, "CVE-4")],
    )
    found = source_match_apply._without_data(
        facts, {OLD, NEW}, [Hit("epss_no_data", None, None), Hit("malicious", OLD, None)]
    )
    assert [(x["rule"], x["purl"], x["value"]) for x in found] == [
        ("epss_no_data", OLD, "CVE-1"),
        ("epss_no_data", NEW, "CVE-2"),
        ("epss_no_data", NEW, "CVE-4"),
    ]


def test_a_cve_somebody_closed_is_not_open() -> None:
    known = _Known("high", None, False, False)
    rows = [(NEW, f"CVE-{n}", known, None, None) for n in (1, 2, 3)]
    found = _open(rows, [_finding(NEW, "CVE-1")], {(NEW, "CVE-2")})
    assert [(x.purl, x.cve) for x in found] == [(NEW, "CVE-3")]


# ---------------------------------------------------------------------------
# What is carried on
# ---------------------------------------------------------------------------


def test_what_was_put_in_and_taken_back_is_not_carried_on() -> None:
    hidden = _item("a", OLD, "MIT", carried={"why": "name_declared"})
    put_in = _item("b", OTHER, "MIT", carried={"why": CARRIED_PUT_IN}, put_in=["b"])
    marks = {"of": list(MAIN), "bundle_id": "x", "decisions": [], "allowed": []}
    evidence = {"excluded": [{**hidden, **marks}, {**put_in, **marks}]}
    assert carried_before_decisions(evidence) == [hidden]

    scan_id = uuid.uuid4()
    stored: Any = SimpleNamespace(
        components=[],
        excluded=evidence["excluded"],
        scan_id=scan_id,
        excluded_scan_id=scan_id,
        scan_created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert source_match._carried(stored, [], [], []) == []
    # In force until then, it is.
    stored.components, stored.excluded = [put_in], []
    [carried] = source_match._carried(stored, [], [], [])
    assert carried["carried"]["why"] == CARRIED_PUT_IN


@pytest.mark.parametrize(
    ("had", "now", "there"),
    [
        ("1", "1", True),
        ("1", "2", False),
        # Nobody can say whether they are the same.
        (None, "2", True),
        ("1", None, True),
    ],
)
def test_it_stays_while_its_files_are_the_same(
    monkeypatch: pytest.MonkeyPatch, had: str | None, now: str | None, there: bool
) -> None:
    review = SimpleNamespace(id=uuid.uuid4(), problem=None)
    rows = [SimpleNamespace(candidates=[{"name_key": "b"}])]
    monkeypatch.setattr(source_match, "digests_of", lambda _rows: {"b": now} if now else {})
    still_there = source_match._still_there(_Session(review, rows), _scan())
    assert still_there(_item("B", OTHER, put_in=["b"], files_sha256=had)) is there
    # Of another name the scan has nothing.
    assert not still_there(_item("C", OTHER, put_in=["c"], files_sha256=had))


@pytest.mark.parametrize(
    "review", [None, SimpleNamespace(id=uuid.uuid4(), problem="unreadable")]
)
def test_it_stays_where_the_review_cannot_be_read(review: Any) -> None:
    still_there = source_match._still_there(_Session(review, []), _scan())
    assert still_there(_item("b", OTHER, put_in=["b"], files_sha256="1"))


def _scan() -> Any:
    return SimpleNamespace(id=uuid.uuid4())


class _Session:
    """Answers the two reads of ``_still_there``."""

    def __init__(self, review: Any, rows: list[Any]) -> None:
        self.review, self.rows = review, rows

    def execute(self, _query: Any) -> Any:
        return SimpleNamespace(one_or_none=lambda: self.review)

    def scalars(self, _query: Any) -> Any:
        return SimpleNamespace(all=lambda: self.rows)
