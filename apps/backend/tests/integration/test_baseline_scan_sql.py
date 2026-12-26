# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The baseline scan rule in SQL answers as the Python rule does (unit 2b-10a).

``services.baseline_scan.is_baseline_scan`` decides which scans speak for a
project's default branch one scan at a time; ``baseline_scan_condition`` is
the same rule for a statement over many scans (the cutover, and the
``scan_pinned`` read of a person's ``fixed``). Two copies of one rule are a
shared vocabulary (hardening rule 2), so every case below is evaluated by
both, on PostgreSQL, and the answers must be equal. The cases cover every
branch of the Python rule: the source type, the fallback, an absent or null
ref, ``refs/heads/``, a tag, another ``refs/`` path, a bare name, slashes and
whitespace around it, a ref the retention key could not read, and a project
default branch that is blank or padded.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import String, cast, literal, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from services.baseline_scan import baseline_scan_condition, is_baseline_scan

pytestmark = pytest.mark.integration

# (kind, metadata, Scan.ref, Project.default_branch)
Case = tuple[str, dict[str, Any], str | None, str | None]

CASES: list[Case] = [
    # The screen's "scan the default branch": nothing requested.
    ("source", {}, None, None),
    ("source", {}, "main", None),
    ("source", {"ref": None}, None, None),
    ("source", {"ref": None}, "main", None),
    # Fetched from git, or not.
    ("source", {"source_type": "git"}, None, None),
    ("source", {"source_type": " GIT "}, None, None),
    ("source", {"source_type": "zip"}, None, None),
    ("source", {"source_type": None}, None, None),
    ("source", {"source_type": 1}, None, None),
    ("sbom", {"source_type": "zip"}, None, None),
    ("container", {"source_type": "zip"}, None, None),
    # The fetch fell back to another ref.
    ("source", {"ref_fallback": "master"}, None, None),
    ("source", {"ref_fallback": None}, None, None),
    ("container", {"ref_fallback": "x"}, None, None),
    # A branch on the main line, in its forms.
    ("source", {"ref": "main"}, "main", None),
    ("source", {"ref": "refs/heads/main"}, "main", None),
    ("source", {"ref": "  refs/heads/main  "}, "main", None),
    ("source", {"ref": "refs/heads//main/"}, "main", None),
    ("source", {"ref": "/main/"}, "main", None),
    ("source", {"ref": "main"}, None, None),
    ("source", {"ref": "main"}, "master", None),
    ("sbom", {"ref": "main"}, "main", None),
    ("container", {"ref": "refs/heads/main"}, "main", None),
    # The project names its main line.
    ("source", {"ref": "master"}, "master", "master"),
    ("source", {"ref": "master"}, "master", " master "),
    ("source", {"ref": "main"}, "main", "master"),
    ("source", {"ref": "main"}, "main", ""),
    ("source", {"ref": "main"}, "main", "   "),
    ("source", {"ref": "release/1.0"}, "release/1.0", "release/1.0"),
    # Not a branch on the main line.
    ("source", {"ref": "refs/tags/main"}, "main", None),
    ("source", {"ref": "refs/pull/7/head"}, "main", None),
    ("source", {"ref": "refs/merge-requests/3/head"}, "main", None),
    ("source", {"ref": "refs/tags/v1"}, "refs/tags/v1", "refs/tags/v1"),
    ("source", {"ref": "refs/heads/"}, None, None),
    ("source", {"ref": "/"}, None, None),
    ("source", {"ref": ""}, None, None),
    ("source", {"ref": "feature"}, "feature", None),
    ("source", {"ref": "fix#1"}, None, None),
    ("source", {"ref": 7}, "main", None),
    ("source", {"ref": ["main"]}, "main", None),
    ("source", {"ref": {"name": "main"}}, "main", None),
    ("source", {"ref": True}, "main", None),
    # Only ASCII whitespace is trimmed, in both forms: a no-break space
    # (U+00A0) or an em space (U+2003) is part of the value.
    ("source", {"ref": "\u00a0main"}, "main", None),
    ("source", {"ref": "main\u2003"}, "main", None),
    ("source", {"ref": "\tmain\n"}, "main", None),
    ("source", {"ref": "master"}, "master", "\u00a0master"),
    ("source", {"ref": "master"}, "master", "master\u2003"),
    ("source", {"source_type": "\u00a0git"}, None, None),
    ("source", {"source_type": "git\u2003"}, None, None),
    # Other keys do not matter.
    ("source", {"release": "1.0", "seeded": True}, None, None),
    ("sbom", {"release": "1.0", "ref": "main"}, "main", None),
]


#: (requested_sha, scanned_sha, ref_tip_sha): not pinned, pinned to the tip, to
#: an older commit, and with a commit the worker did not record.
A, B = "a" * 40, "b" * 40
Pins = tuple[str | None, str | None, str | None]
UNPINNED: Pins = (None, None, None)
PINS: list[Pins] = [
    (requested, scanned, tip)
    for requested in (None, A)
    for scanned in (None, A)
    for tip in (None, A, B)
]


def _python_answer(case: Case, pins: Pins = UNPINNED) -> bool:
    kind, metadata, scan_ref, default_branch = case
    return is_baseline_scan(
        kind=kind,
        metadata=metadata,
        scan_ref=scan_ref,
        default_branch=default_branch,
        requested_sha=pins[0],
        scanned_sha=pins[1],
        ref_tip_sha=pins[2],
    )


def _sql_answer(session: Session, case: Case, pins: Pins = UNPINNED) -> bool:
    kind, metadata, scan_ref, default_branch = case
    requested, scanned, tip = (cast(literal(pin), String) for pin in pins)
    condition = baseline_scan_condition(
        kind=literal(kind, String),
        metadata=cast(literal(json.dumps(metadata)), JSONB),
        scan_ref=cast(literal(scan_ref), String),
        default_branch=cast(literal(default_branch), String),
        pins=SimpleNamespace(requested_sha=requested, scanned_sha=scanned, ref_tip_sha=tip),
    )
    answer = session.execute(select(condition)).scalar_one()
    assert answer is not None, f"the SQL rule returned NULL for {case}"
    return bool(answer)


@pytest.mark.parametrize("case", CASES, ids=[repr(c) for c in CASES])
def test_the_sql_rule_answers_as_the_python_rule(sync_session: Session, case: Case) -> None:
    assert _sql_answer(sync_session, case) is _python_answer(case), case


@pytest.mark.parametrize("pins", PINS, ids=[repr([p and p[0] for p in pins]) for pins in PINS])
def test_both_rules_read_a_pin_alike(sync_session: Session, pins: Pins) -> None:
    cases: list[Case] = [
        ("source", {"ref": "main"}, "main", None),
        ("source", {}, None, None),
        ("source", {"ref": "feature"}, "feature", None),
    ]
    for case in cases:
        expected = _python_answer(case, pins)
        assert _sql_answer(sync_session, case, pins) is expected, (case, pins)
        assert expected is (case[2] != "feature" and (pins[0] is None or pins == (A, A, A)))


def test_both_answers_occur() -> None:
    """A case list on which the rule always said the same thing would hold
    any SQL equal to it."""
    answers = {_python_answer(case) for case in CASES}
    assert answers == {True, False}
