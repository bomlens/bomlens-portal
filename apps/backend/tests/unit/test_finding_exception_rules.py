# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Pure rules of finding exceptions (stage 2a, unit 2a-11).

What a path pattern covers, when an exception may end, which exception a
finding records when several cover it, and what a covered finding reads as.
The SQL reading of the same rules is held to these in
``tests/integration/test_finding_exceptions_api.py``.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import get_args

import pytest

from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    EXCEPTION_DECISION_KIND_VALUES,
    EXCEPTION_EFFECTIVE_STATUS,
    EXCEPTION_SCOPE_PRIORITY,
    EXCEPTION_SCOPE_VALUES,
    EXCEPTION_STATUS_VALUES,
    EXCEPTION_WIDE_SCOPES,
    FINDING_STATUS_VALUES,
)
from schemas.finding_exception import (
    ExceptionDecisionKind,
    ExceptionScope,
    ExceptionStatus,
    ProjectExceptionScope,
)
from services.finding_exception_rules import (
    WILDCARD_MAX,
    Candidate,
    ExpiryOutOfRange,
    PathPatternInvalid,
    check_expiry,
    choose,
    effective_status,
    glob_to_regex,
    normalize_path_pattern,
    path_matches,
    sql_regex,
)
from services.security_finding_transition import GATE_FORBIDDEN_TARGETS

#: (pattern, location, covered). The integration test runs the same table
#: through PostgreSQL's ``~``.
PATH_CASES: list[tuple[str, str, bool]] = [
    ("tests/**", "tests/a.py", True),
    ("tests/**", "tests/unit/deep/a.py", True),
    ("tests/**", "src/tests/a.py", False),
    ("tests/*", "tests/unit/a.py", False),
    ("tests/*", "tests/a.py", True),
    ("**/test_*.py", "test_a.py", True),
    ("**/test_*.py", "pkg/sub/test_a.py", True),
    ("**/test_*.py", "pkg/sub/a_test.py", False),
    ("src/**/gen/*.go", "src/gen/x.go", True),
    ("src/**/gen/*.go", "src/a/b/gen/x.go", True),
    ("src/**/gen/*.go", "src/a/b/gen/sub/x.go", False),
    ("a?c.txt", "abc.txt", True),
    ("a?c.txt", "a/c.txt", False),
    ("a?c.txt", "abbc.txt", False),
    ("file.txt", "fileXtxt", False),
    ("file.txt", "file.txt", True),
    ("v1+(x)[y]{z}|$^.js", "v1+(x)[y]{z}|$^.js", True),
    ("v1+(x)[y]{z}|$^.js", "v11(x)y{z}.js", False),
    ("back\\slash", "back\\slash", True),
    ("docs/README.md", "docs/README.mdx", False),
    ("docs/README.md", "xdocs/README.md", False),
    ("vendor**", "vendor/x/y.c", True),
    ("vendor**", "vendored.c", True),
    ("경로/*.py", "경로/a.py", True),
    # A newline in a location: ``.`` matches it in both engines (N2).
    ("vendor**", "vendor/a\nb.c", True),
    ("src/**", "src/a\n/b.py", True),
    ("src/*", "src/a\nb", True),
]


@pytest.mark.parametrize(("pattern", "location", "covered"), PATH_CASES)
def test_a_path_pattern_covers_what_its_glob_says(
    pattern: str, location: str, covered: bool
) -> None:
    assert path_matches(pattern, location) is covered


def test_a_finding_without_a_location_is_never_covered_by_a_pattern() -> None:
    assert path_matches("**/*.py", None) is False


def test_the_sql_expression_is_the_python_one_anchored() -> None:
    assert sql_regex("a/*.py") == f"^(?:{glob_to_regex('a/*.py')})$"
    assert glob_to_regex("a/*.py") == "a/[^/]*\\.py"


@pytest.mark.parametrize(
    "raw", ["", "   ", "**", "*/**", "?", "/", "**/*", "**/test_*.py", "src*/x", "/abs/x", "?rc/x"]
)
def test_an_empty_or_unanchored_pattern_is_refused(raw: str) -> None:
    with pytest.raises(PathPatternInvalid) as caught:
        normalize_path_pattern(raw)
    assert caught.value.reason in {"path_pattern_empty", "path_pattern_too_wide"}


def test_at_most_sixteen_wildcards() -> None:
    sixteen = "src/" + "/".join(["*"] * 16)
    assert normalize_path_pattern(sixteen) == sixteen
    with pytest.raises(PathPatternInvalid) as caught:
        normalize_path_pattern(sixteen + "?")
    assert caught.value.reason == "path_pattern_too_complex"
    assert WILDCARD_MAX == 16


def test_a_control_character_or_an_overlong_pattern_is_refused() -> None:
    with pytest.raises(PathPatternInvalid) as caught:
        normalize_path_pattern("src/\nx")
    assert caught.value.reason == "path_pattern_invalid"
    with pytest.raises(PathPatternInvalid) as caught:
        normalize_path_pattern("a" * 1025)
    assert caught.value.reason == "path_pattern_too_long"
    assert normalize_path_pattern("  " + "a" * 1024 + " ") == "a" * 1024


def test_a_pattern_is_stored_without_surrounding_space() -> None:
    assert normalize_path_pattern("  tests/**  ") == "tests/**"


TODAY = date(2026, 12, 14)


@pytest.mark.parametrize(
    ("offset", "reason"),
    [(0, "expiry_not_after_today"), (-1, "expiry_not_after_today"), (91, "expiry_beyond_cap")],
)
def test_an_expiry_outside_tomorrow_to_the_cap_is_refused(offset: int, reason: str) -> None:
    with pytest.raises(ExpiryOutOfRange) as caught:
        check_expiry(TODAY + timedelta(days=offset), today=TODAY, cap_days=90)
    assert caught.value.reason == reason
    assert caught.value.latest_allowed == TODAY + timedelta(days=90)


@pytest.mark.parametrize("offset", [1, 45, 90])
def test_tomorrow_up_to_the_cap_is_accepted(offset: int) -> None:
    check_expiry(TODAY + timedelta(days=offset), today=TODAY, cap_days=90)


def _candidate(scope: str, *, days: int = 30, **fields: object) -> Candidate:
    return Candidate(
        id=uuid.uuid4(),
        scope_kind=scope,
        security_finding_id=fields.get("security_finding_id"),  # type: ignore[arg-type]
        rule_id=fields.get("rule_id"),  # type: ignore[arg-type]
        path_pattern=fields.get("path_pattern"),  # type: ignore[arg-type]
        expires_on=TODAY + timedelta(days=days),
    )


def test_the_narrowest_scope_wins_whatever_the_order() -> None:
    finding_id = uuid.uuid4()
    own = _candidate("finding", days=5, security_finding_id=finding_id)
    rule = _candidate("project_rule", days=90, rule_id="r")
    path = _candidate("path_pattern", days=90, path_pattern="src/**")
    group = _candidate("group_rule", days=90, rule_id="r")
    every = [group, path, rule, own]
    kwargs = {"finding_id": finding_id, "rule_id": "r", "location_uri": "src/a.py"}
    assert choose(every, **kwargs) == own.id
    assert choose([group, path, rule], **kwargs) == rule.id
    assert choose([group, path], **kwargs) == path.id
    assert choose([group], **kwargs) == group.id
    assert (
        choose(
            [group, path, rule, own], finding_id=uuid.uuid4(), rule_id="x", location_uri="lib/a.py"
        )
        is None
    )


def test_between_two_of_one_scope_the_longer_lasting_wins() -> None:
    short = _candidate("project_rule", days=5, rule_id="r")
    long = _candidate("project_rule", days=60, rule_id="r")
    assert choose([short, long], finding_id=uuid.uuid4(), rule_id="r", location_uri=None) == long.id


def test_a_path_pattern_with_a_rule_covers_that_rule_only() -> None:
    narrowed = _candidate("path_pattern", path_pattern="src/**", rule_id="r")
    assert choose([narrowed], finding_id=uuid.uuid4(), rule_id="r", location_uri="src/a") == (
        narrowed.id
    )
    assert choose([narrowed], finding_id=uuid.uuid4(), rule_id="s", location_uri="src/a") is None


@pytest.mark.parametrize("status", FINDING_STATUS_VALUES)
def test_an_exception_shows_only_on_open_findings(status: str) -> None:
    expected = EXCEPTION_EFFECTIVE_STATUS if status in AUTO_RESOLVABLE_STATUSES else status
    assert effective_status(status, excepted=True) == expected
    assert effective_status(status, excepted=False) == status


def test_a_finding_outside_the_workflow_stays_outside_it() -> None:
    assert effective_status(None, excepted=True) is None


def test_only_an_exception_produces_the_effective_status_on_every_gate() -> None:
    """N5, R11: nobody sets on a security finding what an exception shows."""
    assert set(GATE_FORBIDDEN_TARGETS) == set(CHECK_TYPE_VALUES)
    for gate in CHECK_TYPE_VALUES:
        assert EXCEPTION_EFFECTIVE_STATUS in GATE_FORBIDDEN_TARGETS[gate], gate
    assert EXCEPTION_EFFECTIVE_STATUS in FINDING_STATUS_VALUES


def test_the_scope_priority_orders_every_scope_once() -> None:
    assert sorted(EXCEPTION_SCOPE_PRIORITY) == sorted(EXCEPTION_SCOPE_VALUES)
    assert len(set(EXCEPTION_SCOPE_PRIORITY)) == len(EXCEPTION_SCOPE_PRIORITY)
    assert EXCEPTION_SCOPE_PRIORITY[0] == "finding"
    assert set(EXCEPTION_WIDE_SCOPES) == set(EXCEPTION_SCOPE_VALUES) - {"finding"}


def test_the_schema_literals_are_the_stored_vocabularies() -> None:
    assert set(get_args(ExceptionScope)) == set(EXCEPTION_SCOPE_VALUES)
    assert set(get_args(ProjectExceptionScope)) == set(EXCEPTION_SCOPE_VALUES) - {"group_rule"}
    assert set(get_args(ExceptionStatus)) == set(EXCEPTION_STATUS_VALUES)
    assert set(get_args(ExceptionDecisionKind)) == set(EXCEPTION_DECISION_KIND_VALUES)


def test_the_cap_setting_defaults_and_clamps(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.config import security_finding_exception_max_days

    monkeypatch.delenv("SECURITY_FINDING_EXCEPTION_MAX_DAYS", raising=False)
    assert security_finding_exception_max_days() == 180
    for raw, expected in (("30", 30), ("0", 1), ("-5", 1), ("5000", 1095), ("x", 180), ("", 180)):
        monkeypatch.setenv("SECURITY_FINDING_EXCEPTION_MAX_DAYS", raw)
        assert security_finding_exception_max_days() == expected, raw


@pytest.mark.parametrize("sqlstate", ["55P03", "40P01"])
def test_a_lock_timeout_and_a_deadlock_both_answer_busy(sqlstate: str) -> None:
    """S2: both SQLSTATEs map to 503 in the exceptions and the approval paths."""
    from types import SimpleNamespace

    from services import finding_approval_service, finding_exception_service

    exc = SimpleNamespace(orig=SimpleNamespace(sqlstate=sqlstate))
    assert finding_exception_service._is_lock_timeout(exc)  # type: ignore[arg-type]
    assert finding_approval_service._is_lock_timeout(exc)  # type: ignore[arg-type]
    other = SimpleNamespace(orig=SimpleNamespace(sqlstate="23505"))
    assert not finding_exception_service._is_lock_timeout(other)  # type: ignore[arg-type]
