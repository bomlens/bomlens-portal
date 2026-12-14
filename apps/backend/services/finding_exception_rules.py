# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a finding exception covers and when it may end, as pure rules.

Stage 2a, unit 2a-11. No database, no clock, no configuration: callers pass
the day and the cap, so the same rule answers in the API, the ingest and the
expiry sweep.

Path patterns. A ``path_pattern`` exception covers the findings whose
``location_uri`` matches a glob: ``*`` is any run of characters within one
path segment, ``?`` one character within a segment, ``**`` any run of
characters across segments, and ``**/`` also matches no directory at all
(``src/**/test_*.py`` covers ``src/test_a.py``). Everything else matches
itself. The whole location has to match. The glob becomes one regular
expression that PostgreSQL's ``~`` and Python's :func:`re.fullmatch` read the
same way (``.`` matches a newline in both); ``tests/integration/test_finding_exceptions_api.py``
holds the two together over a table of cases. A pattern starts with a literal
segment and holds at most 16 wildcard characters.

Expiry (D2-5). An exception ends on its ``expires_on`` (it still applies that
day, UTC) and has to be asked for with a date after the day it is asked for
and no later than the organization's cap (``SECURITY_FINDING_EXCEPTION_MAX_DAYS``).
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import date, timedelta

from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    EXCEPTION_EFFECTIVE_STATUS,
    EXCEPTION_SCOPE_PRIORITY,
)

#: ``finding_exceptions.path_pattern`` is ``varchar(1024)``.
PATH_PATTERN_MAX = 1024

#: Characters with a meaning in either regular expression dialect. Each is
#: escaped with a backslash, which both dialects read as the character itself.
_REGEX_SPECIAL = frozenset("\\.^$+(){}[]|")

#: Wildcard characters of a pattern.
_WILDCARDS = frozenset("*?")

#: Most wildcard characters one pattern may hold. Bounds the backtracking a
#: crafted pattern could cost PostgreSQL's and Python's regex engines.
WILDCARD_MAX = 16


class PathPatternInvalid(ValueError):
    """The pattern is empty, too long, has control characters, or covers every path."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class ExpiryOutOfRange(ValueError):
    """``expires_on`` is not after the request day, or later than the cap allows."""

    def __init__(self, message: str, *, reason: str, latest_allowed: date) -> None:
        super().__init__(message)
        self.reason = reason
        self.latest_allowed = latest_allowed


def normalize_path_pattern(raw: str) -> str:
    """The pattern as stored, or :class:`PathPatternInvalid`.

    Surrounding white space is dropped. The first path segment has to be a
    name without wildcards (``tests/**``, not ``**/tests`` or ``*``), so a
    pattern never covers every path of the project; that would be a project
    rule without a rule, which no scope offers. At most :data:`WILDCARD_MAX`
    wildcard characters, which also bounds regex backtracking.
    """
    pattern = raw.strip()
    if not pattern:
        raise PathPatternInvalid("the path pattern is empty", reason="path_pattern_empty")
    if len(pattern) > PATH_PATTERN_MAX:
        raise PathPatternInvalid(
            f"the path pattern is longer than {PATH_PATTERN_MAX} characters",
            reason="path_pattern_too_long",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in pattern):
        raise PathPatternInvalid(
            "the path pattern contains a control character", reason="path_pattern_invalid"
        )
    first = pattern.split("/", 1)[0]
    if not first or set(first) & _WILDCARDS:
        raise PathPatternInvalid(
            "the path pattern has to start with a directory or file name without "
            "wildcards, such as tests/** or src/gen/*.go",
            reason="path_pattern_too_wide",
        )
    if sum(pattern.count(ch) for ch in _WILDCARDS) > WILDCARD_MAX:
        raise PathPatternInvalid(
            f"the path pattern has more than {WILDCARD_MAX} wildcard characters",
            reason="path_pattern_too_complex",
        )
    return pattern


def glob_to_regex(pattern: str) -> str:
    """The body of a regular expression for ``pattern``, without anchors.

    Anchor it for a whole-string match: ``^(?:body)$`` in PostgreSQL,
    :func:`re.fullmatch` in Python.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch in _REGEX_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def sql_regex(pattern: str) -> str:
    """The anchored expression PostgreSQL's ``~`` compares ``location_uri`` with."""
    return f"^(?:{glob_to_regex(pattern)})$"


def path_matches(pattern: str, location_uri: str | None) -> bool:
    """Python's reading of the same pattern. A finding without a location never matches."""
    if location_uri is None:
        return False
    # DOTALL: PostgreSQL's ``~`` lets ``.`` match a newline, so Python does too.
    return re.fullmatch(glob_to_regex(pattern), location_uri, flags=re.DOTALL) is not None


def latest_expiry(today: date, cap_days: int) -> date:
    return today + timedelta(days=cap_days)


def check_expiry(expires_on: date, *, today: date, cap_days: int) -> None:
    """Raise :class:`ExpiryOutOfRange` unless ``today < expires_on <= today + cap``."""
    latest = latest_expiry(today, cap_days)
    if expires_on <= today:
        raise ExpiryOutOfRange(
            "an exception has to end after the day it is asked for",
            reason="expiry_not_after_today",
            latest_allowed=latest,
        )
    if expires_on > latest:
        raise ExpiryOutOfRange(
            f"an exception may last at most {cap_days} days",
            reason="expiry_beyond_cap",
            latest_allowed=latest,
        )


def effective_status(status: str | None, *, excepted: bool) -> str | None:
    """What a finding reads as (N5, R11).

    An approved exception does not overwrite the stored status, so expiry or
    revocation leaves the status a person or a run gave it. While it applies,
    an open finding reads as :data:`EXCEPTION_EFFECTIVE_STATUS`. A finding a
    person closed or a run resolved keeps that answer, and a finding outside
    the workflow (status null) stays outside it.
    """
    if excepted and status in AUTO_RESOLVABLE_STATUSES:
        return EXCEPTION_EFFECTIVE_STATUS
    return status


@dataclass(frozen=True)
class Candidate:
    """An approved exception that may cover findings of one ``(project, gate)``."""

    id: uuid.UUID
    scope_kind: str
    security_finding_id: uuid.UUID | None
    rule_id: str | None
    path_pattern: str | None
    expires_on: date


def precedence(candidate: Candidate) -> tuple[int, int, str]:
    """Sort key: the narrowest scope first, then the one that lasts longest.

    The id breaks the last tie so the choice never depends on row order.
    """
    return (
        EXCEPTION_SCOPE_PRIORITY.index(candidate.scope_kind),
        -candidate.expires_on.toordinal(),
        str(candidate.id),
    )


def covers(
    candidate: Candidate,
    *,
    finding_id: uuid.UUID,
    rule_id: str,
    location_uri: str | None,
) -> bool:
    """Python's reading of whether ``candidate`` covers one finding of its pair.

    The SQL the materialization runs says the same (one test holds them
    together); this one is for tests and for reasoning about a single row.
    """
    if candidate.scope_kind == "finding":
        return candidate.security_finding_id == finding_id
    if candidate.scope_kind in ("project_rule", "group_rule"):
        return candidate.rule_id == rule_id
    assert candidate.path_pattern is not None
    if candidate.rule_id is not None and candidate.rule_id != rule_id:
        return False
    return path_matches(candidate.path_pattern, location_uri)


def choose(
    candidates: list[Candidate],
    *,
    finding_id: uuid.UUID,
    rule_id: str,
    location_uri: str | None,
) -> uuid.UUID | None:
    """The exception a finding records, or None."""
    for candidate in sorted(candidates, key=precedence):
        if covers(candidate, finding_id=finding_id, rule_id=rule_id, location_uri=location_uri):
            return candidate.id
    return None


__all__ = [
    "PATH_PATTERN_MAX",
    "WILDCARD_MAX",
    "Candidate",
    "ExpiryOutOfRange",
    "PathPatternInvalid",
    "check_expiry",
    "choose",
    "covers",
    "effective_status",
    "glob_to_regex",
    "latest_expiry",
    "normalize_path_pattern",
    "path_matches",
    "precedence",
    "sql_regex",
]
