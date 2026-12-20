# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reading stored finding priorities (stage 3, unit 3-07, D3-1, D3-5).

The findings list sorts by the stored ``priority_key`` (unit 3-06) with a
keyset cursor on ``(priority_key, first_seen_at, id)``, filters by tier and
by reason code, and shows each finding's tier for the services its project
belongs to. Nothing here runs while ``PRIORITY_STORAGE_ENABLED`` is off: the
route refuses ``sort=priority`` as it refuses an unknown value, ignores the
filters as it ignores an unknown parameter, and leaves the fields out
(``api.v1.security_findings``).

Order
-----
Ascending ``priority_key`` (most urgent first, layout in
:func:`services.finding_priority_store.encode_priority_key`), then
``first_seen_at`` (oldest first), then ``id``. A finding with no stored
priority (not computed yet: the setting was just turned on, or the finding
arrived after the last computation and its trigger has not finished) comes
after every finding that has one, by ``first_seen_at`` and then ``id``. That
fixes the order of every row, so a page never repeats or skips a finding
while no computation runs. A computation between two pages can move a
finding across the cursor: it may then show on both pages or on neither
(revision 1 of the stage 3 plan, D3-1). The documentation says so.

The page is one statement. Its inner part is two branches, each with its own
order and limit: the findings with a stored key, which can walk the partial
index ``ix_security_findings_open_priority`` when the filters keep only open
statuses, and the findings without one. The outer part orders the two and
cuts the page.

Service tiers
-------------
A finding row holds the tier computed without a service (exposure and
environment ``unknown``, revision 1). A service's tier is computed when it
is read: the inputs are rebuilt from the stored key and reason codes
(:func:`stored_inputs`), the service's exposure and environment replace the
unknowns, and :func:`services.finding_priority.compute_priority` runs again.
Only the services :func:`services.service_catalog.visible_services_of_project`
returns are named, so a service the caller cannot see adds nothing.

What a caller must not do: read the tier on the build gate path (revision 1,
D4-2). This module is a read for people.
"""

from __future__ import annotations

import base64
import binascii
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import BigInteger, DateTime, and_, false, literal, tuple_
from sqlalchemy.sql.elements import ColumnElement

from models import SecurityFinding
from models.security_finding_vocab import PRIORITY_SEVERITY_ORDER
from services.finding_priority import (
    EPSS_GROUP_AT_OR_ABOVE_THRESHOLD,
    EPSS_GROUP_BELOW_THRESHOLD,
    EPSS_GROUP_MISSING,
    PriorityInputs,
    PriorityResult,
    compute_priority,
)
from services.finding_priority_store import current_priority_model, decode_priority_key
from services.security_check_project_errors import InvalidCursor

F = SecurityFinding

SORT_PRIORITY = "priority"

#: ``priority_key`` is a non-negative BIGINT.
_KEY_MAX = 2**63 - 1

#: EPSS scores are kept in millionths in the key
#: (:data:`services.finding_priority._EPSS_SCALE`).
_EPSS_SCALE = 1_000_000


# ---------------------------------------------------------------------------
# Cursor
# ---------------------------------------------------------------------------


def encode_cursor(project_id: uuid.UUID, row: SecurityFinding) -> str:
    """The cursor after *row*. It names the project, so a cursor of another
    project's list is refused rather than read as a position in this one."""
    raw = json.dumps(
        [
            SORT_PRIORITY,
            str(project_id),
            row.priority_key,
            row.first_seen_at.isoformat(),
            str(row.id),
        ]
    ).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(project_id: uuid.UUID, cursor: str) -> tuple[int | None, datetime, uuid.UUID]:
    """``(priority_key, first_seen_at, id)`` of a cursor :func:`encode_cursor`
    gave for *project_id*. Anything else, a cursor of another sort or of
    another project included, is :class:`InvalidCursor` (422, one body)."""
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        parts = json.loads(raw)
        if not isinstance(parts, list) or len(parts) != 5 or parts[0] != SORT_PRIORITY:
            raise InvalidCursor()
        _sort, project, key, moment, finding_id = parts
        if not isinstance(project, str) or uuid.UUID(project) != project_id:
            raise InvalidCursor()
        if key is not None and (
            not isinstance(key, int) or isinstance(key, bool) or not 0 <= key <= _KEY_MAX
        ):
            raise InvalidCursor()
        if not isinstance(moment, str) or not isinstance(finding_id, str):
            raise InvalidCursor()
        seen = datetime.fromisoformat(moment)
        if seen.tzinfo is None:
            raise InvalidCursor()
        # The driver converts to UTC; a time at the edge of the range overflows there.
        return key, seen.astimezone(UTC), uuid.UUID(finding_id)
    except (binascii.Error, ValueError, OverflowError, RecursionError, TypeError):
        raise InvalidCursor() from None


def keyset_conditions(
    cursor: tuple[int | None, datetime, uuid.UUID] | None,
) -> tuple[ColumnElement[bool], ColumnElement[bool]]:
    """The conditions of the two branches after *cursor*: the findings with a
    stored key, and those without. With no cursor both are true."""
    has_key = F.priority_key.is_not(None)
    no_key = F.priority_key.is_(None)
    if cursor is None:
        return has_key, no_key
    key, seen, finding_id = cursor
    moment = literal(seen, DateTime(timezone=True))
    ident = literal(finding_id)
    if key is None:
        # Past every finding with a key: only the rest of the unkeyed ones.
        return false(), and_(no_key, tuple_(F.first_seen_at, F.id) > tuple_(moment, ident))
    keyed = and_(
        has_key,
        tuple_(F.priority_key, F.first_seen_at, F.id)
        > tuple_(literal(key, BigInteger), moment, ident),
    )
    return keyed, no_key


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------


def filter_conditions(tiers: Sequence[str], reasons: Sequence[str]) -> list[ColumnElement[bool]]:
    """``priority_tier`` is one of *tiers*; ``priority_reasons`` holds any of
    *reasons*. A finding with no stored priority matches neither."""
    where: list[ColumnElement[bool]] = []
    if tiers:
        where.append(F.priority_tier.in_(list(tiers)))
    if reasons:
        where.append(F.priority_reasons.overlap(list(reasons)))
    return where


# ---------------------------------------------------------------------------
# Service tiers
# ---------------------------------------------------------------------------


def stored_inputs(check_type: str, priority_key: int, reasons: Sequence[str]) -> PriorityInputs:
    """The inputs of a stored priority, rebuilt from its key and reason
    codes, with exposure and environment ``unknown`` as they were stored.

    The key holds KEV, the severity, the EPSS group and the EPSS score; the
    reason codes hold whether KEV, EPSS, reachability and a fix were known,
    the secret flag and (model p2) ``deployed_production``. An EPSS
    percentile is not stored: the group says which side of the threshold it
    was on, and that is all the model reads of it. :func:`compute_priority`
    of the result gives back the stored tier, key and reasons
    (``tests/unit/test_finding_priority_read.py``).
    """
    _tier, kev_bit, severity, group, negative_score = decode_priority_key(priority_key)
    if group not in (
        EPSS_GROUP_AT_OR_ABOVE_THRESHOLD,
        EPSS_GROUP_MISSING,
        EPSS_GROUP_BELOW_THRESHOLD,
    ):
        raise ValueError(f"unknown EPSS group {group}")
    codes = set(reasons)
    if group == EPSS_GROUP_MISSING:
        score: float | None = None
        percentile: float | None = None
    else:
        score = -negative_score / _EPSS_SCALE
        percentile = 1.0 if group == EPSS_GROUP_AT_OR_ABOVE_THRESHOLD else 0.0
    if kev_bit == 0:
        kev: bool | None = True
    else:
        kev = None if "kev_unknown" in codes else False
    if "reachable" in codes:
        reachable: bool | None = True
    elif "unreachable" in codes:
        reachable = False
    else:
        reachable = None
    if "fix_available" in codes:
        fix: bool | None = True
    else:
        fix = None if "fix_unknown" in codes else False
    return PriorityInputs(
        check_type=check_type,
        severity=PRIORITY_SEVERITY_ORDER[severity],
        epss_score=score,
        epss_percentile=percentile,
        kev=kev,
        secret="secret" in codes,
        reachable=reachable,
        fix_available=fix,
        deployed_production="deployed_production" in codes,
    )


def for_service(row: SecurityFinding, *, exposure: str, environment: str) -> PriorityResult | None:
    """The priority of *row* for a service that declares *exposure* and
    *environment*, or None when the row has no stored priority of the
    current model (:func:`services.finding_priority_store.current_priority_model`:
    a value of the other model is not rebuilt with the rules in force)."""
    model = current_priority_model()
    if row.priority_key is None or row.priority_reasons is None or row.priority_model != model:
        return None
    base = stored_inputs(row.check_type, row.priority_key, row.priority_reasons)
    return compute_priority(
        PriorityInputs(
            check_type=base.check_type,
            severity=base.severity,
            epss_score=base.epss_score,
            epss_percentile=base.epss_percentile,
            kev=base.kev,
            secret=base.secret,
            reachable=base.reachable,
            fix_available=base.fix_available,
            deployed_production=base.deployed_production,
            exposure=exposure,
            environment=environment,
        ),
        model=model,
    )


def item_fields(row: SecurityFinding, services: Sequence[Any]) -> dict[str, Any]:
    """The priority fields of one list or detail item. *services* are the
    caller's visible services of the project, by name."""
    service_priorities: list[dict[str, Any]] | None = None
    if row.priority_key is not None and row.priority_model == current_priority_model():
        service_priorities = []
        for service in services:
            result = for_service(row, exposure=service.exposure, environment=service.environment)
            if result is None:  # pragma: no cover - guarded just above
                continue
            service_priorities.append(
                {
                    "service_id": service.id,
                    "service_name": service.name,
                    "exposure": service.exposure,
                    "environment": service.environment,
                    "priority_tier": result.tier,
                    "priority_reasons": list(result.reasons),
                }
            )
    return {
        "priority_tier": row.priority_tier,
        "priority_reasons": (
            list(row.priority_reasons) if row.priority_reasons is not None else None
        ),
        "priority_model": row.priority_model,
        "priority_computed_at": row.priority_computed_at,
        "service_priorities": service_priorities,
    }


__all__ = [
    "SORT_PRIORITY",
    "decode_cursor",
    "encode_cursor",
    "filter_conditions",
    "for_service",
    "item_fields",
    "keyset_conditions",
    "stored_inputs",
]
