# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reading stored finding priorities (stage 3, unit 3-07), without a database.

* A service's tier is rebuilt from the stored key and reason codes. For every
  input the model reads, the rebuilt inputs give back the stored tier, key
  and reasons, and under every service context the same tier and reasons as
  the original inputs would (the service tier is the model's, not a copy).
* The priority cursor names its sort and its project; anything else is the
  one 422 body.
* The query and response vocabularies are copies of the stored ones
  (hardening rule 2).
* With ``PRIORITY_STORAGE_ENABLED`` off the new item fields leave the answer.
"""

from __future__ import annotations

import base64
import itertools
import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, get_args

import pytest

from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    PRIORITY_ENVIRONMENT_VALUES,
    PRIORITY_EXPOSURE_VALUES,
    PRIORITY_MODEL_VERSION,
    PRIORITY_REASON_CODES,
    PRIORITY_SEVERITY_ORDER,
    PRIORITY_TIER_VALUES,
)
from schemas.security_finding_read import (
    PRIORITY_ITEM_FIELDS,
    FindingSort,
    PriorityReason,
    PriorityTier,
    SecurityFindingItem,
    ServiceEnvironment,
    ServiceExposure,
)
from schemas.vulnerability_detail import VULNERABILITY_PRIORITY_FIELDS, VulnerabilityListItem
from services import finding_priority_read as read
from services.finding_priority import PriorityInputs, compute_priority
from services.finding_priority_store import encode_priority_key
from services.security_check_project_errors import InvalidCursor

# ---------------------------------------------------------------------------
# Rebuilding the inputs of a stored priority
# ---------------------------------------------------------------------------

#: ``(score, percentile)``: none, above the threshold, at it, below it, zero.
_EPSS = (None, (0.51234, 0.97), (0.2, 0.95), (0.012345, 0.3), (0.0, 0.0))
_TRI = (None, True, False)


def _every_input() -> list[PriorityInputs]:
    out = []
    for check_type, severity, epss, kev, secret, reachable, fix in itertools.product(
        CHECK_TYPE_VALUES, PRIORITY_SEVERITY_ORDER, _EPSS, _TRI, (False, True), _TRI, _TRI
    ):
        score, percentile = epss if epss is not None else (None, None)
        out.append(
            PriorityInputs(
                check_type=check_type,
                severity=severity,
                epss_score=score,
                epss_percentile=percentile,
                kev=kev,
                secret=secret,
                reachable=reachable,
                fix_available=fix,
            )
        )
    return out


def test_the_rebuilt_inputs_give_back_the_stored_value() -> None:
    inputs = _every_input()
    assert len(inputs) == 9720
    for original in inputs:
        stored = compute_priority(original)
        key = encode_priority_key(stored)
        again = compute_priority(read.stored_inputs(original.check_type, key, stored.reasons))
        assert (again.tier, again.reasons, encode_priority_key(again)) == (
            stored.tier,
            stored.reasons,
            key,
        ), original


def test_a_service_tier_is_what_the_model_says_for_that_service() -> None:
    """The rebuilt inputs under a service's exposure and environment give the
    tier and reasons the original inputs give under them, for every value."""
    contexts = list(itertools.product(PRIORITY_EXPOSURE_VALUES, PRIORITY_ENVIRONMENT_VALUES))
    for original in _every_input()[::7]:
        stored = compute_priority(original)
        row = SimpleNamespace(
            check_type=original.check_type,
            priority_key=encode_priority_key(stored),
            priority_reasons=list(stored.reasons),
            priority_model=PRIORITY_MODEL_VERSION,
        )
        for exposure, environment in contexts:
            expected = compute_priority(
                PriorityInputs(
                    **{
                        **original.__dict__,
                        "exposure": exposure,
                        "environment": environment,
                    }
                )
            )
            got = read.for_service(row, exposure=exposure, environment=environment)  # type: ignore[arg-type]
            assert got is not None
            assert (got.tier, got.reasons) == (expected.tier, expected.reasons), (
                original,
                exposure,
                environment,
            )


def test_a_declared_internal_non_production_service_drops_the_context_raise() -> None:
    """Pinned by value, not by the model: a high SAST finding is stored
    ``high`` (base ``medium`` plus the unknown context); for an internal,
    non-production service it is ``medium`` with neither unknown code."""
    stored = compute_priority(PriorityInputs(check_type="sast", severity="high"))
    assert stored.tier == "high"
    row = SimpleNamespace(
        check_type="sast",
        priority_key=encode_priority_key(stored),
        priority_reasons=list(stored.reasons),
        priority_model=PRIORITY_MODEL_VERSION,
    )
    got = read.for_service(row, exposure="internal", environment="non_production")  # type: ignore[arg-type]
    assert got is not None
    assert got.tier == "medium"
    assert got.reasons == ()
    exposed = read.for_service(row, exposure="internet", environment="production")  # type: ignore[arg-type]
    assert exposed is not None
    assert (exposed.tier, exposed.reasons) == ("high", ("internet_exposed", "production"))


def test_a_row_without_a_current_value_has_no_service_tier() -> None:
    stored = compute_priority(PriorityInputs(check_type="sast", severity="high"))
    base = {
        "check_type": "sast",
        "priority_key": encode_priority_key(stored),
        "priority_reasons": list(stored.reasons),
        "priority_model": PRIORITY_MODEL_VERSION,
    }
    for change in ({"priority_key": None}, {"priority_reasons": None}, {"priority_model": "p0"}):
        row = SimpleNamespace(**{**base, **change})
        assert read.for_service(row, exposure="internal", environment="production") is None  # type: ignore[arg-type]


def test_an_unknown_epss_group_in_a_key_is_refused() -> None:
    with pytest.raises(ValueError, match="EPSS group"):
        read.stored_inputs("sca", 3 << 20, ())


# ---------------------------------------------------------------------------
# Cursor
# ---------------------------------------------------------------------------

PROJECT = uuid.UUID("7a0b6f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b")
ROW = SimpleNamespace(
    priority_key=123_456,
    first_seen_at=datetime(2026, 12, 1, 9, 0, 0, 123456, tzinfo=UTC),
    id=uuid.UUID("0f1e2d3c-4b5a-4968-8776-655443322110"),
)


def _raw(parts: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(parts).encode()).decode().rstrip("=")


def test_the_cursor_round_trips() -> None:
    cursor = read.encode_cursor(PROJECT, ROW)  # type: ignore[arg-type]
    assert read.decode_cursor(PROJECT, cursor) == (ROW.priority_key, ROW.first_seen_at, ROW.id)
    unkeyed = SimpleNamespace(priority_key=None, first_seen_at=ROW.first_seen_at, id=ROW.id)
    cursor = read.encode_cursor(PROJECT, unkeyed)  # type: ignore[arg-type]
    assert read.decode_cursor(PROJECT, cursor) == (None, ROW.first_seen_at, ROW.id)


_GOOD = ["priority", str(PROJECT), 5, "2026-12-01T09:00:00+00:00", str(ROW.id)]


@pytest.mark.parametrize(
    "cursor",
    [
        "bm9wZQ",
        "!!!",
        _raw("priority"),
        _raw(_GOOD[:4]),
        _raw([*_GOOD, "x"]),
        _raw(["severity", *_GOOD[1:]]),
        _raw([_GOOD[0], str(uuid.uuid4()), *_GOOD[2:]]),
        _raw([_GOOD[0], "not-a-uuid", *_GOOD[2:]]),
        _raw([_GOOD[0], None, *_GOOD[2:]]),
        _raw([*_GOOD[:2], True, *_GOOD[3:]]),
        _raw([*_GOOD[:2], -1, *_GOOD[3:]]),
        _raw([*_GOOD[:2], 2**63, *_GOOD[3:]]),
        _raw([*_GOOD[:2], "5", *_GOOD[3:]]),
        _raw([*_GOOD[:2], 5.5, *_GOOD[3:]]),
        _raw([*_GOOD[:3], "2026-12-01T09:00:00", _GOOD[4]]),
        _raw([*_GOOD[:3], "yesterday", _GOOD[4]]),
        _raw([*_GOOD[:3], 5, _GOOD[4]]),
        _raw([*_GOOD[:4], "not-a-uuid"]),
        _raw([*_GOOD[:4], 7]),
        _raw([*_GOOD[:3], "0001-01-01T00:00:00+14:00", _GOOD[4]]),
    ],
)
def test_a_cursor_this_list_did_not_give_is_refused(cursor: str) -> None:
    with pytest.raises(InvalidCursor):
        read.decode_cursor(PROJECT, cursor)


def test_the_good_cursor_of_the_table_is_accepted() -> None:
    """The control of the table above: only the change makes each refused."""
    assert read.decode_cursor(PROJECT, _raw(_GOOD))[0] == 5


# ---------------------------------------------------------------------------
# Vocabularies (hardening rule 2)
# ---------------------------------------------------------------------------


def test_the_priority_literals_match_the_stored_vocabularies() -> None:
    assert get_args(PriorityTier) == PRIORITY_TIER_VALUES
    assert get_args(PriorityReason) == PRIORITY_REASON_CODES
    assert get_args(ServiceExposure) == PRIORITY_EXPOSURE_VALUES
    assert get_args(ServiceEnvironment) == PRIORITY_ENVIRONMENT_VALUES
    assert get_args(FindingSort) == ("severity", "last_seen", "first_seen", read.SORT_PRIORITY)


def test_the_switched_field_lists_are_the_models_priority_fields() -> None:
    finding = {
        n for n in SecurityFindingItem.model_fields if n.startswith(("priority_", "service_"))
    }
    assert set(PRIORITY_ITEM_FIELDS) == finding
    vulnerability = {n for n in VulnerabilityListItem.model_fields if n.startswith("priority_")}
    assert set(VULNERABILITY_PRIORITY_FIELDS) == vulnerability


# ---------------------------------------------------------------------------
# The fields leave the answer while the switch is off
# ---------------------------------------------------------------------------


def _finding_item() -> SecurityFindingItem:
    example = SecurityFindingItem.model_config["json_schema_extra"]["examples"][0]  # type: ignore[index]
    return SecurityFindingItem(
        **example,
        priority_tier="high",
        priority_reasons=["exposure_unknown", "environment_unknown"],
        priority_model="p1",
        priority_computed_at=datetime(2026, 12, 19, tzinfo=UTC),
        service_priorities=[],
    )


def test_the_finding_fields_follow_the_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    item = _finding_item()
    monkeypatch.delenv("PRIORITY_STORAGE_ENABLED", raising=False)
    off = json.loads(item.model_dump_json())
    assert not set(PRIORITY_ITEM_FIELDS) & set(off)
    assert set(off) == set(SecurityFindingItem.model_fields) - set(PRIORITY_ITEM_FIELDS)
    assert not set(PRIORITY_ITEM_FIELDS) & set(item.model_dump())
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    on = json.loads(item.model_dump_json())
    assert on["priority_tier"] == "high"
    assert on["service_priorities"] == []
    assert set(on) == set(SecurityFindingItem.model_fields)


def test_the_vulnerability_fields_follow_the_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    item = VulnerabilityListItem(
        id=uuid.uuid4(),
        cve_id="CVE-2099-0001",
        severity="high",
        summary=None,
        status="new",
        affected_component_count=1,
        discovered_at=datetime(2026, 12, 19, tzinfo=UTC),
        first_detected_at=datetime(2026, 12, 19, tzinfo=UTC),
        updated_at=datetime(2026, 12, 19, tzinfo=UTC),
        priority_tier="urgent",
        priority_reasons=["kev"],
        priority_model="p1",
        priority_computed_at=datetime(2026, 12, 19, tzinfo=UTC),
    )
    monkeypatch.delenv("PRIORITY_STORAGE_ENABLED", raising=False)
    off = json.loads(item.model_dump_json())
    assert not set(VULNERABILITY_PRIORITY_FIELDS) & set(off)
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    on = json.loads(item.model_dump_json())
    assert {name: on[name] for name in VULNERABILITY_PRIORITY_FIELDS} == {
        "priority_tier": "urgent",
        "priority_reasons": ["kev"],
        "priority_model": "p1",
        "priority_computed_at": "2026-12-19T00:00:00Z",
    }
