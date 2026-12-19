# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The v2 axis bands and the vocabularies of ``risk_v2`` (stage 3, unit 3-08)."""

from __future__ import annotations

from typing import get_args

import pytest

from core.config import risk_v2_enabled
from models.security_check_vocab import CHECK_TYPE_VALUES
from schemas.risk import RiskAxisName, RiskAxisReason, RiskAxisState
from services import risk_score
from services.coverage_service import APPLICABILITY_STATES

GATES = tuple(risk_score.AXIS_BY_CHECK_TYPE)

# (open findings per severity, score): each side of each band edge.
BANDS = [
    ({}, 0.0),
    ({"info": 9}, 0.0),
    # Unknown is not zero: it weighs as medium, between high and medium.
    ({"unknown": 1}, 29.8),
    ({"unknown": 1, "medium": 1}, 33.0),
    ({"unknown": 9, "low": 9}, 41.6),
    ({"unknown": 10_000, "high": 1}, 54.8),
    ({"low": 1}, 5.6),
    ({"low": 10_000}, 24.0),
    ({"medium": 1}, 29.8),
    ({"medium": 10_000, "low": 5}, 49.0),
    ({"high": 1}, 54.8),
    ({"high": 10_000, "medium": 5}, 74.0),
    ({"critical": 1}, 80.0),
    ({"critical": 1, "high": 9}, 80.0),
    ({"critical": 10_000}, 100.0),
]


@pytest.mark.parametrize("gate", [g for g in GATES if g != "secret_detection"])
@pytest.mark.parametrize(("counts", "expected"), BANDS)
def test_every_gate_uses_the_same_bands(
    gate: str, counts: dict[str, int], expected: float
) -> None:
    assert risk_score.gate_axis_score(gate, counts) == expected


@pytest.mark.parametrize(
    ("counts", "expected"),
    [
        ({}, 0.0),
        ({"info": 0}, 0.0),
        ({"info": 1}, 50.0),
        ({"unknown": 1}, 50.0),
        ({"unknown": 10_000, "info": 1}, 50.0),
        ({"low": 1}, 50.0),
        ({"medium": 10_000}, 50.0),
        ({"high": 1}, 54.8),
        ({"critical": 1}, 80.0),
    ],
)
def test_an_open_secret_never_drops_below_the_high_band(
    counts: dict[str, int], expected: float
) -> None:
    assert risk_score.gate_axis_score("secret_detection", counts) == expected


def test_every_gate_has_one_axis() -> None:
    assert set(risk_score.AXIS_BY_CHECK_TYPE) == set(CHECK_TYPE_VALUES)
    assert len(set(risk_score.AXIS_BY_CHECK_TYPE.values())) == len(CHECK_TYPE_VALUES)
    assert risk_score.RISK_AXIS_VALUES[-1] == risk_score.LICENSE_AXIS


def test_the_schema_vocabularies_mirror_the_service_ones() -> None:
    assert get_args(RiskAxisName) == risk_score.RISK_AXIS_VALUES
    assert set(get_args(RiskAxisState)) == set(APPLICABILITY_STATES) - {
        risk_score.NOT_APPLICABLE_STATE
    }
    assert set(risk_score.UNKNOWN_STATES) <= set(get_args(RiskAxisState))
    assert get_args(RiskAxisReason) == risk_score.RISK_REASON_VALUES
    assert set(risk_score.UNKNOWN_STATES) <= set(risk_score.RISK_REASON_VALUES)


@pytest.mark.parametrize(
    ("state", "score", "reason"),
    [
        ("never", None, "never"),
        ("failed", None, "failed"),
        ("covered", None, "not_judged"),
        ("stale", None, "not_judged"),
        ("covered", 0.0, None),
        ("stale", 54.8, None),
    ],
)
def test_an_axis_without_a_score_says_why(
    state: str, score: float | None, reason: str | None
) -> None:
    assert risk_score.axis_reason(state, score) == reason


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, False), ("", False), ("false", False), ("ture", False), ("true", True), ("ON", True)],
)
def test_the_switch_is_off_unless_clearly_on(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, expected: bool
) -> None:
    if raw is None:
        monkeypatch.delenv("RISK_V2_ENABLED", raising=False)
    else:
        monkeypatch.setenv("RISK_V2_ENABLED", raw)
    assert risk_v2_enabled() is expected


@pytest.mark.parametrize("enabled", [False, True])
def test_the_api_document_follows_the_switch(
    monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    from main import app

    monkeypatch.setenv("RISK_V2_ENABLED", "true" if enabled else "false")
    schemas = app.openapi()["components"]["schemas"]
    for model in ("ProjectOverviewResponse", "ProjectGovernance"):
        assert ("risk_v2" in schemas[model]["properties"]) is enabled, model
        assert "risk_score" in schemas[model]["properties"]
    assert ("RiskV2" in schemas) is enabled
    assert ("RiskAxis" in schemas) is enabled
    for model in ("ReleaseSnapshot", "ProjectDiff"):
        assert "risk_model" in schemas[model]["properties"]
