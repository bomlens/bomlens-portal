# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The frontend's copy of the ``risk_v2`` vocabularies vs the backend's.

``apps/frontend/src/features/risk/riskVocabulary.ts`` lists the axes, states
and reasons the screens have words for; a value added on one side only would
show as a missing translation.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import get_args

import pytest

from schemas.risk import RiskAxisName, RiskAxisReason, RiskAxisState
from services.risk_score import RISK_AXIS_VALUES, RISK_REASON_VALUES

_TS = (
    Path(__file__).resolve().parents[3]
    / "frontend"
    / "src"
    / "features"
    / "risk"
    / "riskVocabulary.ts"
)


def _values(name: str) -> tuple[str, ...]:
    found = re.search(rf"export const {name} = \[(.*?)\] as const", _TS.read_text(), re.S)
    assert found, name
    return tuple(re.findall(r'"([^"]+)"', found.group(1)))


@pytest.mark.parametrize(
    ("name", "backend"),
    [
        ("RISK_AXES", RISK_AXIS_VALUES),
        ("RISK_STATES", get_args(RiskAxisState)),
        ("RISK_REASONS", RISK_REASON_VALUES),
    ],
)
def test_frontend_lists_the_backend_values(name: str, backend: tuple[str, ...]) -> None:
    assert _values(name) == tuple(backend)


@pytest.mark.parametrize(
    ("name", "literal"),
    [("RISK_AXES", RiskAxisName), ("RISK_REASONS", RiskAxisReason)],
)
def test_frontend_lists_the_schema_values(name: str, literal: object) -> None:
    assert _values(name) == get_args(literal)
