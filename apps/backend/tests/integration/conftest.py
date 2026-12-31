# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Fixtures every integration test gets."""

from __future__ import annotations

import pytest

from tests._utc_day import wait_out_midnight


@pytest.fixture(autouse=True)
def _stay_in_one_utc_day() -> None:
    """A test that compares days does not run across 00:00 UTC."""
    wait_out_midnight()
