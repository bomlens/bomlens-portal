# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The delivery vocabularies the screen translates are the ones the API uses."""

from __future__ import annotations

import json
from pathlib import Path
from typing import get_args

from notifications.outcome import CHANNELS, CODES, KINDS
from schemas.admin_notifications import DeliveryChannel, DeliveryStatus

CONTRACT = json.loads(
    (Path(__file__).resolve().parents[4] / "tests/contracts/notification-delivery.json").read_text()
)


def test_the_contract_is_what_the_backend_uses() -> None:
    assert set(CONTRACT["channels"]) == set(CHANNELS) == set(get_args(DeliveryChannel))
    assert set(CONTRACT["statuses"]) == set(get_args(DeliveryStatus))
    assert set(CONTRACT["codes"]) == set(CODES)
    assert set(CONTRACT["kinds"]) == KINDS
