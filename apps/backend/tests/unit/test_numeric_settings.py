# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Numbers that .env now delivers: a typo must not stop mail or sign-in.

These were read with a bare ``int()`` or ``float()``, so ``10s`` raised on the
request that used the value, and an OAuth state lifetime of 0 refused every
sign-in as expired.
"""

from __future__ import annotations

import pytest
from structlog.testing import capture_logs

from core import config

#: accessor: (setting, default, a value below the range, the lowest allowed,
#: a value above it, the highest allowed)
NUMBERS = {
    "smtp_request_timeout_seconds": ("SMTP_TIMEOUT_SECONDS", 10, "0", 1, "9999", 300),
    "oauth_http_timeout_seconds": ("OAUTH_HTTP_TIMEOUT_SECONDS", 10, "0", 1, "9999", 120),
    "notification_http_timeout_seconds": (
        "NOTIFICATION_HTTP_TIMEOUT_SECONDS",
        10,
        "0",
        1,
        "9999",
        120,
    ),
    "websocket_auth_timeout_seconds": ("WEBSOCKET_AUTH_TIMEOUT_SECONDS", 1.0, "0", 0.1, "999", 60),
    "oauth_state_ttl_seconds": ("OAUTH_STATE_TTL_SECONDS", 300, "0", 60, "86400", 3600),
    "jsonb_row_size_limit_bytes": (
        "JSONB_ROW_SIZE_LIMIT_BYTES",
        262144,
        "0",
        1024,
        "999999999",
        209715200,
    ),
    "password_reset_email_cooldown_seconds": (
        "PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS",
        300,
        "-1",
        0,
        "999999",
        86400,
    ),
}


@pytest.mark.parametrize("accessor", sorted(NUMBERS))
def test_a_number_out_of_range_or_mistyped_still_works(
    accessor: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    name, default, below, lowest, above, highest = NUMBERS[accessor]
    read = getattr(config, accessor)

    def answer(value: str) -> tuple[object, list[str]]:
        monkeypatch.setenv(name, value)
        with capture_logs() as logs:
            got = read()
        return got, [e["event"] for e in logs if e.get("env_var") == name]

    for unset in ("", "  "):
        assert answer(unset) == (default, [])
    for typo in ("10s", "ten", "1,000"):
        got, events = answer(typo)
        assert got == default
        assert len(events) == 1 and events[0].endswith("_env_invalid")
    got, events = answer(below)
    assert got == lowest
    assert len(events) == (0 if lowest == 0 else 1)
    got, events = answer(above)
    assert got == highest
    assert len(events) == 1
