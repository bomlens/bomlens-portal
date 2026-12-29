# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the scan workers last saw of ``worker-build``, kept in Redis.

``worker-build`` shares a network with the scan workers only, so the admin
health page reads their report instead of asking it.
"""

from __future__ import annotations

from dataclasses import dataclass

import redis

from core.config import redis_url

_KEY = "bomlens:worker_build:answering"

#: How often a scan worker reports, and how long a report counts.
REPORT_SECONDS = 60
_REPORT_TTL_SECONDS = 5 * REPORT_SECONDS
_REDIS_TIMEOUT_SECONDS = 1.0


@dataclass(frozen=True)
class Report:
    #: How many worker-build containers answered.
    answering: int


def _client() -> redis.Redis:
    # The health page and the reporting thread must not wait on a silent Redis.
    return redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=_REDIS_TIMEOUT_SECONDS,
        socket_connect_timeout=_REDIS_TIMEOUT_SECONDS,
    )


def record(answering: int) -> None:
    client = _client()
    try:
        client.set(_KEY, answering, ex=_REPORT_TTL_SECONDS)
    finally:
        client.close()  # type: ignore[no-untyped-call]


def last_report() -> Report | None:
    """The last report, None when no scan worker made one lately. Raises when
    Redis cannot be read."""
    client = _client()
    try:
        value = client.get(_KEY)
    finally:
        client.close()  # type: ignore[no-untyped-call]
    return None if value is None else Report(answering=int(str(value)))
