# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Pairs the cutover beat keeps rolling back for time (stage 2b-12 review).

A pair ``(project, package gate)`` whose cutover runs past its budget
(:data:`services.sca_verdict_cutover.PAIR_SECONDS`) is rolled back as
``time_budget`` and left for the next pass. A large pair can run past it
every time, and stays on the snapshot rows for good while each pass reports
it as merely skipped. This module counts, per pair, the passes in a row that
ended so: the cutover beat (:mod:`tasks.sca_verdict_cutover`) records each
pass, and once a pair reaches :data:`STREAK_LIMIT` the run is logged at ERROR
and recorded as failed, so an operator moves that pair with the script
(``python -m scripts.sca_verdict_cutover --project ...``), which has no
budget unless asked.

Kept in Redis, as the consistency check's result is: a counter of attempts,
not a record anything else depends on. Lost, it starts again from zero and
the alarm comes a few passes later. The admin status and the
``bomlens_portal_sca_verdict_time_budget_pairs`` metric read it.

What moves a streak: ``time_budget`` adds one; a pass that cut the pair over,
found it already cut over or skipped it for another reason ends it. A busy or
failed attempt, or a pass that ran out of its own budget before the pair,
leaves it as it was: neither says whether the pair fits its budget.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any, Final

import redis as _redis
import structlog

from core.config import redis_url

log = structlog.get_logger("services.sca_verdict_cutover_budget")

#: Passes in a row that ended in ``time_budget`` before a pair is reported.
#: Four quarter-hourly passes are an hour: a pair that ran out of time once
#: or twice may have met a slow database or a busy pair; one that runs out
#: every pass for an hour will not fit, and a person has to move it.
STREAK_LIMIT: Final = 4
REDIS_KEY: Final = "bomlens:sca_verdict_cutover:time_budget_streaks"
#: Refreshed at every pass that writes; a beat turned off leaves nothing
#: behind for longer than a week.
REDIS_TTL_SECONDS: Final = 7 * 24 * 3600
#: How long a Redis call may wait (as the consistency check's).
REDIS_SOCKET_TIMEOUT_SECONDS: Final = 1.0

PairKey = tuple[uuid.UUID, str]


def _client() -> Any:
    return _redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
    )


def _field(pair: PairKey) -> str:
    return f"{pair[0]}:{pair[1]}"


def _pair(field: str) -> PairKey | None:
    project, _, gate = field.partition(":")
    try:
        return uuid.UUID(project), gate
    except ValueError:
        return None


def record_pass(outcomes: Iterable[Any]) -> dict[PairKey, int]:
    """Count one pass's outcomes (:class:`services.sca_verdict_cutover.
    PairCutover`); the streak of every pair that ran out of time in it."""
    ran_out: list[PairKey] = []
    ended: list[PairKey] = []
    for outcome in outcomes:
        pair = (outcome.project_id, outcome.check_type)
        if outcome.outcome == "skipped" and outcome.reason == "time_budget":
            ran_out.append(pair)
        elif outcome.outcome in ("cut_over", "finalized", "already", "skipped"):
            ended.append(pair)
    if not ran_out and not ended:
        return {}
    client = _client()
    try:
        pipe = client.pipeline()
        for pair in ended:
            pipe.hdel(REDIS_KEY, _field(pair))
        for pair in ran_out:
            pipe.hincrby(REDIS_KEY, _field(pair), 1)
        pipe.expire(REDIS_KEY, REDIS_TTL_SECONDS)
        results = pipe.execute()
    finally:
        client.close()
    counts = results[len(ended) : len(ended) + len(ran_out)]
    return {pair: int(count) for pair, count in zip(ran_out, counts, strict=True)}


def load_streaks() -> dict[PairKey, int] | None:
    """Every pair with a streak, None when Redis cannot be read (logged)."""
    try:
        return read_streaks()
    except Exception as exc:  # noqa: BLE001 - the readers show "unknown"
        log.warning("sca_verdict_cutover_budget.unavailable", error=str(exc)[:200])
        return None


def read_streaks() -> dict[PairKey, int]:
    """Every pair with a streak. Raises when Redis cannot be read."""
    client = _client()
    try:
        raw = client.hgetall(REDIS_KEY)
    finally:
        client.close()
    streaks: dict[PairKey, int] = {}
    for field, value in (raw or {}).items():
        pair = _pair(str(field))
        try:
            count = int(value)
        except (TypeError, ValueError):
            continue
        if pair is not None and count > 0:
            streaks[pair] = count
    return streaks


__all__ = [
    "REDIS_KEY",
    "REDIS_TTL_SECONDS",
    "STREAK_LIMIT",
    "load_streaks",
    "read_streaks",
    "record_pass",
]
