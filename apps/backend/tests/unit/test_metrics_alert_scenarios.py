# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The example alert rules, walked over sample data.

No Prometheus is available to the test run, so this evaluates the small part of
PromQL the rules use: selectors with ``=`` matchers, ``absent``, ``time()``,
``- + *``, comparisons as filters, ``and`` / ``unless`` with ``on()``, and
``for:``. Anything else raises, so a rule cannot pass by being unread. It is no
substitute for ``promtool check rules``.
"""

from __future__ import annotations

import operator
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml

RULES = (
    Path(__file__).resolve().parents[4]
    / "docs-site/static/prometheus/bomlens-portal-alerts.rules.yml"
)

Labels = tuple[tuple[str, str], ...]
Vector = dict[Labels, float]
#: ``{(series, labels): value}`` at one instant.
Samples = Mapping[tuple[str, Labels], float]

_TOKEN = re.compile(
    r"\s*(?:(?P<num>\d+(?:\.\d+)?)|(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<str>\"[^\"]*\")|(?P<op>==|<=|>=|[<>()\-+*{}=,]))"
)


def _tokens(expr: str) -> list[str]:
    out: list[str] = []
    position = 0
    text = expr.strip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if not match:
            raise ValueError(f"cannot read {text[position:]!r}")
        out.append(match.group().strip())
        position = match.end()
    return out


class _Evaluation:
    def __init__(self, expr: str, samples: Samples, now: float) -> None:
        self.tokens = _tokens(expr)
        self.at = 0
        self.samples = samples
        self.now = now

    def peek(self) -> str | None:
        return self.tokens[self.at] if self.at < len(self.tokens) else None

    def take(self, expected: str | None = None) -> str:
        token = self.tokens[self.at]
        if expected is not None and token != expected:
            raise ValueError(f"expected {expected!r}, got {token!r}")
        self.at += 1
        return token

    def run(self) -> Any:
        value = self.sets()
        if self.peek() is not None:
            raise ValueError(f"not understood from {self.tokens[self.at:]}")
        return value

    def on(self) -> list[str]:
        self.take("on")
        self.take("(")
        labels = []
        while self.peek() != ")":
            labels.append(self.take())
            if self.peek() == ",":
                self.take()
        self.take(")")
        return labels

    def sets(self) -> Any:
        left = self.comparison()
        while self.peek() in ("and", "unless"):
            joined = self.take()
            labels = self.on()

            def key(found: Labels, on: list[str] = labels) -> tuple[str, ...]:
                return tuple(dict(found).get(name, "") for name in on)

            right = {key(found) for found in self.comparison()}
            keep = joined == "and"
            left = {f: v for f, v in left.items() if (key(f) in right) is keep}
        return left

    def comparison(self) -> Any:
        left = self.sum()
        if self.peek() in (">", "<", "==", "<=", ">="):
            sign = self.take()
            right = self.sum()
            holds: Callable[[float, float], bool] = {
                ">": float.__gt__,
                "<": float.__lt__,
                "==": float.__eq__,
                "<=": float.__le__,
                ">=": float.__ge__,
            }[sign]
            assert isinstance(left, dict) and not isinstance(right, dict)
            return {f: v for f, v in left.items() if holds(float(v), float(right))}
        return left

    def sum(self) -> Any:
        left = self.product()
        while self.peek() in ("-", "+"):
            apply = operator.add if self.take() == "+" else operator.sub
            left = self.combine(left, self.product(), apply)
        return left

    def product(self) -> Any:
        left = self.factor()
        while self.peek() == "*":
            self.take()
            left = self.combine(left, self.factor(), operator.mul)
        return left

    @staticmethod
    def combine(left: Any, right: Any, op: Callable[[float, float], float]) -> Any:
        if isinstance(left, dict) and isinstance(right, dict):
            return {f: op(v, right[f]) for f, v in left.items() if f in right}
        if isinstance(left, dict):
            return {f: op(v, right) for f, v in left.items()}
        if isinstance(right, dict):
            return {f: op(left, v) for f, v in right.items()}
        return op(left, right)

    def factor(self) -> Any:
        token = self.take()
        if token == "(":
            value = self.sets()
            self.take(")")
            return value
        if token[0].isdigit():
            return float(token)
        if token == "time":
            self.take("(")
            self.take(")")
            return self.now
        if token == "absent":
            self.take("(")
            found = self.sets()
            self.take(")")
            return {} if found else {(): 1.0}
        matchers: dict[str, str] = {}
        if self.peek() == "{":
            self.take()
            while self.peek() != "}":
                name = self.take()
                self.take("=")
                matchers[name] = self.take().strip('"')
                if self.peek() == ",":
                    self.take()
            self.take("}")
        return {
            labels: value
            for (series, labels), value in self.samples.items()
            if series == token and all(dict(labels).get(k) == v for k, v in matchers.items())
        }


def _rules() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    return {r["alert"]: r for group in doc["groups"] for r in group["rules"]}


def _seconds(duration: str) -> int:
    match = re.fullmatch(r"(\d+)([smhd])", duration)
    assert match, duration
    return int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]


Timeline = Callable[[float], Samples]
_STEP = 60
_DAY = 86400.0
_T0 = 1_000 * _DAY


def fires(alert: str, timeline: Timeline, *, until: float) -> bool:
    """Whether the alert ever fires, evaluated every minute from ``_T0``."""
    rule = _rules()[alert]
    hold = _seconds(rule.get("for", "0s"))
    since: float | None = None
    now = _T0
    while now <= _T0 + until:
        if _Evaluation(rule["expr"], timeline(now), now).run():
            since = now if since is None else since
            if now - since >= hold:
                return True
        else:
            since = None
        now += _STEP
    return False


def _s(name: str, value: float, **labels: str) -> tuple[tuple[str, Labels], float]:
    target = {"job": "bomlens-portal", "instance": "a", **labels}
    return (f"bomlens_portal_{name}", tuple(sorted(target.items()))), value


def _data(*samples: tuple[tuple[str, Labels], float]) -> dict[tuple[str, Labels], float]:
    return dict(samples)


def _healthy(now: float, **ages: float) -> dict[tuple[str, Labels], float]:
    """An installation a month old with everything running."""
    age = {"beat": 120, "backup": 6 * 3600, "export": 120, **ages}
    return _data(
        _s("beat_last_published_timestamp_seconds", now - age["beat"]),
        _s("installed_timestamp_seconds", _T0 - 30 * _DAY),
        _s("backup_auto_last_completed_timestamp_seconds", now - age["backup"]),
        _s("audit_export_last_run_timestamp_seconds", now - age["export"]),
        _s("audit_export_last_advanced_timestamp_seconds", now - age["export"]),
        _s("schema_at_head", 1),
        _s("rematch_uploads_without_original", 0),
        _s("gate_verdict_repost_last_run_timestamp_seconds", now - 120),
        _s("metrics_source_up", 1, source="redis"),
        _s("metrics_source_up", 1, source="database"),
        _s("broker_queue_backlog", 0, queue="trustedoss.engine"),
    )


NEW_RULES = (
    "TrustedOSSMetricsSourceUnreadable",
    "TrustedOSSAutoBackupNotSucceeding",
    "TrustedOSSBeatNotPublishing",
    "TrustedOSSBeatNeverPublished",
    "TrustedOSSGateVerdictRepostStalled",
    "TrustedOSSAuditExportNotRunning",
    "TrustedOSSAuditExportStuck",
    "TrustedOSSSchemaBehind",
    "TrustedOSSUploadOriginalLost",
    "TrustedOSSEngineQueueBacklogHigh",
)


@pytest.mark.parametrize("alert", NEW_RULES)
def test_nothing_fires_on_a_healthy_installation(alert: str) -> None:
    assert not fires(alert, _healthy, until=5 * _DAY)


@pytest.mark.parametrize("alert", NEW_RULES)
def test_nothing_fires_when_some_scrapes_are_missed(alert: str) -> None:
    def gappy(now: float) -> Samples:
        return {} if (now // _STEP) % 7 in (0, 1, 2) else _healthy(now)

    assert not fires(alert, gappy, until=5 * _DAY)


def _new_installation(now: float) -> Samples:
    """Nothing switched on, no backup yet, beat up after five minutes."""
    since = now - _T0
    samples = _data(
        _s("installed_timestamp_seconds", _T0),
        _s("schema_at_head", 1),
        _s("rematch_uploads_without_original", 0),
        _s("metrics_source_up", 1, source="redis"),
        _s("metrics_source_up", 1, source="database"),
    )
    if since >= 300:
        samples.update(_data(_s("beat_last_published_timestamp_seconds", now - since % 300)))
    if since >= _DAY:
        samples.update(
            _data(
                _s(
                    "backup_auto_last_completed_timestamp_seconds",
                    _T0 + (since // _DAY) * _DAY,
                )
            )
        )
    return samples


@pytest.mark.parametrize("alert", NEW_RULES)
def test_nothing_fires_on_a_new_installation_with_features_off(alert: str) -> None:
    assert not fires(alert, _new_installation, until=6 * _DAY)


@pytest.mark.parametrize(
    ("alert", "broken", "within"),
    [
        ("TrustedOSSBeatNotPublishing", {"beat": "stopped"}, 30 * 60),
        ("TrustedOSSAuditExportNotRunning", {"export": "stopped"}, 45 * 60),
        ("TrustedOSSAutoBackupNotSucceeding", {"backup": "stopped"}, 4 * _DAY),
    ],
)
def test_a_stopped_job_fires(alert: str, broken: dict[str, str], within: float) -> None:
    def timeline(now: float) -> Samples:
        return _healthy(now, **{name: now - _T0 + 60 for name in broken})

    assert fires(alert, timeline, until=within)


def test_the_backup_rule_fires_on_an_installation_that_never_backed_up() -> None:
    def never(now: float) -> Samples:
        return _data(_s("installed_timestamp_seconds", _T0))

    assert not fires("TrustedOSSAutoBackupNotSucceeding", never, until=2.9 * _DAY)
    assert fires("TrustedOSSAutoBackupNotSucceeding", never, until=3.2 * _DAY)


def test_a_restore_holds_the_backup_rule_for_three_days() -> None:
    def restored(now: float) -> Samples:
        return _data(
            _s("installed_timestamp_seconds", _T0 - 300 * _DAY),
            _s("backup_auto_last_completed_timestamp_seconds", _T0 - 90 * _DAY),
            _s("backup_last_restored_timestamp_seconds", _T0),
        )

    assert not fires("TrustedOSSAutoBackupNotSucceeding", restored, until=2.9 * _DAY)
    assert fires("TrustedOSSAutoBackupNotSucceeding", restored, until=3.2 * _DAY)


def test_one_installation_does_not_cover_for_another() -> None:
    def two(now: float) -> Samples:
        samples = dict(_healthy(now))
        samples.update(_data(_s("installed_timestamp_seconds", _T0 - 30 * _DAY, instance="b")))
        return samples

    assert fires("TrustedOSSAutoBackupNotSucceeding", two, until=2 * 3600)


@pytest.mark.parametrize(
    ("alert", "change"),
    [
        ("TrustedOSSMetricsSourceUnreadable", _s("metrics_source_up", 0, source="redis")),
        ("TrustedOSSSchemaBehind", _s("schema_at_head", 0)),
        ("TrustedOSSUploadOriginalLost", _s("rematch_uploads_without_original", 2)),
        (
            "TrustedOSSGateVerdictRepostStalled",
            _s("gate_verdict_repost_last_run_timestamp_seconds", 0),
        ),
        ("TrustedOSSAuditExportNotRunning", _s("audit_export_last_run_timestamp_seconds", 0)),
        (
            "TrustedOSSEngineQueueBacklogHigh",
            _s("broker_queue_backlog", 11, queue="trustedoss.engine"),
        ),
    ],
)
def test_a_bad_fact_fires(alert: str, change: tuple[tuple[str, Labels], float]) -> None:
    def timeline(now: float) -> Samples:
        return {**_healthy(now), change[0]: change[1]}

    assert fires(alert, timeline, until=2 * 3600)


def test_the_export_position_that_does_not_move_fires_only_with_rows_waiting() -> None:
    def waiting(now: float) -> Samples:
        return {
            **_healthy(now),
            **_data(
                _s("audit_export_last_advanced_timestamp_seconds", _T0 - 3600),
                _s("audit_export_oldest_pending_timestamp_seconds", _T0 - 3600),
            ),
        }

    def idle(now: float) -> Samples:
        return {**_healthy(now), **_data(_s("audit_export_last_advanced_timestamp_seconds", _T0))}

    assert fires("TrustedOSSAuditExportStuck", waiting, until=3600)
    assert not fires("TrustedOSSAuditExportStuck", idle, until=5 * _DAY)


def test_no_beat_record_fires_only_while_redis_answers() -> None:
    def silent(up: int) -> Timeline:
        return lambda now: _data(_s("metrics_source_up", up, source="redis"))

    assert fires("TrustedOSSBeatNeverPublished", silent(1), until=45 * 60)
    assert not fires("TrustedOSSBeatNeverPublished", silent(0), until=5 * _DAY)


def test_the_evaluator_refuses_what_it_does_not_know() -> None:
    with pytest.raises((ValueError, AssertionError)):
        _Evaluation("rate(bomlens_portal_x[5m]) > 1", {}, 0.0).run()
