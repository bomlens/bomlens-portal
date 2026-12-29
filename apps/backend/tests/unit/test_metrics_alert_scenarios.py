# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The example alert rules, walked over sample data, scrape by scrape.

No Prometheus is available to the test run, so this evaluates the part of
PromQL the rules use: selectors with ``=`` matchers, ``absent``,
``time()``, ``- + * /``, comparisons as filters, ``and`` / ``unless`` with
``on()``, ``last_over_time`` / ``avg_over_time`` / ``max_over_time`` /
``absent_over_time``, and ``for:``. Anything else raises, so a rule cannot
pass by being unread. It is no substitute for ``promtool check rules``.

One scrape a minute. A missed scrape returns nothing, which is what an instant
selector sees after a failed scrape, and which resets a ``for:`` count.
"""

from __future__ import annotations

import functools
import operator
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

from services.admin_task_service import _STALE_INTERVALS
from services.build_worker_status import _REPORT_TTL_SECONDS
from services.task_health import _CLOCK_SLACK
from tasks.celery_app import _build_beat_schedule

RULES = (
    Path(__file__).resolve().parents[4]
    / "docs-site/static/prometheus/bomlens-portal-alerts.rules.yml"
)

Labels = tuple[tuple[str, str], ...]
Vector = dict[Labels, float]
#: ``{(series, labels): value}`` of one scrape.
Samples = Mapping[tuple[str, Labels], float]
Timeline = Callable[[float], Samples]
#: The same, grouped by series and computed once per scrape.
Scrapes = Callable[[float], Mapping[str, Vector]]

_STEP = 60
_DAY = 86400.0
_T0 = 1_000 * _DAY

_TOKEN = re.compile(
    r"\s*(?:(?P<num>\d+(?:\.\d+)?)(?![smhd\d])|(?P<dur>\d+[smhd])|(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<str>\"[^\"]*\")|(?P<op>==|<=|>=|[<>()\-+*/{}\[\]=,]))"
)
_OVER_TIME = ("last_over_time", "avg_over_time", "max_over_time", "absent_over_time")


@functools.cache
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


def _seconds(duration: str) -> int:
    match = re.fullmatch(r"(\d+)([smhd])", duration)
    assert match, duration
    return int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]


class _Evaluation:
    def __init__(self, expr: str, timeline: Scrapes, now: float) -> None:
        self.tokens = _tokens(expr)
        self.at = 0
        self.timeline = timeline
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
            holds: Callable[[float, float], bool] = {
                ">": operator.gt,
                "<": operator.lt,
                "==": operator.eq,
                "<=": operator.le,
                ">=": operator.ge,
            }[self.take()]
            right = self.sum()
            assert isinstance(left, dict)
            if isinstance(right, dict):
                return {f: v for f, v in left.items() if f in right and holds(v, right[f])}
            return {f: v for f, v in left.items() if holds(v, right)}
        return left

    def sum(self) -> Any:
        left = self.product()
        while self.peek() in ("-", "+"):
            apply = operator.add if self.take() == "+" else operator.sub
            left = self.combine(left, self.product(), apply)
        return left

    def product(self) -> Any:
        left = self.factor()
        while self.peek() in ("*", "/"):
            apply = operator.mul if self.take() == "*" else operator.truediv
            left = self.combine(left, self.factor(), apply)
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

    def selector(self, series: str) -> Callable[[float], Vector]:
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

        def at(when: float) -> Vector:
            return {
                labels: value
                for labels, value in self.timeline(when).get(series, {}).items()
                if all(dict(labels).get(k) == v for k, v in matchers.items())
            }

        return at

    def over_time(self, function: str) -> Vector:
        self.take("(")
        select = self.selector(self.take())
        self.take("[")
        window = _seconds(self.take())
        self.take("]")
        self.take(")")
        points: dict[Labels, list[float]] = {}
        # (now - window, now], oldest first.
        for back in range(window // _STEP - 1, -1, -1):
            for labels, value in select(self.now - back * _STEP).items():
                points.setdefault(labels, []).append(value)
        if function == "absent_over_time":
            return {} if points else {(): 1.0}
        picks: dict[str, Callable[[list[float]], float]] = {
            "last_over_time": lambda v: v[-1],
            "avg_over_time": lambda v: sum(v) / len(v),
            "max_over_time": lambda v: max(v),
        }
        pick = picks[function]
        return {labels: pick(values) for labels, values in points.items()}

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
        if token in _OVER_TIME:
            return self.over_time(token)
        if token == "absent":
            self.take("(")
            found = self.sets()
            self.take(")")
            return {} if found else {(): 1.0}
        return self.selector(token)(self.now)


@functools.cache
def _rules() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    return {r["alert"]: r for group in doc["groups"] for r in group["rules"]}


ALL_RULES = tuple(_rules())


def _scrapes(timeline: Timeline) -> Scrapes:
    seen: dict[float, dict[str, Vector]] = {}

    def at(when: float) -> Mapping[str, Vector]:
        if when not in seen:
            grouped: dict[str, Vector] = {}
            for (series, labels), value in timeline(when).items():
                grouped.setdefault(series, {})[labels] = value
            seen[when] = grouped
        return seen[when]

    return at


def holds(alert: str, timeline: Timeline, now: float) -> bool:
    return bool(_Evaluation(_rules()[alert]["expr"], _scrapes(timeline), now).run())


def fires(alert: str, timeline: Timeline, *, until: float, since: float = 0) -> bool:
    """Whether the alert fires between ``since`` and ``until`` after ``_T0``."""
    rule = _rules()[alert]
    hold = _seconds(rule.get("for", "0s"))
    scrapes = _scrapes(timeline)
    started: float | None = None
    now = _T0
    while now <= _T0 + until:
        if _Evaluation(rule["expr"], scrapes, now).run():
            started = now if started is None else started
            if now - started >= hold and now - _T0 >= since:
                return True
        else:
            started = None
        now += _STEP
    return False


def _s(name: str, value: float, **labels: str) -> tuple[tuple[str, Labels], float]:
    target = {"job": "bomlens-portal", "instance": "a", **labels}
    return (f"bomlens_portal_{name}", tuple(sorted(target.items()))), value


def _data(*samples: tuple[tuple[str, Labels], float]) -> dict[tuple[str, Labels], float]:
    return dict(samples)


def _without(samples: Samples, *names: str) -> dict[tuple[str, Labels], float]:
    gone = {f"bomlens_portal_{name}" for name in names}
    return {key: value for key, value in samples.items() if key[0] not in gone}


def _healthy(now: float, instance: str = "a") -> dict[tuple[str, Labels], float]:
    """An installation a month old with everything on and running."""

    def s(name: str, value: float, **labels: str) -> tuple[tuple[str, Labels], float]:
        return _s(name, value, instance=instance, **labels)

    return _data(
        s("build_info", 1),
        s("vuln_db_last_update_timestamp_seconds", now - _DAY),
        s("vuln_db_refresh_interval_hours", 168),
        s("task_runs_last_recorded_timestamp_seconds", now - 120),
        s("beat_last_published_timestamp_seconds", now - 120),
        s("beat_started_timestamp_seconds", _T0 - 10 * _DAY),
        s("installed_timestamp_seconds", _T0 - 30 * _DAY),
        s("backup_auto_last_completed_timestamp_seconds", now - 6 * 3600),
        s("audit_export_last_run_timestamp_seconds", now - 120),
        s("audit_export_last_advanced_timestamp_seconds", now - 120),
        s("audit_export_lag_seconds", 30),
        s("schema_at_head", 1),
        s("rematch_uploads_without_original", 0),
        s("gate_verdict_repost_last_run_timestamp_seconds", now - 120),
        s("workspace_disk_used_ratio", 0.5),
        s("metrics_source_up", 1, source="redis"),
        s("metrics_source_up", 1, source="database"),
        s("metrics_source_up", 1, source="disk"),
        s("metrics_optional_read_up", 1, read="rematch"),
        s("sign_in_failures_last_full_hour", 20, outcome="wrong_password"),
        s("sign_in_failures_last_full_hour", 0, outcome="rate_limited"),
        s("broker_queue_backlog", 0, queue="trustedoss.scan"),
        s("broker_queue_backlog", 0, queue="trustedoss.default"),
        s("engine_scans_queued", 0),
        s("engine_queue_non_scan_messages", 1),
        s("engine_scan_started_within_limit", 0),
        s("engine_scan_time_limit_seconds", 3600),
        s("worker_build_answering", 1),
    )


def _with(*changes: tuple[tuple[str, Labels], float]) -> Timeline:
    return lambda now: {**_healthy(now), **dict(changes)}


def _stopped(name: str, age_at_start: float = 0) -> Timeline:
    """One time series that stopped moving ``age_at_start`` before ``_T0``."""
    return _with(_s(name, _T0 - age_at_start))


#: One broken installation per rule, and how soon the alert must fire.
STOPPED: dict[str, tuple[Timeline, float]] = {
    "TrustedOSSMetricsAbsent": (lambda now: {}, 30 * 60),
    "TrustedOSSMetricsSourceMissing": (
        lambda now: _without(_healthy(now), "metrics_source_up"),
        30 * 60,
    ),
    "TrustedOSSMetricsSourceUnreadable": (
        _with(_s("metrics_source_up", 0, source="database")),
        30 * 60,
    ),
    "TrustedOSSMetricsReadFailing": (
        _with(_s("metrics_optional_read_up", 0, read="rematch")),
        60 * 60,
    ),
    "TrustedOSSVulnDbStale": (
        _with(_s("vuln_db_last_update_timestamp_seconds", _T0 - 30 * _DAY)),
        3 * 3600,
    ),
    "TrustedOSSTaskRunRecorderStalled": (
        _stopped("task_runs_last_recorded_timestamp_seconds"),
        3600,
    ),
    "TrustedOSSAutoBackupNotSucceeding": (
        _stopped("backup_auto_last_completed_timestamp_seconds", 4 * _DAY),
        3 * 3600,
    ),
    "TrustedOSSBeatNotPublishing": (
        _stopped("beat_last_published_timestamp_seconds"),
        40 * 60,
    ),
    "TrustedOSSBeatNeverPublished": (
        lambda now: _without(_healthy(now), "beat_last_published_timestamp_seconds"),
        60 * 60,
    ),
    "TrustedOSSGateVerdictRepostStalled": (
        _with(_s("gate_verdict_repost_last_run_timestamp_seconds", 0)),
        60 * 60,
    ),
    "TrustedOSSAuditExportNotRunning": (
        _stopped("audit_export_last_run_timestamp_seconds"),
        60 * 60,
    ),
    "TrustedOSSAuditExportStuck": (
        _with(
            _s("audit_export_last_advanced_timestamp_seconds", _T0 - 3600),
            _s("audit_export_oldest_pending_timestamp_seconds", _T0 - 3600),
        ),
        3600,
    ),
    "TrustedOSSSchemaBehind": (_with(_s("schema_at_head", 0)), 3600),
    "TrustedOSSUploadOriginalLost": (
        _with(_s("rematch_uploads_without_original", 2)),
        3 * 3600,
    ),
    "TrustedOSSWorkspaceDiskCritical": (_with(_s("workspace_disk_used_ratio", 0.96)), 3600),
    "TrustedOSSScanQueueBacklogHigh": (
        _with(_s("broker_queue_backlog", 11, queue="trustedoss.scan")),
        3600,
    ),
    "TrustedOSSDefaultQueueBacklogHigh": (
        _with(_s("broker_queue_backlog", 101, queue="trustedoss.default")),
        3600,
    ),
    "TrustedOSSSignInFailuresHigh": (
        _with(_s("sign_in_failures_last_full_hour", 101, outcome="rate_limited")),
        3600,
    ),
    "TrustedOSSEngineNotReading": (
        _with(_s("engine_queue_non_scan_messages", 15)),
        3600,
    ),
    "TrustedOSSEngineQueueBacklogHigh": (
        _with(_s("engine_scans_queued", 11)),
        3600,
    ),
    "TrustedOSSBuildWorkerNotAnswering": (_with(_s("worker_build_answering", 0)), 30 * 60),
}


def _gappy(timeline: Timeline, every: int = 4) -> Timeline:
    """One scrape in ``every`` is missed."""
    return lambda now: {} if (now // _STEP) % every == 0 else timeline(now)


def test_every_rule_in_the_file_is_walked() -> None:
    assert set(STOPPED) == set(ALL_RULES)


@pytest.mark.parametrize("alert", ALL_RULES)
def test_a_stopped_installation_fires(alert: str) -> None:
    timeline, within = STOPPED[alert]

    assert fires(alert, timeline, until=within)


@pytest.mark.parametrize("alert", ALL_RULES)
def test_it_still_fires_when_scrapes_are_missed(alert: str) -> None:
    timeline, within = STOPPED[alert]

    assert fires(alert, _gappy(timeline), until=within)


@pytest.mark.parametrize("alert", ALL_RULES)
def test_nothing_fires_on_a_healthy_installation_that_misses_scrapes(alert: str) -> None:
    assert not fires(alert, _gappy(_healthy), until=6 * 3600)
    assert not fires(alert, _healthy, until=6 * 3600)


@pytest.mark.parametrize("alert", ALL_RULES)
def test_an_old_value_does_not_outlast_the_recovery(alert: str) -> None:
    broken, within = STOPPED[alert]

    def recovering(now: float) -> Samples:
        return broken(now) if now < _T0 + within else _healthy(now)

    # Half an hour after it is over, the condition no longer holds. The
    # rules that read 30 minutes are the slowest to get there.
    assert not holds(alert, recovering, _T0 + within + 30 * 60)


@pytest.mark.parametrize("alert", ALL_RULES)
def test_a_replaced_instance_does_not_fire_late(alert: str) -> None:
    """A new ``instance`` label leaves the old series behind for a while."""

    def replaced(now: float) -> Samples:
        return _healthy(now, instance="a" if now < _T0 + 3600 else "b")

    assert not fires(alert, replaced, until=4 * 3600)


@pytest.mark.parametrize("alert", ALL_RULES)
def test_a_range_is_at_most_half_the_for(alert: str) -> None:
    rule = _rules()[alert]
    for window in re.findall(r"\[(\w+)\]", rule["expr"]):
        assert 2 * _seconds(window) <= _seconds(rule["for"]), window


@pytest.mark.parametrize("alert", ALL_RULES)
def test_an_instance_replaced_soon_after_it_broke_does_not_fire(alert: str) -> None:
    """Its last values stay in the range for a while; that must not fill ``for:``."""
    broken, _ = STOPPED[alert]

    def replaced(now: float) -> Samples:
        return broken(now) if now < _T0 + 120 else _healthy(now, instance="b")

    assert not fires(alert, replaced, until=4 * 3600)


@pytest.mark.parametrize(
    ("alert", "names"),
    [
        (
            "TrustedOSSAuditExportNotRunning",
            ("audit_export_last_run_timestamp_seconds",),
        ),
        (
            "TrustedOSSGateVerdictRepostStalled",
            ("gate_verdict_repost_last_run_timestamp_seconds",),
        ),
        ("TrustedOSSTaskRunRecorderStalled", ("task_runs_last_recorded_timestamp_seconds",)),
        ("TrustedOSSBuildWorkerNotAnswering", ("worker_build_answering",)),
    ],
)
def test_a_feature_switched_off_does_not_fire_late(alert: str, names: tuple[str, ...]) -> None:
    def off(now: float) -> Samples:
        return _healthy(now) if now < _T0 + 3600 else _without(_healthy(now), *names)

    assert not fires(alert, off, until=4 * 3600)


def _new_installation(now: float) -> Samples:
    """Nothing switched on, no backup yet, beat up after five minutes."""
    since = now - _T0
    samples = _data(
        _s("build_info", 1),
        _s("installed_timestamp_seconds", _T0),
        _s("schema_at_head", 1),
        _s("rematch_uploads_without_original", 0),
        _s("metrics_source_up", 1, source="redis"),
        _s("metrics_source_up", 1, source="database"),
    )
    samples.update(_data(_s("beat_started_timestamp_seconds", _T0)))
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


@pytest.mark.parametrize("alert", ALL_RULES)
def test_nothing_fires_on_a_new_installation_with_features_off(alert: str) -> None:
    days = 5 if alert == "TrustedOSSAutoBackupNotSucceeding" else 0.5
    assert not fires(alert, _new_installation, until=days * _DAY)


# ---------------------------------------------------------------------------
# beat
# ---------------------------------------------------------------------------


def _after_a_long_stop(first_publish: float | None) -> Timeline:
    """Everything was down for hours; beat starts two minutes before ``_T0``
    and first publishes ``first_publish`` seconds after it, or never."""

    def timeline(now: float) -> Samples:
        started = _T0 - 120
        published = _T0 - 3 * 3600
        if first_publish is not None and now >= started + first_publish:
            published = now - (now - started) % 300
        return {
            **_healthy(now),
            **_data(
                _s("beat_started_timestamp_seconds", started),
                _s("beat_last_published_timestamp_seconds", published),
            ),
        }

    return timeline


def test_a_restart_after_a_long_stop_does_not_report_beat() -> None:
    assert not fires("TrustedOSSBeatNotPublishing", _after_a_long_stop(300), until=3600)
    assert not fires("TrustedOSSBeatNotPublishing", _gappy(_after_a_long_stop(300)), until=3600)


def test_a_beat_that_starts_and_publishes_nothing_is_reported() -> None:
    assert fires("TrustedOSSBeatNotPublishing", _after_a_long_stop(None), until=20 * 60)


def test_the_beat_rule_uses_the_screens_limits() -> None:
    """``started`` for one interval and a minute, ``stale`` after three."""
    expr = _rules()["TrustedOSSBeatNotPublishing"]["expr"]
    shortest = 300

    assert f"<= {shortest + int(_CLOCK_SLACK.total_seconds())})" in expr
    assert f"> {shortest * _STALE_INTERVALS})" in expr


def test_a_blip_of_beat_or_schema_is_not_reported() -> None:
    def blip(*changes: tuple[tuple[str, Labels], float]) -> Timeline:
        return lambda now: (
            {**_healthy(now), **dict(changes)} if _T0 + 600 <= now < _T0 + 720 else _healthy(now)
        )

    assert not fires(
        "TrustedOSSBeatNotPublishing",
        blip(_s("beat_last_published_timestamp_seconds", _T0 - 3600)),
        until=3600,
    )
    assert not fires("TrustedOSSSchemaBehind", blip(_s("schema_at_head", 0)), until=3600)


def test_no_beat_record_fires_only_after_half_an_hour_and_only_with_redis() -> None:
    def silent(up: int) -> Timeline:
        return lambda now: _data(_s("metrics_source_up", up, source="redis"))

    assert not fires("TrustedOSSBeatNeverPublished", silent(1), until=29 * 60)
    assert fires("TrustedOSSBeatNeverPublished", silent(1), until=45 * 60)
    assert not fires("TrustedOSSBeatNeverPublished", silent(0), until=6 * 3600)


# ---------------------------------------------------------------------------
# backup, export, disk, sources
# ---------------------------------------------------------------------------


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


@pytest.mark.parametrize(
    ("alert", "broken_b"),
    [
        # What would excuse instance b if the match ignored which one it is.
        ("TrustedOSSAutoBackupNotSucceeding", ("backup_auto_last_completed_timestamp_seconds",)),
        ("TrustedOSSMetricsSourceMissing", ("metrics_source_up",)),
    ],
)
def test_one_installation_does_not_cover_for_another(
    alert: str, broken_b: tuple[str, ...]
) -> None:
    def two(now: float) -> Samples:
        return {**_healthy(now), **_without(_healthy(now, instance="b"), *broken_b)}

    assert fires(alert, two, until=2 * 3600)


def test_one_installations_restore_does_not_cover_for_another() -> None:
    def two(now: float) -> Samples:
        return {
            **_healthy(now),
            **_data(_s("backup_last_restored_timestamp_seconds", _T0)),
            **_without(
                _healthy(now, instance="b"), "backup_auto_last_completed_timestamp_seconds"
            ),
        }

    assert fires("TrustedOSSAutoBackupNotSucceeding", two, until=2 * 3600)


def test_one_installations_beat_start_does_not_cover_for_another() -> None:
    def two(now: float) -> Samples:
        b = _healthy(now, instance="b")
        b.update(
            _data(_s("beat_last_published_timestamp_seconds", _T0 - 3600, instance="b"))
        )
        a = _healthy(now)
        a.update(_data(_s("beat_started_timestamp_seconds", now)))
        return {**a, **b}

    assert fires("TrustedOSSBeatNotPublishing", two, until=3600)


def test_one_installations_stuck_export_needs_its_own_position() -> None:
    def two(now: float) -> Samples:
        # a: rows wait, position moving. b: nothing waits, position old.
        return {
            **_healthy(now),
            **_data(_s("audit_export_oldest_pending_timestamp_seconds", _T0 - 7200)),
            **_healthy(now, instance="b"),
            **_data(
                _s("audit_export_last_advanced_timestamp_seconds", _T0 - 7200, instance="b")
            ),
        }

    assert not fires("TrustedOSSAuditExportStuck", two, until=3600)


def _export(*, age: float, advanced: float, lag: float = 30) -> Timeline:
    return lambda now: {
        **_healthy(now),
        **_data(
            _s("audit_export_oldest_pending_timestamp_seconds", now - age),
            _s("audit_export_last_advanced_timestamp_seconds", now - advanced),
            _s("audit_export_lag_seconds", lag),
        ),
    }


def test_the_export_position_fires_only_for_rows_that_have_waited_past_the_lag() -> None:
    alert = "TrustedOSSAuditExportStuck"

    # Rows just written, and a position that has not moved in a quiet hour.
    assert not fires(alert, _export(age=60, advanced=3600), until=3600)
    # The longest lag the setting allows: rows held back for an hour are normal.
    assert not fires(alert, _export(age=4000, advanced=4000, lag=3600), until=3600)
    assert fires(alert, _export(age=6000, advanced=4000, lag=3600), until=3600)


def test_the_disk_rule_starts_above_the_hard_limit() -> None:
    alert = "TrustedOSSWorkspaceDiskCritical"

    assert not fires(alert, _with(_s("workspace_disk_used_ratio", 0.95)), until=3600)
    assert fires(alert, _with(_s("workspace_disk_used_ratio", 0.951)), until=3600)


def test_one_failed_scrape_of_a_source_is_not_reported() -> None:
    def once(now: float) -> Samples:
        down = now == _T0 + 600
        return {**_healthy(now), **_data(_s("metrics_source_up", 0 if down else 1, source="disk"))}

    assert not fires("TrustedOSSMetricsSourceUnreadable", once, until=3600)


@pytest.mark.parametrize(
    ("alert", "series", "labels"),
    [
        ("TrustedOSSMetricsSourceUnreadable", "metrics_source_up", {"source": "disk"}),
        ("TrustedOSSMetricsReadFailing", "metrics_optional_read_up", {"read": "rematch"}),
    ],
)
def test_a_read_that_fails_more_often_than_not_is_reported(
    alert: str, series: str, labels: dict[str, str]
) -> None:
    def flapping(now: float) -> Samples:
        up = 1 if (now // _STEP) % 4 == 0 else 0
        return {**_healthy(now), **_data(_s(series, up, **labels))}

    assert fires(alert, flapping, until=2 * 3600)


_UP_RULES = [
    # The alert, its series, and how many minutes of failure it may ignore.
    ("TrustedOSSMetricsSourceUnreadable", "metrics_source_up", {"source": "database"}, 5),
    ("TrustedOSSMetricsReadFailing", "metrics_optional_read_up", {"read": "rematch"}, 20),
]


@pytest.mark.parametrize(("alert", "series", "labels", "minutes"), _UP_RULES)
@pytest.mark.parametrize("replaced", [False, True])
def test_a_failure_that_has_ended_does_not_fire_late(
    alert: str, series: str, labels: dict[str, str], minutes: int, replaced: bool
) -> None:
    """A slow start, or an instance that was replaced while it was failing."""
    for length in (1, minutes // 2, minutes):

        def ended(now: float, length: int = length) -> Samples:
            if now < _T0 + length * 60:
                return {**_healthy(now), **_data(_s(series, 0, **labels))}
            return _healthy(now, instance="b" if replaced else "a")

        assert not fires(alert, ended, until=3 * 3600), length


def test_an_engine_that_stopped_does_not_hide_behind_another() -> None:
    def two(now: float) -> Samples:
        return {
            **_healthy(now),
            **_healthy(now, instance="b"),
            **_data(
                _s("engine_queue_non_scan_messages", 40),
                _s("engine_scan_started_within_limit", 1, instance="b"),
            ),
        }

    assert fires("TrustedOSSEngineNotReading", two, until=3600)


def test_an_engine_that_reads_again_clears_within_minutes() -> None:
    def back(now: float) -> Samples:
        waiting = 40 if now < _T0 + 3600 else 0
        return {**_healthy(now), **_data(_s("engine_queue_non_scan_messages", waiting))}

    assert fires("TrustedOSSEngineNotReading", back, until=3600)
    assert not fires("TrustedOSSEngineNotReading", back, since=3600 + 5 * 60, until=3 * 3600)


def test_a_busy_engine_is_a_backlog_and_not_a_stopped_worker() -> None:
    """Clean-ups wait behind scans; one that started lately shows the worker reads."""
    busy = _with(
        _s("engine_scans_queued", 40),
        _s("engine_queue_non_scan_messages", 60),
        _s("engine_scan_started_within_limit", 1),
    )

    assert fires("TrustedOSSEngineQueueBacklogHigh", busy, until=3600)
    assert not fires("TrustedOSSEngineNotReading", busy, until=3600)


def test_the_engine_rule_counts_clean_ups_as_the_health_page_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``limit / period`` clean-ups fit in the longest a scan may run, plus two."""
    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    period = next(
        entry["schedule"]
        for entry in _build_beat_schedule().values()
        if entry["task"] == "trustedoss.bomlens_engine_reaper"
    )
    expr = _rules()["TrustedOSSEngineNotReading"]["expr"]

    assert f"/ {int(cast(Any, period).run_every.total_seconds())} + 2)" in expr
    assert not fires(
        "TrustedOSSEngineNotReading",
        _with(_s("engine_queue_non_scan_messages", 14)),
        until=3600,
    )


def test_a_restart_of_the_build_worker_is_not_reported() -> None:
    def restarted(now: float) -> Samples:
        gone = _T0 + 600 <= now < _T0 + 600 + 4 * 60
        return _with(_s("worker_build_answering", 0 if gone else 1))(now)

    assert not fires("TrustedOSSBuildWorkerNotAnswering", restarted, until=3 * 3600)


@pytest.mark.parametrize("reports", [1, 2, 3, 4, 5])
def test_a_build_worker_that_stops_shortly_before_the_scan_worker_is_not_reported(
    reports: int,
) -> None:
    """The last report is published until it expires, then the series is gone."""
    begun = _T0 + 600
    expires = begun + (reports - 1) * 60 + _REPORT_TTL_SECONDS

    def stopping(now: float) -> Samples:
        if now < begun:
            return _healthy(now)
        samples = _with(_s("worker_build_answering", 0))(now)
        return samples if now < expires else _without(samples, "worker_build_answering")

    assert not fires("TrustedOSSBuildWorkerNotAnswering", stopping, until=2 * 3600)


def test_the_evaluator_refuses_what_it_does_not_know() -> None:
    with pytest.raises((ValueError, AssertionError)):
        _Evaluation("rate(bomlens_portal_x[5m]) > 1", _scrapes(lambda now: {}), 0.0).run()
