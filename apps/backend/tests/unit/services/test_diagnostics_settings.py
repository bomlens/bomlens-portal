# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the diagnostics file says about settings.

An accessor that cannot use a value returns the default, so a mistyped engine
reads as "in-process, nobody changed it". The file has to say ``invalid``, for
that setting alone, and must not show what was typed: a password lands in the
wrong variable easily, and one of digits passes for a number.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from services import diagnostics_service as service
from services import diagnostics_settings as settings

REPO_ROOT = Path(__file__).resolve().parents[5]

WORD = "Zq7vXw2kTn9rLp4s"
DIGITS = "918273645546372819"

_ALL = (*settings.CHOICES, *settings.NUMBERS, *settings.SWITCHES, *settings.RATES)


@pytest.fixture(autouse=True)
def _nothing_set(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*_ALL, *settings.PRESENCE, "RATELIMIT_DISABLED"):
        monkeypatch.delenv(name, raising=False)


def _states() -> dict[str, tuple[str, Any]]:
    """``{setting: (state, everything else shown)}``, as the file has it."""
    read = service._settings()
    return {
        row.name: (row.state, row.model_dump(exclude={"name", "state"}))
        for rows in (read.choices, read.numbers, read.switches, read.rate_limits)
        for row in rows  # type: ignore[attr-defined]
    }


def test_nothing_set_reads_as_default_but_for_what_is_not_used() -> None:
    states = _states()
    assert {name for name, (state, _) in states.items() if state == "overridden"} == {
        # For the engine, and no scan is set to use it.
        "SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT",
        # For the waiting time, which needs QUEUE_BACKLOG_METRICS_ENABLED.
        "SCAN_QUEUE_SLOT_COUNT",
    }
    assert {state for state, _ in states.values()} == {"default", "overridden"}


def test_the_listed_defaults_are_what_applies() -> None:
    for name, choice in settings.CHOICES.items():
        assert choice.effective() == choice.default, name
        assert choice.default in choice.values
    for name, number in settings.NUMBERS.items():
        assert number.effective() == number.default, name
        assert number.low <= number.default <= number.high
        # A secret of eight digits or more never fits a range.
        assert number.high < 10**7
    for name, switch in settings.SWITCHES.items():
        assert switch.effective() is switch.default, name


#: Listed, and not in the compose file: an operator adds these to the backend.
_ADDED_BY_AN_OPERATOR = {"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE"}


def test_the_backend_container_gets_every_listed_setting() -> None:
    """The file is made there. A setting only a worker gets would read as its
    default, or as not configured, whatever the worker has."""
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    given = set(compose["services"]["backend"]["environment"])
    assert {*_ALL, *settings.PRESENCE} - given == _ADDED_BY_AN_OPERATOR


def test_a_name_is_listed_once() -> None:
    names = [*_ALL, *settings.PRESENCE]
    assert len(names) == len(set(names))


@pytest.mark.parametrize("name", _ALL)
def test_a_word_in_one_setting_makes_only_that_one_invalid(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    before = _states()
    monkeypatch.setenv(name, WORD)
    after = _states()
    assert after.pop(name)[0] == "invalid"
    before.pop(name)
    assert after == before
    assert WORD.lower() not in service._settings().model_dump_json().lower()


@pytest.mark.parametrize("name", _ALL)
def test_a_secret_of_digits_is_not_shown(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(name, DIGITS)
    state, shown = _states()[name]
    assert state == ("out_of_range" if name in settings.NUMBERS else "invalid")
    if name in settings.NUMBERS:
        assert shown == {"value": None}
    assert DIGITS[:8] not in service._settings().model_dump_json()


@pytest.mark.parametrize(
    ("name", "raw", "expected"),
    [
        ("SCAN_ENGINE", "BomLens", ("set", "bomlens")),
        ("SCAN_ENGINE", "bomlnes", ("invalid", "inprocess")),
        ("SCAN_EXECUTOR", "kubernetes", ("invalid", None)),
        ("LOG_LEVEL", "debug", ("set", "DEBUG")),
        ("LOG_LEVEL", "WARN", ("set", "WARNING")),
        ("LOG_LEVEL", "warning", ("set", "WARNING")),
        ("LOG_LEVEL", "WARNINGS", ("invalid", None)),
        ("APP_ENV", "dev", ("default", "dev")),
        ("APP_ENV", "prod", ("set", "prod")),
        ("GATE_FIELD_REFLECTS_EXCEPTIONS", "", ("default", "organization")),
        ("GATE_FIELD_REFLECTS_EXCEPTIONS", "Yes", ("set", "true")),
        ("GATE_FIELD_REFLECTS_EXCEPTIONS", "0", ("set", "false")),
        ("GATE_FIELD_REFLECTS_EXCEPTIONS", "maybe", ("invalid", "false")),
    ],
)
def test_a_choice(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str, expected: tuple[str, Any]
) -> None:
    monkeypatch.setenv(name, raw)
    assert settings.read_choice(name) == expected


@pytest.mark.parametrize(
    ("name", "raw", "expected"),
    [
        ("DB_POOL_SIZE", "5", ("default", 5)),
        ("DB_POOL_SIZE", "12", ("set", 12)),
        # Inside what may be shown, outside what is applied.
        ("DB_POOL_SIZE", "900", ("invalid", 200)),
        ("DB_POOL_SIZE", "0", ("invalid", 1)),
        ("DB_POOL_SIZE", "-4", ("out_of_range", None)),
        ("DISK_HARD_LIMIT_PCT", "97.5", ("set", 97.5)),
        ("DISK_THRESHOLD_WARNING_PCT", "nan", ("invalid", 80)),
        ("DISK_THRESHOLD_CRITICAL_PCT", "", ("default", 90)),
        # As long as a secret: one decimal of it.
        ("DISK_THRESHOLD_WARNING_PCT", "48.150926481726354", ("set", 48.2)),
        ("DISK_THRESHOLD_WARNING_PCT", "0.123456789012345", ("set", 0.1)),
        ("DISK_THRESHOLD_WARNING_PCT", "1e3", ("out_of_range", None)),
        # A whole number is one that int() takes, not one that float() does.
        ("DB_POOL_SIZE", "48.150926481726354", ("invalid", None)),
        ("DB_POOL_SIZE", "1e3", ("invalid", None)),
        ("DB_POOL_SIZE", "0.123456789012345", ("invalid", None)),
        ("DB_POOL_SIZE", "five", ("invalid", None)),
        ("DB_POOL_SIZE", " 12 ", ("set", 12)),
        ("ACCESS_TOKEN_EXPIRE_MINUTES", "soon", ("invalid", None)),
        # The soft limit asks for more.
        ("SCAN_HARD_TIME_LIMIT_SECONDS", "100", ("overridden", 3660)),
        ("TRIVY_DB_REFRESH_HOURS", "24", ("set", 24)),
    ],
)
def test_a_number(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str, expected: tuple[str, Any]
) -> None:
    monkeypatch.setenv(name, raw)
    assert settings.read_number(name) == expected


@pytest.mark.parametrize("raw", ["48.150926481726354", "1e3", "0.123456789012345"])
@pytest.mark.parametrize("name", settings.NUMBERS)
def test_no_number_shows_more_than_a_number_needs(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str
) -> None:
    monkeypatch.setenv(name, raw)
    state, value = settings.read_number(name)
    if settings.NUMBERS[name].whole:
        assert (state, value) == ("invalid", None)
    else:
        assert value is None or value == round(value, 1)


@pytest.mark.parametrize(
    "name", ["COMMIT_STATUS_PENDING_ENABLED", "COMMIT_STATUS_FORGERY_CHECK_ENABLED"]
)
def test_a_switch_that_another_one_keeps_off_is_not_invalid(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv(name, "true")
    assert settings.read_switch(name) == ("overridden", False)
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    assert settings.read_switch(name) == ("set", True)
    monkeypatch.setenv(name, "ture")
    assert settings.read_switch(name) == ("invalid", False)


def test_a_limit_moved_by_another_setting_is_not_called_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCAN_SOFT_TIME_LIMIT_SECONDS", "5000")
    assert settings.read_number("SCAN_HARD_TIME_LIMIT_SECONDS") == ("set", 5060)


@pytest.mark.parametrize(
    ("name", "raw", "expected"),
    [
        ("METRICS_ENABLED", "true", ("set", True)),
        ("METRICS_ENABLED", "0", ("default", False)),
        ("KEV_REFRESH_ENABLED", "off", ("set", False)),
        # Written off, read as on: the accessor does not know "off".
        ("CELERY_WORKER_REMOTE_CONTROL", "off", ("invalid", True)),
    ],
)
def test_a_switch(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str, expected: tuple[str, bool]
) -> None:
    monkeypatch.setenv(name, raw)
    assert settings.read_switch(name) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("20/minute", ("default", 20, "minute")),
        ("100/hour", ("set", 100, "hour")),
        ("100/hour;5/second", ("not_shown", None, None)),
        ("5 per 2 minutes", ("not_shown", None, None)),
        ("987654321/minute", ("out_of_range", None, None)),
        (f"{WORD}/minute", ("invalid", None, None)),
    ],
)
def test_a_rate(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: tuple[str, int | None, str | None]
) -> None:
    monkeypatch.setenv("SEARCH_RATE_LIMIT", raw)
    assert settings.read_rate("SEARCH_RATE_LIMIT") == expected


@pytest.mark.parametrize("name", settings.PRESENCE)
def test_an_address_or_a_secret_is_only_there_or_not(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    for raw, configured in ((WORD, True), ("  ", False)):
        monkeypatch.setenv(name, raw)
        rows = service._settings().addresses_names_and_secrets
        assert {row.name for row in rows if row.configured} == ({name} if configured else set())
        assert all(set(row.model_dump()) == {"name", "configured"} for row in rows)
