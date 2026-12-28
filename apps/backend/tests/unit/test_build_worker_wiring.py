# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the portal says and does when ``worker-build`` is missing or busy."""

from __future__ import annotations

import os
import signal
import subprocess
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from integrations._subprocess_env import scrubbed_env_for_git
from integrations.build_worker import client, server
from models import Scan
from services import admin_health_service, build_worker_status
from tasks import build_worker_report, scan_reachability, scan_source


class _Redis:
    """The two calls the report makes, on a dict that stands for the server."""

    kept: dict[str, tuple[str, int]] = {}

    @classmethod
    def from_url(cls, *_a: Any, **_k: Any) -> _Redis:
        return cls()

    def set(self, key: str, value: int, ex: int) -> None:
        self.kept[key] = (str(value), ex)

    def get(self, key: str) -> str | None:
        return self.kept[key][0] if key in self.kept else None

    def close(self) -> None: ...


@pytest.fixture
def redis_server(monkeypatch: pytest.MonkeyPatch) -> dict[str, tuple[str, int]]:
    _Redis.kept = {}
    monkeypatch.setattr("services.build_worker_status.redis.Redis", _Redis)
    return _Redis.kept


@pytest.mark.parametrize(
    ("answering", "engine", "status", "code"),
    [
        (None, "inprocess", "degraded", "worker_build.no_report"),
        (0, "inprocess", "down", "worker_build.missing_scans"),
        (0, "bomlens", "degraded", "worker_build.missing"),
        (2, "inprocess", "ok", "worker_build.answering"),
    ],
)
def test_the_health_page_says_what_a_missing_build_worker_means(
    answering: int | None,
    engine: str,
    status: str,
    code: str,
    monkeypatch: pytest.MonkeyPatch,
    redis_server: dict[str, tuple[str, int]],
) -> None:
    monkeypatch.setenv("SCAN_ENGINE", engine)
    if answering is not None:
        monkeypatch.setattr(client, "usable_workers", lambda: answering)
        assert build_worker_report.report_once() == answering
    component = admin_health_service._probe_worker_build()
    assert (component.status, component.detail_code) == (status, code)
    assert component.value == answering


def test_a_report_counts_for_a_few_minutes_only(
    redis_server: dict[str, tuple[str, int]],
) -> None:
    build_worker_status.record(1)
    ((_, seconds),) = redis_server.values()
    assert build_worker_status.REPORT_SECONDS < seconds <= 600


def test_a_redis_failure_is_not_read_as_a_missing_build_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken() -> None:
        raise ConnectionError("redis://user:hunter2@redis:6379 refused")

    monkeypatch.setattr(build_worker_status, "last_report", broken)
    component = admin_health_service._probe_worker_build()
    assert component.status == "down" and component.detail_code is None
    assert "hunter2" not in str(component.detail)


@pytest.mark.parametrize(("setting", "started"), [("http://worker-build:8090", 1), (None, 0)])
def test_only_a_worker_told_where_it_is_reports(
    setting: str | None, started: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    threads: list[str] = []

    def thread(**kwargs: Any) -> Any:
        threads.append(kwargs["name"])
        return SimpleNamespace(start=lambda: None)

    monkeypatch.setattr("tasks.build_worker_report.threading.Thread", thread)
    monkeypatch.delenv("WORKER_BUILD_URL", raising=False)
    if setting is not None:
        monkeypatch.setenv("WORKER_BUILD_URL", setting)
    build_worker_report._on_worker_ready()
    assert len(threads) == started


# --- a scan whose worker process keeps ending -------------------------------


def test_a_scan_is_begun_again_three_times_and_no_more() -> None:
    scan = Scan(scan_metadata={"kept": True})
    assert [scan_source._may_restart(scan) for _ in range(5)] == [True, True, True, False, False]
    assert (scan.scan_metadata or {})["kept"] is True


# --- reachability ------------------------------------------------------------


class _Retry(Exception):
    pass


def _reach(monkeypatch: pytest.MonkeyPatch, error: Exception, retries: int) -> dict[str, Any]:
    seen: dict[str, Any] = {"outcomes": []}

    def run(**_k: Any) -> None:
        raise error

    def retry(**kwargs: Any) -> None:
        seen["retry"] = kwargs
        raise _Retry

    monkeypatch.setattr(scan_reachability, "_run", run)
    monkeypatch.setattr(
        scan_reachability,
        "record_stage_outcome",
        lambda _scan, stage, outcome: seen["outcomes"].append((stage, outcome)),
    )
    task = SimpleNamespace(request=SimpleNamespace(id="t", retries=retries), retry=retry)
    body = scan_reachability.scan_reachability_task.run.__func__
    try:
        body(task, str(uuid.uuid4()))
    except _Retry:
        pass
    return seen


def test_reachability_waits_its_turn_without_holding_a_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _reach(monkeypatch, client.BuildWorkerBusy("busy"), retries=0)
    assert seen["retry"]["countdown"] == scan_reachability._BUSY_RETRY_SECONDS
    assert seen["retry"]["max_retries"] == scan_reachability._BUSY_RETRIES
    assert seen["outcomes"] == []


def test_reachability_that_never_got_its_turn_is_shown_as_not_done(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _reach(
        monkeypatch, client.BuildWorkerBusy("busy"), retries=scan_reachability._BUSY_RETRIES
    )
    assert "retry" not in seen
    assert seen["outcomes"] == [("reachability", "timeout")]


# --- git on the scan worker ---------------------------------------------------


def test_git_gets_none_of_the_portals_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in server.FORBIDDEN_SETTINGS:
        monkeypatch.setenv(name, "fake")
    monkeypatch.setenv("GIT_SSL_CAINFO", "/etc/ssl/ca.pem")
    given: dict[str, str] = {}

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        given.update(kwargs["env"])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    scan_source.run_git(["git", "rev-parse", "HEAD"], timeout=5)
    assert given == scrubbed_env_for_git()
    assert not set(given) & set(server.FORBIDDEN_SETTINGS)
    assert given["GIT_SSL_CAINFO"] == "/etc/ssl/ca.pem" and "PATH" in given


# --- the server's own end -------------------------------------------------------


def test_only_a_signal_from_outside_the_container_ends_the_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    senders = iter([4242, 1, 0, 7])
    monkeypatch.setattr(
        signal, "sigwaitinfo", lambda _signals: SimpleNamespace(si_pid=next(senders))
    )
    server.wait_for_the_end()
    # The one from outside (0) ended the wait: only the last is left unread.
    assert list(senders) == [7]


def test_without_an_address_the_message_names_the_version_mix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WORKER_BUILD_URL", raising=False)
    with pytest.raises(client.BuildWorkerUnavailable, match="one release"):
        client.statuses()
    assert os.environ.get("WORKER_BUILD_URL") is None
