# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the portal says and does when ``worker-build`` is missing or busy."""

from __future__ import annotations

import contextlib
import ctypes
import os
import signal
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from celery import Celery
from celery.exceptions import SoftTimeLimitExceeded
from kombu import Queue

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


async def test_a_redis_failure_is_not_read_as_a_missing_build_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken() -> None:
        raise ConnectionError("redis://user:hunter2@redis:6379 refused")

    monkeypatch.setattr(build_worker_status, "last_report", broken)
    monkeypatch.setattr(admin_health_service, "ask_workers", dict)
    payload = await admin_health_service.get_system_health()
    (component,) = [c for c in payload.components if c.name == "worker_build"]
    assert (component.status, component.detail_code) == ("degraded", "probe.unreadable")
    assert component.value is None
    assert "hunter2" not in str(component)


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


@pytest.mark.parametrize(
    ("engine", "queues", "started"),
    [
        ("inprocess", ["trustedoss.scan", "trustedoss.default"], 1),
        ("inprocess", ["trustedoss.default"], 0),
        ("bomlens", ["trustedoss.scan"], 0),
    ],
)
def test_a_scan_worker_without_an_address_reports_where_scans_need_one(
    engine: str, queues: list[str], started: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    threads: list[str] = []

    def thread(**kwargs: Any) -> Any:
        threads.append(kwargs["name"])
        return SimpleNamespace(start=lambda: None)

    app = Celery("t")
    app.conf.task_queues = [Queue("trustedoss.scan"), Queue("trustedoss.default")]
    app.amqp.queues.select(queues)
    monkeypatch.setattr("tasks.build_worker_report.threading.Thread", thread)
    monkeypatch.delenv("WORKER_BUILD_URL", raising=False)
    monkeypatch.setenv("SCAN_ENGINE", engine)
    build_worker_report._on_worker_ready(sender=SimpleNamespace(app=app))
    assert len(threads) == started


@pytest.mark.parametrize("address", [None, "", "https://worker-build:8090"])
def test_an_address_that_is_missing_or_wrong_counts_as_no_answer(
    address: str | None, monkeypatch: pytest.MonkeyPatch, redis_server: dict[str, tuple[str, int]]
) -> None:
    monkeypatch.delenv("WORKER_BUILD_URL", raising=False)
    if address is not None:
        monkeypatch.setenv("WORKER_BUILD_URL", address)
    assert build_worker_report.report_once() == 0
    report = build_worker_status.last_report()
    assert report is not None and report.answering == 0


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
    # The scan has Go findings, so what did not complete is shown on it.
    monkeypatch.setattr(scan_reachability, "_leaves_a_finding_open", lambda *_a: True)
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


@pytest.mark.parametrize("error", [SoftTimeLimitExceeded(), client.BuildWorkerTimeout("late")])
def test_reachability_that_ran_out_of_time_is_shown_as_not_done(
    error: Exception, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if isinstance(error, SoftTimeLimitExceeded):
        assert _reach(monkeypatch, error, retries=0)["outcomes"] == [("reachability", "timeout")]
        return
    outcomes: list[tuple[str, str]] = []

    def late(**_k: Any) -> None:
        raise error

    session = SimpleNamespace(
        get=lambda _model, _id: SimpleNamespace(kind="source", project_id="p", id="p")
    )
    tarball = tmp_path / "source.tar.gz"
    tarball.touch()
    for name, value in {
        "sync_session_scope": lambda: contextlib.nullcontext(session),
        "scan_source_tarball_path": lambda *_a: tarball,
        "_safe_extract_tarball": lambda **_k: True,
        "_find_go_module_dir": lambda folder: folder,
        "analyse_go_module": late,
        "_leaves_a_finding_open": lambda *_a: True,
        "record_stage_outcome": lambda _scan, *outcome: outcomes.append(outcome),
    }.items():
        monkeypatch.setattr(scan_reachability, name, value)
    scan_reachability._run(scan_uuid=uuid.uuid4(), workspace=tmp_path)
    assert outcomes == [("reachability", "timeout")]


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
    senders = iter([(4242, 0), (1, 0), (0, -1), (0, 0), (7, 0)])

    def wait(_signals: Any) -> SimpleNamespace:
        sender, code = next(senders)
        return SimpleNamespace(si_pid=sender, si_code=code)

    monkeypatch.setattr(signal, "sigwaitinfo", wait)
    server.wait_for_the_end()
    # The one from outside (0) ended the wait: only the last is left unread.
    assert list(senders) == [(7, 0)]


def test_a_queued_signal_that_names_no_sender_does_not_end_the_server() -> None:
    """A real one: the kernel passes on what the sender wrote."""
    number = {"x86_64": 129, "aarch64": 138}.get(os.uname().machine)
    if number is None:
        pytest.skip("the system call's number is not known here")
    waiting = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import signal; from integrations.build_worker import server\n"
            "signal.pthread_sigmask(signal.SIG_BLOCK, server._END_SIGNALS)\n"
            "print('ready', flush=True); server.wait_for_the_end()",
        ],
        cwd=Path(server.__file__).parents[2],
        stdout=subprocess.PIPE,
    )
    try:
        assert waiting.stdout is not None and waiting.stdout.readline() == b"ready\n"
        written = struct.pack("iiiiii104x", signal.SIGTERM, 0, -1, 0, 0, 0)
        info = ctypes.create_string_buffer(written, 128)
        assert ctypes.CDLL(None).syscall(number, waiting.pid, int(signal.SIGTERM), info) == 0
        with pytest.raises(subprocess.TimeoutExpired):
            waiting.wait(1)
    finally:
        waiting.kill()
        waiting.wait()


def test_without_an_address_the_message_names_the_version_mix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WORKER_BUILD_URL", raising=False)
    with pytest.raises(client.BuildWorkerUnavailable, match="one release"):
        client.statuses()
    assert os.environ.get("WORKER_BUILD_URL") is None
