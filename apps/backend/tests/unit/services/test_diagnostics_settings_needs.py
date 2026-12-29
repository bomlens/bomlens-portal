# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A setting that another one keeps from being used, held against its user.

``services.diagnostics_settings`` declares which settings are used together.
A declaration compared with itself proves nothing, so every one is compared
here with the code that uses the setting: the task, the route or the scan is
run with the others on and off, and what it used has to be what the file says.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import shutil
import subprocess
import sys
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import tasks
from core import config, login_throttle
from integrations import sbom_scope_filter
from integrations.bomlens import engine as bomlens_engine
from integrations.build_worker import client as build_worker
from integrations.govulncheck import ReachabilityResult
from integrations.scan_executor import factory
from integrations.scan_executor.inprocess import InProcessExecutor
from services import diagnostics_settings as settings
from services import metrics_service, scan_service, source_preservation_service
from tasks import (
    eol_catalog_refresh,
    malicious_catalog_refresh,
    queue_backlog_alert,
    scan_container,
    scan_reachability,
    scan_source,
    scan_source_bomlens,
)
from tests._bomlens_engine import captured_images

BACKEND = Path(__file__).resolve().parents[3]


class _Reached(Exception):
    """The run got as far as the test looks."""


@pytest.fixture(autouse=True)
def _nothing_set(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*settings.CHOICES, *settings.NUMBERS, *settings.SWITCHES, "RATELIMIT_DISABLED"):
        monkeypatch.delenv(name, raising=False)


# ---------------------------------------------------------------------------
# What the code uses. Nothing (None) when it never gets to the setting.
# ---------------------------------------------------------------------------


def _dispatched_to_the_engine(kind: str) -> bool:
    """Which of the two tasks a scan of this kind is really sent to."""
    sent: list[bool] = []

    def _task(engine: bool) -> Any:
        def _apply(**_: Any) -> Any:
            sent.append(engine)
            return SimpleNamespace(id="task")

        return SimpleNamespace(apply_async=_apply)

    with pytest.MonkeyPatch.context() as patch:
        for module, name in ((scan_source, "scan_source"), (scan_container, "scan_container")):
            patch.setattr(module, f"{name}_task", _task(False))
            patch.setattr(module, f"{name}_engine_task", _task(True))
        tasks.enqueue_scan(SimpleNamespace(id=uuid.uuid4(), kind=kind))  # type: ignore[arg-type]
    [engine] = sent
    return engine


def _source_scan(tmp_path: Path) -> dict[str, Any]:
    """Send a source scan and run the pipeline it is sent to, up to its last
    setting. The tools are not run, only what they are asked for is kept."""
    used: dict[str, Any] = {}

    def _keep(name: str, read: Callable[[], Any]) -> Callable[[], Any]:
        def _read() -> Any:
            used[name] = read()
            return read()

        return _read

    def _none(*_: Any, **__: Any) -> None:
        return None

    @contextlib.contextmanager
    def _session() -> Iterator[Any]:
        yield SimpleNamespace(commit=_none)

    def _filter(_sbom: Any, *, npm_lock: Any, **kinds: bool) -> Any:
        del npm_lock
        used.update(kinds)
        return SimpleNamespace(applied=False)

    def _engine_run(*, deep_license: bool, include_non_shipped: bool, **_: Any) -> None:
        used["non_deployable"] = not include_non_shipped
        policy, _options = bomlens_engine.build_policy(
            deep_license=deep_license, include_non_shipped=include_non_shipped
        )
        used["read_only_root"] = policy.stage1_read_only_root
        raise _Reached

    def _stop(*_: Any, **__: Any) -> None:
        raise _Reached

    engine = _dispatched_to_the_engine("source")
    (tmp_path / "trivy" / "db").mkdir(parents=True, exist_ok=True)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
        patch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy"))
        patch.setenv("SCAN_DOCKER_VOLUME_STRATEGY", "bind")
        patch.setenv("SCAN_BOMLENS_IMAGE", captured_images())
        for name in (
            "_set_stage",
            "_detect_and_record_env",
            "_record_input_manifests",
            "_find_reusable_prior_scan",
            "_merge_cocoapods_components",
            "_stamp_document_metadata",
            "_persist_artifact",
            "_sign_sbom",
            "_record_scancode_skipped",
            "_auto_create_conditional_approvals",
            "persist_sbom_components",
        ):
            patch.setattr(scan_source, name, _none)
        patch.setattr(scan_source, "_fetch_source", lambda **_: tmp_path)
        patch.setattr(scan_source, "sync_session_scope", _session)
        patch.setattr(scan_source, "prepare_trivy_sbom", _stop)
        patch.setattr(sbom_scope_filter, "filter_sbom_to_runtime_scope", _filter)
        patch.setattr(scan_source, "_run_scanoss_stage", lambda **_: used.update(scanoss=True))
        patch.setattr(factory, "scan_executor_mode", _keep("executor", config.scan_executor_mode))
        patch.setattr(factory, "LocalDockerExecutor", InProcessExecutor)
        patch.setattr(build_worker, "BuildWorkerExecutor", InProcessExecutor)
        patch.setattr(
            InProcessExecutor,
            "generate_sbom",
            lambda *_, **__: SimpleNamespace(sbom_path=tmp_path / "sbom.json", sbom={}),
        )
        patch.setattr(scan_source_bomlens, "scan_engine_backend", lambda: "docker")
        patch.setattr(bomlens_engine, "scan_engine_backend", lambda: "docker")
        patch.setattr(shutil, "which", lambda _: "docker")
        patch.setattr(scan_source_bomlens, "_project_identity", lambda *_: ("name", "1"))
        patch.setattr(bomlens_engine, "run_source", _engine_run)
        with pytest.raises(_Reached):
            scan_source._run_pipeline(
                scan_uuid=uuid.uuid4(),
                project_id=uuid.uuid4(),
                workspace=tmp_path / "scan",
                git_url=None,
                engine="bomlens" if engine else "inprocess",
            )
    return used


def _in_a_source_scan(what: str) -> Callable[[Path], Any]:
    return lambda tmp_path: _source_scan(tmp_path).get(what)


def _fetches(module: Any, task: Any, fetches: str, close: str) -> bool:
    """Whether the refresh task gets to the network."""
    fetched: list[bool] = []

    def _fetch() -> Any:
        fetched.append(True)
        raise _Reached

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, close, lambda *_: None)
        if module is malicious_catalog_refresh:
            patch.setattr(module.malicious_catalog, "load_index", lambda: None)
            patch.setattr(module.malicious_catalog, "build_evaluator", lambda: None)
            patch.setattr(fetches, _fetch)
        else:
            patch.setattr(module, fetches, _fetch)
            patch.setattr("core.db.sync_session_scope", _no_database)
        with contextlib.suppress(_Reached):
            task.run()
    return bool(fetched)


def _no_database() -> Any:
    raise _Reached


def _alerts(_: Path) -> bool:
    asked: list[bool] = []

    def _backlogs() -> dict[str, int]:
        asked.append(True)
        return {}

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(metrics_service, "_broker_queue_backlogs", _backlogs)
        skipped = queue_backlog_alert._run_check()["skipped"]
    assert bool(asked) is not skipped
    return bool(asked)


def _slots(_: Path) -> int | None:
    """From the waiting time: a scan of a second, 5040 of them waiting."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(metrics_service, "_broker_queue_backlogs", lambda: {"trustedoss.scan": 5040})
        patch.setattr(config, "scan_average_duration_seconds", lambda: 1)
        wait = asyncio.run(scan_service._estimate_scan_queue_wait_seconds())
    return None if wait is None else 5040 // wait


def _failures_allowed(_: Path) -> int | None:
    given: list[Any] = []

    class _Store:
        async def eval(self, _script: str, _keys: int, *arguments: Any) -> int:
            given.extend(arguments)
            return 0

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(login_throttle, "_redis", _Store)
        asyncio.run(login_throttle.record_failure("somebody@example.com"))
    return int(given[3]) if given else None


def _analyses_reachability(tmp_path: Path) -> bool:
    """Keep the source of a scan, send its follow-up task and run it."""
    analysed: list[Path] = []
    scan_id, project_id = uuid.uuid4(), uuid.uuid4()
    source, sbom = tmp_path / "source", tmp_path / "sbom.json"
    source.mkdir(exist_ok=True)
    (source / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    sbom.write_text("{}", encoding="utf-8")

    @contextlib.contextmanager
    def _session() -> Iterator[Any]:
        row = SimpleNamespace(kind="source", project_id=project_id, id=project_id)
        yield SimpleNamespace(get=lambda *_: row)

    def _run(*, args: tuple[str], **_: Any) -> Any:
        scan_reachability._run(
            scan_uuid=uuid.UUID(args[0]), workspace=tmp_path / f"reach-{args[0]}"
        )
        return SimpleNamespace(id="task")

    def _analyse(*, module_dir: Path, **_: Any) -> Any:
        analysed.append(module_dir)
        return ReachabilityResult(verdicts={}, analysed=False)

    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
        patch.setattr(scan_reachability, "sync_session_scope", _session)
        patch.setattr(scan_reachability, "analyse_go_module", _analyse)
        patch.setattr(scan_reachability, "_record", lambda *_: None)
        patch.setattr(scan_reachability.scan_reachability_task, "apply_async", _run)
        source_preservation_service.preserve_scan_source(
            scan_id=scan_id,
            project_id=project_id,
            source_dir=source,
            scancode_json_path=None,
            sbom_path=sbom,
        )
        tasks.enqueue_reachability(str(scan_id))
    return bool(analysed)


def _deployment_routes(_: Path) -> bool:
    from starlette.routing import Match

    from api.v1.deployments import router

    route: Any = next(r for r in router.routes if "GET" in r.methods)  # type: ignore[attr-defined]
    path = route.path_format.replace("{", "").replace("}", "")
    scope = {"type": "http", "method": "GET", "path": path, "headers": []}
    there = route.matches(scope)[0] is Match.FULL
    assert there is route.include_in_schema
    return there


# ---------------------------------------------------------------------------
# The comparison
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    used: Callable[[Path], Any]
    #: The other settings, as they let this one be used and as they do not.
    on: tuple[dict[str, str], ...]
    off: tuple[dict[str, str], ...]


ENGINE, IN_PROCESS = {"SCAN_ENGINE": "bomlens"}, {"SCAN_ENGINE": "inprocess"}
FILTER_OFF = {"SCAN_SCOPE_FILTER_ENABLED": "false"}
VERDICTS_ON = ({"GATE_VERDICTS_ENABLED": "true"},)

CASES: dict[str, Case] = {
    "SCAN_EXECUTOR": Case(_in_a_source_scan("executor"), (IN_PROCESS,), (ENGINE,)),
    "LOGIN_THROTTLE_FAILURES": Case(
        _failures_allowed, ({},), ({"LOGIN_THROTTLE_ENABLED": "false"},)
    ),
    "SCAN_QUEUE_SLOT_COUNT": Case(_slots, ({"QUEUE_BACKLOG_METRICS_ENABLED": "true"},), ({},)),
    "COMMIT_STATUS_FORGERY_CHECK_ENABLED": Case(
        lambda _: config.commit_status_forgery_check_enabled(), VERDICTS_ON, ({},)
    ),
    "COMMIT_STATUS_PENDING_ENABLED": Case(
        lambda _: config.commit_status_pending_enabled(), VERDICTS_ON, ({},)
    ),
    "DEPLOYMENT_RECORDS_ENABLED": Case(_deployment_routes, ({"SERVICES_ENABLED": "true"},), ({},)),
    "EOL_REFRESH_ENABLED": Case(
        lambda _: _fetches(
            eol_catalog_refresh,
            eol_catalog_refresh.refresh_eol_catalog,
            "load_rules",
            "_persist_sync_state",
        ),
        ({},),
        ({"EOL_ENABLED": "false"},),
    ),
    "MALICIOUS_REFRESH_ENABLED": Case(
        lambda _: _fetches(
            malicious_catalog_refresh,
            malicious_catalog_refresh.refresh_malicious_catalog,
            "scripts.refresh_malicious_snapshot.main",
            "_persist_sync_state",
        ),
        ({},),
        ({"MALICIOUS_ENABLED": "false"},),
    ),
    "QUEUE_BACKLOG_ALERT_ENABLED": Case(
        _alerts, ({"QUEUE_BACKLOG_METRICS_ENABLED": "true"},), ({},)
    ),
    "REACHABILITY_ENABLED": Case(
        _analyses_reachability,
        ({}, {"SCAN_SOURCE_RETENTION": "latest"}),
        ({"SCAN_SOURCE_RETENTION": "sbom-only"}, {"SCAN_SOURCE_RETENTION": "none"}),
    ),
    "SCANOSS_ENABLED": Case(_in_a_source_scan("scanoss"), (IN_PROCESS,), (ENGINE,)),
    "SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT": Case(
        _in_a_source_scan("read_only_root"),
        (ENGINE,),
        (IN_PROCESS, {"SCAN_CONTAINER_ENGINE": "bomlens"}),
    ),
    "SCAN_SCOPE_FILTER_MAVEN_ENABLED": Case(
        _in_a_source_scan("maven"), (IN_PROCESS,), (FILTER_OFF, ENGINE)
    ),
    "SCAN_SCOPE_FILTER_NODE_ENABLED": Case(
        _in_a_source_scan("node"), (IN_PROCESS,), (FILTER_OFF, ENGINE)
    ),
    "SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED": Case(
        _in_a_source_scan("non_deployable"),
        (IN_PROCESS, ENGINE),
        (FILTER_OFF, {**FILTER_OFF, **ENGINE}),
    ),
}


def _read(name: str) -> tuple[str, Any]:
    if name in settings.SWITCHES:
        return settings.read_switch(name)
    if name in settings.NUMBERS:
        return settings.read_number(name)
    return settings.read_choice(name)


def _spec(name: str) -> Any:
    return {**settings.CHOICES, **settings.NUMBERS, **settings.SWITCHES}[name]


def test_every_declaration_has_a_case() -> None:
    names = (*settings.CHOICES, *settings.NUMBERS, *settings.SWITCHES)
    assert {name for name in names if _spec(name).needs} == set(CASES)


@pytest.mark.parametrize(
    ("guides", "heading"),
    [
        ("docs", "| Setting | Used only with |"),
        ("i18n/ko/docusaurus-plugin-content-docs/current", "| 설정 | 함께 필요한 설정 |"),
    ],
)
def test_the_guide_lists_the_same_settings(guides: str, heading: str) -> None:
    guide = BACKEND.parents[1] / "docs-site" / guides / "admin-guide" / "disk-and-health.md"
    table = guide.read_text(encoding="utf-8").split(heading + "\n")[1].split("\n\n")[0]
    listed: set[str] = set()
    for row in table.splitlines()[1:]:
        listed.update(re.findall(r"`([A-Z_0-9]+)`", row.split("|")[1]))
    assert listed == set(CASES)


@pytest.mark.parametrize("name", CASES)
def test_the_file_says_what_the_code_uses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str
) -> None:
    case, spec = CASES[name], _spec(name)
    switch = name in settings.SWITCHES
    written = (
        ("true", "false")
        if switch
        else spec.values
        if name in settings.CHOICES
        else (str(spec.default), "7")
    )
    others = {key for env in (*case.on, *case.off) for key in env}
    for env, used_at_all in (*((e, True) for e in case.on), *((e, False) for e in case.off)):
        for other in others:
            monkeypatch.delenv(other, raising=False)
        for other, value in env.items():
            monkeypatch.setenv(other, value)
        for raw in (None, *written):
            if raw is None:
                monkeypatch.delenv(name, raising=False)
            else:
                monkeypatch.setenv(name, raw)
            state, shown = _read(name)
            used = case.used(tmp_path)
            where = (env, raw, state)
            assert shown == (bool(used) if switch else used), where
            if switch:
                wanted = spec.default if raw is None else raw == "true"
                assert shown is (wanted and used_at_all), where
            else:
                wanted = True
                assert (used is not None) is used_at_all, where
            assert (state == "overridden") is (wanted and not used_at_all), where


@pytest.mark.parametrize("name", CASES)
def test_a_value_that_cannot_be_used_stays_invalid(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """Turning the other setting on would not help, so that is not the answer."""
    monkeypatch.setenv(name, "tru")
    for env in (*CASES[name].on, *CASES[name].off):
        with pytest.MonkeyPatch.context() as patch:
            for other, value in env.items():
                patch.setenv(other, value)
            assert _read(name)[0] == "invalid"


def test_a_word_only_some_settings_take_is_not_blamed_on_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EOL_REFRESH_ENABLED", "on")
    monkeypatch.setenv("EOL_ENABLED", "false")
    assert settings.read_switch("EOL_REFRESH_ENABLED") == ("invalid", False)


@pytest.mark.parametrize("disabled", ["1", ""])
def test_no_rate_limit_applies_while_all_are_off(disabled: str) -> None:
    """In a process of its own: the limiter is made once, on import."""
    source = (
        "from core.ratelimit import limiter\n"
        "from services import diagnostics_settings as s\n"
        "print(limiter.enabled, *{s.read_rate(n)[0] for n in s.RATES},"
        " s.read_rate('SEARCH_RATE_LIMIT')[1])\n"
    )
    env = {key: value for key, value in os.environ.items() if key not in settings.RATES}
    done = subprocess.run(
        [sys.executable, "-c", source],
        env={**env, "RATELIMIT_DISABLED": disabled},
        cwd=BACKEND,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    expected = "False overridden None" if disabled else "True default 20"
    assert done.stdout.splitlines()[-1] == expected
