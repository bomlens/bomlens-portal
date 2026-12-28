# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What docker-compose gives the container that runs scanned projects' builds."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from integrations.build_worker import protocol, server

ROOT = Path(__file__).resolve().parents[4]
FILES = {"docker-compose.yml": "worker-scan", "docker-compose.dev.yml": "celery-worker"}


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))
    return document


def _networks(service: dict[str, Any]) -> set[str]:
    return set(service.get("networks") or ["default"])


@pytest.fixture(params=sorted(FILES))
def compose(request: pytest.FixtureRequest) -> tuple[dict[str, Any], str]:
    return _document(request.param)["services"], FILES[request.param]


def test_it_gets_its_own_settings_only(compose: tuple[dict[str, Any], str]) -> None:
    environment = compose[0]["worker-build"]["environment"]
    assert set(environment) == {
        "APP_ENV",
        "LOG_LEVEL",
        "WORKSPACE_HOST_PATH",
        "WORKER_BUILD_JOB_SECONDS",
        "WORKER_BUILD_PUBLIC_KEY",
        "CDXGEN_FETCH_LICENSE",
        "GOVULNCHECK_MAX_OUTPUT_BYTES",
        "GOVULNCHECK_TIMEOUT_SECONDS",
        "MVN_ARGS",
        "NPM_CONFIG_USERCONFIG",
        "PIP_CONFIG_FILE",
    }
    assert not set(environment) & set(server.FORBIDDEN_SETTINGS)
    assert "env_file" not in compose[0]["worker-build"]


def test_it_shares_a_network_with_the_scan_worker_alone(
    compose: tuple[dict[str, Any], str],
) -> None:
    services, scan = compose
    assert _networks(services["worker-build"]) == {"scan-build"}
    joined = {name for name, service in services.items() if "scan-build" in _networks(service)}
    assert joined == {"worker-build", scan}
    # What the scan worker opens on it: nothing. It publishes no port either.
    assert "ports" not in services["worker-build"] and "ports" not in services[scan]


def test_it_shares_no_volume(compose: tuple[dict[str, Any], str]) -> None:
    mounts = [str(volume) for volume in compose[0]["worker-build"]["volumes"]]
    writable = [mount for mount in mounts if not mount.endswith(":ro")]
    # A path alone is a volume of that container only.
    assert writable and all(":" not in mount for mount in writable)
    assert not [mount for mount in mounts if "cosign" in mount or "docker.sock" in mount]


def test_it_runs_with_the_conditions_the_server_checks(
    compose: tuple[dict[str, Any], str],
) -> None:
    service = compose[0]["worker-build"]
    assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert "init" not in service and "pid" not in service and "user" not in service
    assert service["pids_limit"] and service["mem_limit"] and service["cpus"]
    assert service["healthcheck"]["test"][-1] == (
        f"http://127.0.0.1:{protocol.PORT}{protocol.STATUS_PATH}"
    )


def test_nothing_waits_for_it(compose: tuple[dict[str, Any], str]) -> None:
    waiting = [name for name, s in compose[0].items() if "worker-build" in s.get("depends_on", {})]
    assert waiting == []


def test_the_scan_worker_knows_where_it_is(compose: tuple[dict[str, Any], str]) -> None:
    services, scan = compose
    told = {name for name, s in services.items() if "WORKER_BUILD_URL" in s.get("environment", {})}
    assert told == {scan}
    address = services[scan]["environment"]["WORKER_BUILD_URL"]
    assert f"http://worker-build:{protocol.PORT}" in address


def test_the_development_database_and_redis_are_open_to_this_host_only() -> None:
    services = _document("docker-compose.dev.yml")["services"]
    assert services["postgres"]["ports"] == ["127.0.0.1:5432:5432"]
    assert services["redis"]["ports"] == ["127.0.0.1:6379:6379"]


def test_the_folders_earlier_builds_wrote_to_are_not_mounted() -> None:
    document = _document("docker-compose.yml")
    assert not {"worker-scan-cache", "worker-default-cache"} & set(document["volumes"])
    for name in ("worker-scan", "worker-default"):
        assert f"{name}-home:/home/trustedoss" in document["services"][name]["volumes"]


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.prod", "Dockerfile.worker"])
def test_the_services_load_no_python_code_from_a_home_folder(name: str) -> None:
    text = (ROOT / "apps/backend" / name).read_text(encoding="utf-8")
    # In the last stage or the one it is made from: others leave nothing in the image.
    stages = re.split(r"(?m)^FROM ", text)[1:]
    made_from = stages[-1].split()[0]
    kept = [stages[-1], *(s for s in stages if f" AS {made_from}" in s.splitlines()[0])]
    assert any("PYTHONNOUSERSITE=1" in stage for stage in kept)


def test_a_build_may_use_as_much_memory_as_the_scan_worker() -> None:
    services = _document("docker-compose.yml")["services"]
    chart = yaml.safe_load((ROOT / "charts/trustedoss/values.yaml").read_text(encoding="utf-8"))
    assert services["worker-build"]["mem_limit"] == "${WORKER_BUILD_MEMORY_LIMIT:-6g}"
    assert services["worker-scan"]["deploy"]["resources"]["limits"]["memory"] == "6G"
    assert chart["worker"]["build"]["resources"]["limits"]["memory"] == "6Gi"
