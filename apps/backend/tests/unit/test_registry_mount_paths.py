"""The registry config directory is mounted at the new path and, for one
release, at the path before 0.27.0.

``integrations._subprocess_env`` rewrites a value between the two paths only
when exactly one of them is mounted. The compose files mount both, so an
``.env`` written for 0.26 (``MVN_ARGS=--settings /etc/trusca/registry/...``)
keeps working as written. These tests pin that both mounts exist, from the
same host directory, on the services that run cdxgen.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from integrations._subprocess_env import LEGACY_REGISTRY_CONFIG_DIR, REGISTRY_CONFIG_DIR
from integrations.bomlens.registry_files import ENGINE_REGISTRY_DIR

REPO_ROOT = Path(__file__).resolve().parents[4]
HOST_DIR = "${REGISTRY_CONFIG_HOST_PATH:-./secrets/registry}"


@pytest.mark.parametrize(
    ("compose_file", "service"),
    [("docker-compose.yml", "worker-build"), ("docker-compose.dev.yml", "worker-build")],
)
def test_both_registry_paths_are_mounted_from_one_host_directory(
    compose_file: str, service: str
) -> None:
    doc = yaml.safe_load((REPO_ROOT / compose_file).read_text(encoding="utf-8"))
    volumes = [str(v) for v in doc["services"][service].get("volumes", [])]

    assert f"{HOST_DIR}:{REGISTRY_CONFIG_DIR}:ro" in volumes
    assert f"{HOST_DIR}:{LEGACY_REGISTRY_CONFIG_DIR}:ro" in volumes


def test_the_paths_are_the_ones_the_guides_name() -> None:
    assert REGISTRY_CONFIG_DIR == "/etc/bomlens-portal/registry"
    assert LEGACY_REGISTRY_CONFIG_DIR == "/etc/trusca/registry"


POINTERS = ("MVN_ARGS", "NPM_CONFIG_USERCONFIG", "PIP_CONFIG_FILE")


def test_only_the_worker_with_the_files_gets_the_names_that_point_at_them() -> None:
    """worker-build runs cdxgen and has the mount, and gets each name as before
    (empty when .env leaves it out). No other service does: on worker-engine a
    value would name a file that is not there."""
    services = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))[
        "services"
    ]
    given = {
        name: {k: v for k, v in (service.get("environment") or {}).items() if k in POINTERS}
        for name, service in services.items()
        if isinstance(service.get("environment"), dict)
    }
    assert {"worker-engine", "worker-scan"} <= set(given)
    assert given.pop("worker-build") == {name: f"${{{name}:-}}" for name in POINTERS}
    assert not any(given.values()), given


ENGINE_MOUNT = (
    "${ENGINE_REGISTRY_CONFIG_HOST_PATH:-./secrets/engine-registry}"
    f":{ENGINE_REGISTRY_DIR}:ro"
)


def _volumes(path: str) -> dict[str, list[str]]:
    services: dict[str, Any] = yaml.safe_load((REPO_ROOT / path).read_text(encoding="utf-8"))[
        "services"
    ]
    return {name: [str(v) for v in (s or {}).get("volumes", [])] for name, s in services.items()}


@pytest.mark.parametrize(
    ("compose_file", "holders"),
    [
        ("docker-compose.yml", ["worker-engine"]),
        ("apps/backend/tests/e2e/golden/compose.bomlens.yml", ["worker-engine"]),
        ("docker-compose.dev.yml", []),
        ("docker-compose.demo.yml", []),
    ],
)
def test_the_engines_files_are_mounted_on_the_engine_worker_alone(
    compose_file: str, holders: list[str]
) -> None:
    volumes = _volumes(compose_file)
    for name, mounts in volumes.items():
        about = [m for m in mounts if "engine-registry" in m or "ENGINE_REGISTRY" in m]
        assert about == ([ENGINE_MOUNT] if name in holders else []), name


def test_the_engine_worker_does_not_see_the_in_process_pipelines_files() -> None:
    for mount in _volumes("docker-compose.yml")["worker-engine"]:
        assert REGISTRY_CONFIG_DIR + ":" not in mount
        assert LEGACY_REGISTRY_CONFIG_DIR not in mount
        assert "${REGISTRY_CONFIG_HOST_PATH" not in mount


def test_the_default_host_folder_is_in_the_repository_and_its_files_are_not() -> None:
    assert (REPO_ROOT / "secrets/engine-registry/.gitkeep").is_file()
    ignored = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "secrets/engine-registry/*" in ignored
    assert "!secrets/engine-registry/.gitkeep" in ignored
