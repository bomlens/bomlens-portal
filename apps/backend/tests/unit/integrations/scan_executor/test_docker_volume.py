"""What of the workspace volume a sidecar is given."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from integrations.scan_executor import _docker_volume as dv

_FOLDER = Path("/workspace/scan-1/sidecar")
_TARGET = Path("/workspace/scan-1")


@pytest.fixture(autouse=True)
def _set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCAN_DOCKER_VOLUME_STRATEGY", raising=False)
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "portal_workspace")
    monkeypatch.setenv("SCAN_WORKSPACE_MOUNT", "/workspace")
    _api(monkeypatch, "1.45\n")


def _api(monkeypatch: pytest.MonkeyPatch, answer: str) -> None:
    def run(argv: list[str], **_k: Any) -> subprocess.CompletedProcess[str]:
        assert argv[:2] == ["docker", "version"]
        return subprocess.CompletedProcess(argv, 0, answer, "")

    monkeypatch.setattr(subprocess, "run", run)


def test_only_the_scans_folder_is_given() -> None:
    assert dv.folder_run_args(_FOLDER, _TARGET) == [
        "--mount",
        "type=volume,source=portal_workspace,target=/workspace/scan-1,"
        "volume-subpath=scan-1/sidecar",
    ]


@pytest.mark.parametrize("answer", ["1.44\n", "", "unknown"])
def test_a_docker_that_cannot_give_one_folder_is_refused(
    answer: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _api(monkeypatch, answer)
    with pytest.raises(dv.DockerVolumeError):
        dv.folder_run_args(_FOLDER, _TARGET)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SCAN_WORKSPACE_VOLUME", ""),
        ("SCAN_WORKSPACE_VOLUME", "v,readonly=false"),
        ("SCAN_DOCKER_VOLUME_STRATEGY", "volumes_from"),
        ("SCAN_WORKSPACE_MOUNT", "/elsewhere"),
        # The whole volume is never given.
        ("SCAN_WORKSPACE_MOUNT", "/workspace/scan-1/sidecar"),
    ],
)
def test_a_setting_that_does_not_name_one_folder_is_refused(
    name: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(dv.DockerVolumeError):
        dv.folder_run_args(_FOLDER, _TARGET)
