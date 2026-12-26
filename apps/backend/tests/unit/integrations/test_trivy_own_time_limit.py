# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Trivy stops itself after five minutes unless told otherwise.

The worker allows thirty minutes for a scan and fifteen for the vulnerability
database, so a large image or a slow mirror failed long before the limit the
portal documents. Each command carries that limit itself.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from integrations import trivy


def _image(workspace: Path) -> None:
    trivy.run_trivy_image(
        image_ref="registry.example/a:1", output_dir=workspace / "out", timeout_seconds=1234
    )


def _sbom(workspace: Path) -> None:
    sbom = workspace / "sbom.json"
    sbom.write_text("{}")
    trivy.run_trivy_sbom(sbom, workspace / "out", timeout_seconds=1234)


def _database(_workspace: Path) -> None:
    trivy.download_db_only(timeout_seconds=1234)


@pytest.mark.parametrize("run", [_image, _sbom, _database])
def test_trivy_is_given_the_limit_and_time_to_stop_by_itself(
    run: Callable[[Path], None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "real")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/local/bin/trivy")
    calls: list[tuple[list[str], int]] = []

    def streamed(cmd: list[str], *, timeout_seconds: int, **_kw: Any) -> Any:
        calls.append((cmd, timeout_seconds))
        Path(cmd[cmd.index("--output") + 1]).write_text("{}")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def plain(cmd: list[str], *, timeout: int, **_kw: Any) -> Any:
        calls.append((cmd, timeout))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(trivy, "run_with_line_streaming", streamed)
    monkeypatch.setattr(subprocess, "run", plain)
    run(tmp_path)

    [(cmd, waited)] = calls
    assert waited == 1234 + 30
    assert cmd[cmd.index("--timeout") + 1] == "1234s"


def _fails_after(seconds: float, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Trivy, exiting 1 when ``seconds`` have gone by."""
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "real")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/local/bin/trivy")
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    def run(cmd: list[str], **_kw: Any) -> Any:
        now[0] += seconds
        return subprocess.CompletedProcess(cmd, 1, b"", b"context deadline exceeded")

    monkeypatch.setattr(trivy, "run_with_line_streaming", run)
    monkeypatch.setattr(subprocess, "run", run)


@pytest.mark.parametrize("run", [_image, _sbom])
@pytest.mark.parametrize(
    ("seconds", "raised"), [(1235, trivy.TrivyTimeout), (1233, trivy.TrivyFailed)]
)
def test_a_scan_trivy_stopped_at_its_limit_is_a_timeout(
    run: Callable[[Path], None],
    seconds: float,
    raised: type[Exception],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fails_after(seconds, monkeypatch, tmp_path)
    with pytest.raises(raised) as caught:
        run(tmp_path)
    assert type(caught.value) is raised


@pytest.mark.parametrize(("seconds", "status"), [(1235, "timeout"), (1233, "failed")])
def test_a_download_trivy_stopped_at_its_limit_is_a_timeout(
    seconds: float, status: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fails_after(seconds, monkeypatch, tmp_path)
    assert trivy.download_db_only(timeout_seconds=1234).status == status
