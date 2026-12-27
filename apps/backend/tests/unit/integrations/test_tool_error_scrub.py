# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A failed tool's error output is redacted before it is logged or raised."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest
import structlog

from integrations import govulncheck, trivy

_STDERR = "FATAL: GET https://bot:hunter2@registry.example/v2/: denied"


def _failing(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    text = kwargs.get("text") or kwargs.get("encoding")
    empty, error = ("", _STDERR) if text else (b"", _STDERR.encode())
    return subprocess.CompletedProcess(args=args, returncode=1, stdout=empty, stderr=error)


@pytest.fixture(autouse=True)
def _real_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "real")
    for module in (trivy, govulncheck):
        monkeypatch.setattr(module.shutil, "which", lambda name, **_: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", _failing)
    monkeypatch.setattr(trivy, "run_with_line_streaming", _failing)


def _assert_clean(*shown: object) -> None:
    text = repr(shown)
    assert "hunter2" not in text
    assert "https://***@registry.example/v2/: denied" in text


def test_a_failed_image_scan(tmp_path: Path) -> None:
    with structlog.testing.capture_logs() as logs, pytest.raises(trivy.TrivyFailed) as caught:
        trivy.run_trivy_image(image_ref="alpine:3.19", output_dir=tmp_path)
    _assert_clean(str(caught.value))
    _assert_clean([e for e in logs if e["event"] == "trivy_failed"])


def test_a_failed_sbom_match(tmp_path: Path) -> None:
    sbom = tmp_path / "bom.json"
    sbom.write_text("{}")
    with structlog.testing.capture_logs() as logs, pytest.raises(trivy.TrivyFailed) as caught:
        trivy.run_trivy_sbom(sbom, tmp_path)
    _assert_clean(str(caught.value))
    _assert_clean([e for e in logs if e["event"] == "trivy_sbom_failed"])


@pytest.mark.parametrize("timeout", [False, True])
def test_a_failed_database_download(monkeypatch: pytest.MonkeyPatch, timeout: bool) -> None:
    def run(*args: Any, **kwargs: Any) -> Any:
        if timeout:
            raise subprocess.TimeoutExpired("trivy", 1, stderr=_STDERR.encode())
        return _failing(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    _assert_clean(trivy.download_db_only(timeout_seconds=5).stderr_tail)


def test_a_failed_reachability_run(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example\n")
    with structlog.testing.capture_logs() as logs:
        govulncheck.run_govulncheck(module_dir=tmp_path)
    _assert_clean([e for e in logs if e["event"] == "govulncheck_failed"])
