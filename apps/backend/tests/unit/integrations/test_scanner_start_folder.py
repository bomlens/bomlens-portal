# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The scanners written in Python do not start in the source they read."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from integrations import scancode, scanoss


class _Stopped(Exception):
    pass


@pytest.mark.parametrize(
    ("adapter", "run"), [(scancode, scancode.run_scancode), (scanoss, scanoss.run_scanoss)]
)
def test_no_module_is_loaded_from_the_source(
    adapter: Any, run: Callable[..., Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n")
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "real")
    monkeypatch.setenv("SCANCODE_ENABLED", "true")
    monkeypatch.setenv("SCANOSS_ENABLED", "true")
    started: dict[str, Any] = {}

    def start(_cmd: list[str], **kwargs: Any) -> None:
        started.update(kwargs)
        raise _Stopped

    monkeypatch.setattr(adapter, "run_with_line_streaming", start)
    monkeypatch.setattr("shutil.which", lambda name, **_k: f"/usr/bin/{name}")
    try:
        run(source_dir=source, output_dir=output)
    except _Stopped:
        pass
    assert started["cwd"] == str(output)
    assert started["env"]["PYTHONSAFEPATH"] == "1"
