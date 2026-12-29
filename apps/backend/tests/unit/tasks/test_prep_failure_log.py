# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the log keeps of a failed prep step's error output."""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

import pytest
import structlog

from integrations import build_prep


def test_a_credential_across_the_cut_is_hidden(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The log keeps 500 characters; the cut falls inside the URL's password.
    stderr = "x" * 470 + " https://ci:hunter2-" + "s" * 60 + "@npm.example.com/ failed"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 1, stdout="", stderr=stderr),
    )
    with structlog.testing.capture_logs() as logs:
        build_prep._run_prep("npm", ["npm"], tmp_path, 5, uuid.uuid4(), lambda _reason: None)
    (event,) = [e for e in logs if e["event"] == "prep_failed"]
    assert "hunter2" not in event["stderr"]
    assert "https://***@" in event["stderr"]
    assert len(event["stderr"]) <= 500
