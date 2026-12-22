# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The "Worker CPU limit" step of scripts/upgrade.sh (#568).

It rewrote WORKER_CPU_LIMIT to min(online CPUs, 4) on every run, so a limit an
operator set on purpose was lost at each upgrade. The step is cut out of the
real script by its section markers and run in a temporary directory with its
own .env, so the shell under test is the shipped one.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
UPGRADE_SH = REPO_ROOT / "scripts" / "upgrade.sh"

START = "# 4.5 Worker CPU limit"
END = "# 5. Recreate containers"


def _step() -> str:
    text = UPGRADE_SH.read_text()
    start = text.index(START)
    end = text.index(END, start)
    return text[start:end]


def _host_cpus() -> int:
    out = subprocess.run(
        ["getconf", "_NPROCESSORS_ONLN"], capture_output=True, text=True, timeout=10
    ).stdout.strip()
    return int(out) if out.isdigit() else 4


def _run(tmp_path: Path, env_text: str) -> tuple[str, str]:
    (tmp_path / ".env").write_text(env_text)
    prelude = (
        "set -euo pipefail\n"
        'ok() { printf "ok %s\\n" "$1"; }\n'
        'warn() { printf "warn %s\\n" "$1"; }\n'
        "title() { :; }\n"
    )
    result = subprocess.run(
        ["bash", "-c", prelude + _step()],
        cwd=tmp_path,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return (tmp_path / ".env").read_text(), result.stdout


def _limit(env_text: str) -> list[str]:
    return re.findall(r"^WORKER_CPU_LIMIT=(.*)$", env_text, flags=re.M)


def test_the_step_is_found_in_the_script() -> None:
    assert "WORKER_CPU_LIMIT" in _step()


def test_an_operator_limit_survives_the_upgrade(tmp_path: Path) -> None:
    env_text, out = _run(tmp_path, "SECRET_KEY=x\nWORKER_CPU_LIMIT=1.5\nOTHER=y\n")
    assert _limit(env_text) == ["1.5"], "upgrade.sh replaced the operator's WORKER_CPU_LIMIT"
    assert env_text == "SECRET_KEY=x\nWORKER_CPU_LIMIT=1.5\nOTHER=y\n"
    assert "kept" in out


def test_a_missing_limit_gets_the_host_default(tmp_path: Path) -> None:
    env_text, _ = _run(tmp_path, "SECRET_KEY=x\n")
    assert _limit(env_text) == [str(min(_host_cpus(), 4))]


@pytest.mark.parametrize("value", ["999", "0", "lots", ""])
def test_a_limit_the_host_cannot_give_is_replaced(tmp_path: Path, value: str) -> None:
    """More CPUs than the host has is the case `up` refuses, which is why the
    step exists at all."""
    env_text, out = _run(tmp_path, f"WORKER_CPU_LIMIT={value}\n")
    assert _limit(env_text) == [str(min(_host_cpus(), 4))]
    if value:
        assert f"WORKER_CPU_LIMIT={value} is not a CPU count" in out
