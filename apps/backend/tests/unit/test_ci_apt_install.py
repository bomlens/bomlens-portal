# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/ci/apt-install.sh: a download that hangs is cut off and repeated.

The script runs for real with stand-ins for ``sudo`` and ``apt-get`` on the
PATH, so nothing is installed. ``timeout`` is the real one.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[4]
SCRIPT = REPO / "scripts" / "ci" / "apt-install.sh"
WORKFLOWS = REPO / ".github" / "workflows"

APT = """#!/usr/bin/env bash
echo "$*" >> "$APT_LOG"
step=install-only
case " $* " in *" update "*) step=update ;; *" --download-only "*) step=--download-only ;; esac
[ "$step" = "$APT_BAD_STEP" ] || exit 0
echo "$step" >> "$APT_LOG.steps"
count=$(wc -l < "$APT_LOG.steps")
[ "$count" -gt "$APT_BAD_TIMES" ] && exit 0
[ "$APT_HOW" = hang ] && exec sleep 60
exit 100
"""


def _run(
    tmp_path: Path, *packages: str, step: str = "none", times: int = 0, how: str = "fail"
) -> tuple[subprocess.CompletedProcess[str], list[str], float]:
    for name, body in (("sudo", '#!/usr/bin/env bash\nexec "$@"\n'), ("apt-get", APT)):
        path = tmp_path / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
    log = tmp_path / "apt.log"
    log.touch()
    started = time.monotonic()
    done = subprocess.run(
        ["bash", str(SCRIPT), *packages],
        env={
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "APT_LOG": str(log),
            "APT_BAD_STEP": step,
            "APT_BAD_TIMES": str(times),
            "APT_HOW": how,
            "APT_ATTEMPT_SECONDS": "1",
            "APT_PAUSE_SECONDS": "0",
        },
        capture_output=True,
        text=True,
        timeout=50,
        check=False,
    )
    calls = [re.sub(r"-o \S+ ", "", line) for line in log.read_text().splitlines()]
    return done, calls, time.monotonic() - started


UPDATE = "update"
DOWNLOAD = "install -y --no-install-recommends --download-only shellcheck"
INSTALL = "install -y --no-install-recommends shellcheck"


def test_a_good_mirror_needs_one_attempt(tmp_path: Path) -> None:
    done, calls, _ = _run(tmp_path, "shellcheck")
    assert done.returncode == 0, done.stderr
    assert calls == [UPDATE, DOWNLOAD, INSTALL]


@pytest.mark.parametrize("how", ["hang", "fail"])
@pytest.mark.parametrize(
    ("step", "expected"),
    [
        ("update", [UPDATE, UPDATE, DOWNLOAD, INSTALL]),
        ("--download-only", [UPDATE, DOWNLOAD, UPDATE, DOWNLOAD, INSTALL]),
    ],
)
def test_a_download_that_hangs_or_fails_is_repeated(
    tmp_path: Path, how: str, step: str, expected: list[str]
) -> None:
    done, calls, seconds = _run(tmp_path, "shellcheck", step=step, times=1, how=how)
    assert done.returncode == 0, done.stderr
    assert calls == expected
    assert seconds < 30


def test_it_gives_up_after_three_attempts(tmp_path: Path) -> None:
    done, calls, _ = _run(tmp_path, "shellcheck", step="update", times=99, how="hang")
    assert done.returncode == 1
    assert calls == [UPDATE] * 3
    assert "apt could not download shellcheck in 3 attempts" in done.stderr


def test_a_failed_install_is_not_repeated(tmp_path: Path) -> None:
    done, calls, _ = _run(tmp_path, "shellcheck", step="install-only", times=99)
    assert done.returncode == 100
    assert calls == [UPDATE, DOWNLOAD, INSTALL]


def test_it_needs_a_package(tmp_path: Path) -> None:
    done, calls, _ = _run(tmp_path)
    assert (done.returncode, calls) == (2, [])


def test_the_workflows_download_packages_through_the_script() -> None:
    direct = [
        f"{path.name}:{number}"
        for path in sorted(WORKFLOWS.glob("*.yml"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(r"\bapt(-get)?\s+(-\S+\s+)*(update|install)\b", line.split(" #")[0])
        and not line.lstrip().startswith("#")
    ]
    assert direct == []
