# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/lib/build_worker.sh, and that upgrade and install ask it in time."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
DOCKER = """#!/bin/sh
echo "$*" >>"$LOG"
case "$1 $2" in
  "network inspect") exit "$HAS" ;;
  "network create")
    [ "$MAKES" = 0 ] || echo "all predefined address pools have been fully subnetted" >&2
    exit "$MAKES" ;;
esac
"""


def _run(tmp_path: Path, call: str, has: str = "1", makes: str = "0") -> tuple[int, str, list[str]]:
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text(DOCKER)
    docker.chmod(0o755)
    log = tmp_path / "log"
    log.touch()
    done = subprocess.run(
        ["bash", "-euc", f'source "{ROOT}/scripts/lib/build_worker.sh"; {call}'],
        cwd=tmp_path,
        env={"PATH": f"{docker.parent}:/usr/bin:/bin", "LOG": str(log), "HAS": has, "MAKES": makes},
        capture_output=True,
        text=True,
        check=False,
    )
    return done.returncode, done.stderr, log.read_text().splitlines()


def test_a_network_that_is_there_is_left_alone(tmp_path: Path) -> None:
    code, said, asked = _run(tmp_path, "check_build_network", has="0")
    assert (code, said, asked) == (0, "", ["network inspect trustedoss-scan-build"])


def test_a_network_that_can_be_made_is_made_and_removed(tmp_path: Path) -> None:
    code, said, asked = _run(tmp_path, "check_build_network")
    assert (code, said) == (0, "")
    made = asked[1].split()[-1]
    assert made.startswith("trustedoss-scan-build-check-")
    assert asked[1:] == [f"network create {made}", f"network rm {made}"]


def test_no_room_for_a_network_is_an_error_that_says_what_to_do(tmp_path: Path) -> None:
    code, said, _ = _run(tmp_path, "check_build_network", makes="1")
    assert code == 1
    assert "fully subnetted" in said and "default-address-pools" in said


@pytest.mark.parametrize(
    ("text", "told"),
    [
        ("services:\n  worker-scan:\n    environment: {}\n", True),
        ("services:\n  worker-scan: {}\n  worker-build: {}\n", False),
        ("services:\n  backend: {}\n", False),
        ("services:\n    worker-scan:\n        environment: {}\n", True),
        ('services:\n  "worker-scan" : {}\n', True),
        ("services:\n    worker-scan: {}\n    worker-build: {}\n", False),
        ("services:\n  # worker-scan: {}\n  backend: {}\n", False),
    ],
)
def test_an_override_for_the_scan_worker_alone_is_named(
    text: str, told: bool, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.override.yml").write_text(text)
    code, said, _ = _run(
        tmp_path, "check_build_override -f docker-compose.yml -f docker-compose.override.yml"
    )
    assert code == 0
    assert ("docker-compose.override.yml changes worker-scan" in said) is told


@pytest.mark.parametrize(
    ("script", "first"),
    [
        ("upgrade.sh", '\ndocker-compose "${COMPOSE_ARGS[@]}" stop\n'),
        ("install.sh", '\n$DC "${COMPOSE_ARGS[@]}" up -d postgres redis backend\n'),
    ],
)
def test_the_scripts_ask_before_they_stop_or_start_anything(script: str, first: str) -> None:
    text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
    assert text.count(first) == 1
    assert 0 < text.index("\ncheck_build_network || fail") < text.index(first)
