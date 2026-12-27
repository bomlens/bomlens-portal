# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A login left by a killed worker and a killed stage 1, on the compose stack.

Run by ``golden-nightly.yml`` after ``check_compose.py``, with its environment.
Stage 1 makes a Gradle home in its ``/tmp``, as root, in the workspace, whose
``gradle.properties`` links to the scan's copy of the login. Nothing removes
either when the engine worker and the container are both killed while the build
runs. The reaper has to: this kills them, shows that the worker cannot remove
all that is left, and runs the reaper.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import check_compose as compose
import registry_case as case
import run_golden as golden

#: Longer than anything below waits for it.
SLEEPING_BUILD = "\nThread.sleep(30 * 60 * 1000)\n"


def holding(folder: Path, password: str) -> list[str]:
    """The files under ``folder`` with the password, as root sees them."""
    done = subprocess.run(  # noqa: S603
        ["sudo", "grep", "-rlF", "-e", password, str(folder)], capture_output=True, check=False
    )
    return [str(Path(p).relative_to(folder)) for p in done.stdout.decode().splitlines()]


def wait_for(what: str, seconds: int, probe):
    deadline = time.time() + seconds
    while time.time() < deadline:
        found = probe()
        if found:
            return found
        time.sleep(2)
    raise SystemExit(f"FAIL  waited {seconds} s for {what}")


def engine_containers(scan_id: str) -> list[str]:
    listed = compose.output(
        "docker", "ps", "-aq", "--no-trunc",
        "--filter", "label=app.kubernetes.io/part-of=bomlens-engine",
        "--filter", f"name=bomlens-{uuid.UUID(scan_id).hex}-",
    )
    return listed.decode().split()


def in_worker(code: str) -> str:
    text = compose.output("docker-compose", "exec", "-T", "worker-engine", "python", "-c", code)
    return text.decode().strip().splitlines()[-1]


def reclaimed(scan_id: str) -> int:
    """How often the engine worker's log says it reclaimed this scan's copies."""
    log = compose.output("docker-compose", "logs", "--no-color", "worker-engine").decode()
    return sum(
        "bomlens_registry_copies_reclaimed" in line and uuid.UUID(scan_id).hex in line
        for line in log.splitlines()
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--volume", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    user, password = os.environ["REGISTRY_USER"], os.environ["REGISTRY_PASSWORD"]
    case.settings_files(args.settings, args.url, user, password)
    project = args.work / "killed-source"
    case.gradle_project(project, args.url)
    with (project / "build.gradle").open("a", encoding="utf-8") as build:
        build.write(SLEEPING_BUILD)

    token = golden.login(compose.API)
    pid, body = compose.from_git(token, "registry-killed", project), compose.of_ref(compose.BRANCH)
    status, answer, _ = golden._req(
        "POST", f"{compose.API}/v1/projects/{pid}/scans", token=token, json_body=body
    )
    compose.check(status in (200, 201, 202), f"killed: the scan was accepted (HTTP {status})")
    scan_id = json.loads(answer)["id"]
    folder = args.volume / scan_id

    def in_tmp() -> list[str]:
        """Stage 1's Gradle settings: a link, which a search for the password skips."""
        found = subprocess.run(  # noqa: S603
            ["sudo", "find", str(folder / "bomlens"), "-path", "*/tmp-*",
             "-type", "l", "-name", "gradle.properties"], capture_output=True, check=False,
        )
        return [str(Path(p).relative_to(folder)) for p in found.stdout.decode().splitlines()]

    wait_for("the Gradle settings in stage 1's /tmp", 600, in_tmp)
    worker = compose.output("docker-compose", "ps", "-q", "worker-engine").decode().split()[0]
    # The worker first: alive, it would see the container end and clean up.
    for container in (worker, *engine_containers(scan_id)):
        subprocess.run(["docker", "kill", container], check=False)  # noqa: S603
    left = holding(folder, password)
    compose.check(
        any(n.startswith(f"{compose.COPIES}/") for n in left),
        f"killed: the login is still there {left}",
    )
    compose.check(bool(in_tmp()), "killed: and so are the Gradle settings in /tmp")

    status, _, _ = golden._req("POST", f"{compose.API}/v1/scans/{scan_id}/cancel", token=token)
    compose.check(status < 300, f"killed: the scan was cancelled (HTTP {status})")
    subprocess.run(["docker", "start", worker], check=True)  # noqa: S603
    wait_for("the engine worker", 180, lambda: subprocess.run(  # noqa: S603
        ["docker-compose", "exec", "-T", "worker-engine", "true"], check=False
    ).returncode == 0)
    alone = in_worker(
        "from pathlib import Path; from core.config import workspace_root; "
        "from integrations.bomlens.registry_files import remove; "
        f"print(remove(Path(workspace_root()) / '{scan_id}'))"
    )
    compose.check(alone == "False", f"killed: the worker alone cannot remove it ({alone})")
    compose.check(bool(in_tmp()), "killed: and the Gradle settings are still there")

    # Past the time a cancelled scan's own worker may still need.
    aged = compose.output(
        "docker-compose", "exec", "-T", "postgres", "sh", "-c",
        "psql -U $POSTGRES_USER $POSTGRES_DB -c \"UPDATE scans SET completed_at = "
        f"now() - interval '1 hour' WHERE id = '{scan_id}'\"",
    )
    compose.check(b"UPDATE 1" in aged, "killed: the scan's end was moved back")
    # The copies were made before that, and their folder's time is read as the
    # reaper's last attempt.
    compose.output("sudo", "touch", "-d", "2 hours ago", str(folder / compose.COPIES))
    # The guide's command. It runs in the worker, whose log says who removed it.
    compose.output(
        "docker-compose", "exec", "-T", "worker-engine",
        "celery", "-A", "tasks.celery_app", "call", "trustedoss.bomlens_engine_reaper",
    )
    wait_for("the reaper to say that it removed the copies", 180, lambda: reclaimed(scan_id))
    compose.check(reclaimed(scan_id) == 1, "killed: the reaper removed the copies, once")
    compose.check(not engine_containers(scan_id), "killed: no container of the scan is left")
    compose.check(holding(folder, password) == [], "killed: the login is gone")
    listed = compose.output("sudo", "find", str(folder), "-maxdepth", "2").decode()
    compose.check(
        "/tmp-" not in listed and compose.COPIES not in listed,
        "killed: neither the containers' /tmp nor the copies' folder is left",
    )
    print(f"\n{len(compose.failures)} failure(s)")
    for what in compose.failures:
        print("  -", what)
    return 1 if compose.failures else 0


if __name__ == "__main__":
    sys.exit(main())
