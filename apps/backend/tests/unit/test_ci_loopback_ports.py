# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/ci/loopback-ports.yml repeats docker-compose.yml's network.

A later compose file replaces a network definition whole, so an option added to
docker-compose.yml alone would be missing in every CI stack that includes it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
BINDING = "com.docker.network.bridge.host_binding_ipv4"


def _networks(name: str) -> dict[str, Any]:
    networks: dict[str, Any] = yaml.safe_load((REPO_ROOT / name).read_text())["networks"]
    return networks


def test_the_ci_file_adds_the_binding_and_nothing_else() -> None:
    production = _networks("docker-compose.yml")["trustedoss"]
    assert "driver_opts" not in production, "merge the new options into loopback-ports.yml"
    ci = _networks("scripts/ci/loopback-ports.yml")
    assert ci == {"trustedoss": {**production, "driver_opts": {BINDING: "127.0.0.1"}}}


def test_the_job_for_separate_roles_runs_the_three_steps_in_order() -> None:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/upgrade-uat.yml").read_text())
    runs = "\n".join(s.get("run", "") for s in workflow["jobs"]["separate-roles"]["steps"])
    at = [
        runs.index(f"separate-roles-upgrade.sh {step} ") for step in ("install", "through", "head")
    ]
    assert at == sorted(at)
    script = (REPO_ROOT / "scripts/ci/separate-roles-upgrade.sh").read_text()
    block = next(
        line.split("=", 1)[1] for line in script.splitlines() if line.startswith("GUIDE_BLOCK=")
    )
    guide = (REPO_ROOT / "docs-site/docs/installation/upgrade.md").read_text()
    assert guide.count(f"id={block} ") == 1
