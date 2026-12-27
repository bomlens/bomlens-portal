# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The dev stack tells its containers where the scan workspace is mounted.

Without ``WORKSPACE_HOST_PATH`` the admin disk page fell back to the production
path, which does not exist there, and showed the workspace as unavailable.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

COMPOSE = Path(__file__).resolve().parents[4] / "docker-compose.dev.yml"


@pytest.mark.parametrize("name", ["backend", "celery-worker", "celery-beat"])
def test_the_workspace_variable_names_the_mounted_directory(name: str) -> None:
    services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
    mounts = {
        source: target
        for source, target, *_ in (
            str(v).split(":") for v in services["backend"]["volumes"]
        )
    }

    assert (
        services[name]["environment"].get("WORKSPACE_HOST_PATH")
        == mounts["scan-workspace"]
    )
