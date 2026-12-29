# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What of the scan workspace a sidecar container sees.

The workspace is a named Docker volume, so the daemon cannot resolve the
worker's own path. A sidecar is given one folder of that volume, at the path
the worker uses for the scan, and nothing else: not another scan's files, and
none of the worker's other volumes.

Giving part of a volume needs Docker Engine 26 (API 1.45). Where it is older, or
``SCAN_WORKSPACE_VOLUME`` is not set, this raises and the executor uses
``worker-build`` instead.

All settings are read at call time (CLAUDE.md core rule #11).
"""

from __future__ import annotations

import os
import subprocess  # noqa: S404 - fixed argument lists, no shell
from pathlib import Path

_SUBPATH_API = (1, 45)


class DockerVolumeError(RuntimeError):
    """The sidecar cannot be given the scan's folder and only that."""


def _workspace_volume() -> str:
    strategy = os.getenv("SCAN_DOCKER_VOLUME_STRATEGY", "named").strip().lower()
    if strategy not in ("", "named"):
        raise DockerVolumeError(
            f"SCAN_DOCKER_VOLUME_STRATEGY={strategy!r} is not supported: a sidecar is given "
            "the scan's own folder of SCAN_WORKSPACE_VOLUME only"
        )
    volume = os.getenv("SCAN_WORKSPACE_VOLUME", "").strip()
    if not volume or any(mark in volume for mark in (",", "=", " ")):
        raise DockerVolumeError("SCAN_WORKSPACE_VOLUME must name the workspace volume")
    return volume


def _workspace_mount() -> Path:
    # Where the worker mounts the workspace volume. Dev mounts at
    # /tmp/trustedoss; prod sets this to /workspace.
    return Path(os.getenv("SCAN_WORKSPACE_MOUNT", "/tmp/trustedoss"))  # noqa: S108 - a mount point


def _require_subpath() -> None:
    asked = ["docker", "version", "--format", "{{.Server.APIVersion}}"]
    try:
        done = subprocess.run(  # noqa: S603 - fixed arguments
            asked, capture_output=True, check=False, timeout=30, text=True
        )
        major, _, minor = done.stdout.strip().partition(".")
        version = (int(major), int(minor))
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise DockerVolumeError("the Docker API version could not be read") from exc
    if version < _SUBPATH_API:
        raise DockerVolumeError(
            f"Docker API {major}.{minor} cannot mount one folder of a volume (needs 1.45)"
        )


def folder_run_args(folder: Path, target: Path) -> list[str]:
    """The ``docker run`` arguments that show ``folder`` of the workspace, and
    nothing else of it, at ``target``."""
    volume = _workspace_volume()
    try:
        inside = folder.relative_to(_workspace_mount())
    except ValueError as exc:
        raise DockerVolumeError(
            "the scan is not under SCAN_WORKSPACE_MOUNT, so its folder cannot be named"
        ) from exc
    if any("," in str(part) for part in (inside, target)) or not inside.parts:
        raise DockerVolumeError("the scan's folder cannot be named")
    _require_subpath()
    return [
        "--mount",
        f"type=volume,source={volume},target={target},volume-subpath={inside.as_posix()}",
    ]


__all__ = ["DockerVolumeError", "folder_run_args"]
