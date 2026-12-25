# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Worker boot hook: say that registry settings files reach the scanned projects.

NOT a Celery task. It has to be in ``celery_app``'s import list, or the handler
never registers.

A file under ``integrations.bomlens.registry_files.ENGINE_REGISTRY_DIR`` is
used because it is there; no switch turns it on. Its credentials are then
readable by the code of every registered repository the engine scans
(:mod:`services.engine_login`), so the worker that has the files says
so once, when it starts. Only the engine worker has the mount; the others find
nothing and stay silent.
"""

from __future__ import annotations

from typing import Any

import structlog
from celery.signals import worker_ready

from integrations.bomlens import registry_files

log = structlog.get_logger("tasks.engine_registry_boot")


def warn_about_registry_files() -> list[str]:
    """Log the mounted files' roles, never their content; the roles logged."""
    roles = registry_files.present_roles()
    if roles:
        log.warning(
            "bomlens_registry_files_in_use",
            roles=roles,
            detail=(
                "source scans of a registered repository's branches, tags and own pull requests "
                "get these files, and the scanned project's build can read them. Use a "
                "read-only account made for scans, with a token you can rotate."
            ),
        )
    return roles


@worker_ready.connect  # type: ignore[misc]
def _on_worker_ready(sender: Any | None = None, **_: Any) -> None:
    warn_about_registry_files()


__all__ = ["_on_worker_ready", "warn_about_registry_files"]
