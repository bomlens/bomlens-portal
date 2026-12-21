# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deprecation notice for the deployment default connection (unit 4-24).

``GITHUB_TOKEN`` and ``GITLAB_TOKEN`` (and their ``TRUSTEDOSS_`` spellings)
are the deployment default connection: one identity for every project's PR
comment. Stored code host connections (unit 4-07) already post commit
statuses; PR comments still use only the environment token. The 0.32.0
release announces that a later release moves PR comments to stored
connections and removes the variables. The notice is a log line at startup,
only while ``GATE_FIELD_REFLECTS_EXCEPTIONS`` (the 0.32.0 switch) is on, and
only for a host that already has a stored connection, which is where the
PR comment will move. A deployment with only the token is told by the
release note and the docs, not by a warning on every start.
"""

from __future__ import annotations

import os
from urllib.parse import urlsplit

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import gate_field_reflects_exceptions_enabled
from models import VcsConnection
from services.sca_comment import GITHUB_API_BASE, gitlab_api_base

log = structlog.get_logger("startup")

#: Host kind -> the environment variables of its deployment default, in the
#: order ``api.v1.policy_gate`` reads them.
TOKEN_VARIABLES: dict[str, tuple[str, str]] = {
    "github": ("GITHUB_TOKEN", "TRUSTEDOSS_GITHUB_TOKEN"),
    "gitlab": ("GITLAB_TOKEN", "TRUSTEDOSS_GITLAB_TOKEN"),
}


def _host(url: str) -> str:
    return urlsplit(url).hostname or ""  # already lowercased


def _default_api_base(host_kind: str) -> str:
    return gitlab_api_base() if host_kind == "gitlab" else GITHUB_API_BASE


async def warn_deployment_default_tokens(session: AsyncSession) -> list[str]:
    """Log one warning per environment token whose host has a stored
    connection, and return the variable names warned about. Reads only;
    never raises for a missing token."""
    if not gate_field_reflects_exceptions_enabled():
        return []
    warned: list[str] = []
    for host_kind, names in TOKEN_VARIABLES.items():
        name = next((n for n in names if os.getenv(n)), None)
        if name is None:
            continue
        host = _host(_default_api_base(host_kind))
        stored = (
            await session.execute(
                select(VcsConnection.api_base_url).where(VcsConnection.host_kind == host_kind)
            )
        ).scalars()
        if not any(_host(url) == host for url in stored):
            continue
        warned.append(name)
        log.warning(
            "vcs.deployment_default_token_deprecated",
            variable=name,
            host=host,
            detail=(
                f"{name} (the deployment default connection) is deprecated. A code host "
                f"connection for {host} is stored, and commit statuses already use it. "
                f"PR comments still use {name} until a later release moves them to "
                "stored connections, so keep it set until that release."
            ),
        )
    return warned


__all__ = ["TOKEN_VARIABLES", "warn_deployment_default_tokens"]
