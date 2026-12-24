# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""`.env.example` must not pin a feature switch to off.

install.sh copies this file to `.env`, and upgrade.sh appends every active line
whose key the operator's `.env` does not have (scripts/lib/env_sync.sh). Neither
rewrites a key that is already there. An active `X_ENABLED=false` therefore
becomes a value on every install, and a later release that turns the switch on
by default does not reach any of them. A commented line documents the switch
and leaves the default to the release.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

#: Released as active lines in 0.30.1 or earlier, so installs already have them.
#: Turning one of these on by default needs an upgrade notice as well.
_ALREADY_RELEASED = {"INTAKE_REQUESTS_ENABLED", "SCANOSS_ENABLED"}

_ACTIVE_OFF = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*_ENABLED)=false\s*$", re.MULTILINE)


def _repo_root() -> Path:
    for candidate in Path(__file__).resolve().parents:
        if (candidate / ".env.example").is_file():
            return candidate
    pytest.skip(".env.example not found above this file (backend-only checkout)")
    raise AssertionError("unreachable")


def test_no_new_switch_is_pinned_off() -> None:
    text = (_repo_root() / ".env.example").read_text(encoding="utf-8")
    assert set(_ACTIVE_OFF.findall(text)) == _ALREADY_RELEASED


def test_an_upgrade_does_not_pin_a_switch_off(tmp_path: Path) -> None:
    """Run the real sync against a `.env` that knows none of the switches."""
    root = _repo_root()
    env = tmp_path / ".env"
    env.write_text("INTAKE_REQUESTS_ENABLED=false\nSCANOSS_ENABLED=false\n", encoding="utf-8")
    subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; env_append_only_sync "$2" "$3"',
            "bash",
            str(root / "scripts/lib/env_sync.sh"),
            str(root / ".env.example"),
            str(env),
        ],
        check=True,
        capture_output=True,
    )
    synced = env.read_text(encoding="utf-8")
    # The sync ran: a key with an active line in the example was appended.
    assert re.search(r"^DATABASE_URL=", synced, re.MULTILINE)
    assert set(_ACTIVE_OFF.findall(synced)) == _ALREADY_RELEASED
