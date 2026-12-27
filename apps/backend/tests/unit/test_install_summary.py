# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The closing lines of scripts/install.sh print the address as plain text.

``ok`` passes its argument to ``printf`` as data, so a colour variable put into
the message came out as the characters ``\\033[1m`` around the address.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[4] / "scripts" / "install.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")


def _block(lines: list[str], first: str, last: str) -> str:
    start = next(i for i, line in enumerate(lines) if line.startswith(first))
    end = next(
        i for i, line in enumerate(lines) if i >= start and line.startswith(last)
    )
    return "\n".join(lines[start : end + 1])


def test_the_address_line_carries_no_literal_escape_codes() -> None:
    assert BASH is not None
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    program = "\n".join(
        [
            "set -euo pipefail",
            _block(lines, "GREEN=", "title()"),
            'public_url="https://oss.example.com"',
            'admin_email="admin@example.com"',
            _block(lines, 'title "Installation complete"', 'note "Admin panel:'),
        ]
    )
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-c", program], check=True, capture_output=True, text=True
    )

    assert "running at: https://oss.example.com\n" in done.stdout
    assert "\\033" not in done.stdout
