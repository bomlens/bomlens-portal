# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the install and upgrade scripts print about a screen exists."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[4]


@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
def test_the_printed_screens_are_routes_of_the_app(script: str) -> None:
    text = (_REPO / "scripts" / script).read_text("utf-8")
    router = (_REPO / "apps/frontend/src/router.tsx").read_text("utf-8")
    printed = [line for line in text.splitlines() if re.match(r"\s*(note|ok|warn)\s", line)]
    assert printed

    screens = {name for line in printed for name in re.findall(r"/admin/([a-z-]+)", line)}
    assert "health" in screens
    for name in screens:
        assert f'<Route path="{name}"' in router, name
    # A work-item number means nothing to the person installing.
    assert [line for line in printed if re.search(r"W\d+-#", line)] == []
