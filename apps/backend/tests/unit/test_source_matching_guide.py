# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source matching guide names the status codes and limits the code has."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from integrations.bomlens.source_match import KEY_ENV, URL_ENV
from services.source_match_pause import PAUSE_SECONDS
from services.source_match_registration import MIN_KEY_LENGTH

REPO = Path(__file__).resolve().parents[4]
PAGE = "admin-guide/source-matching.md"
GUIDES = [
    REPO / "docs-site" / "docs" / PAGE,
    REPO / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current" / PAGE,
]


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_table_has_the_codes_of_every_route(guide: Path) -> None:
    from main import app

    told = {
        (method, path): {int(code) for code in codes.split(", ")}
        for method, path, codes in re.findall(
            r"^\| `([A-Z]+) (\S+)` \| ([\d, ]+) \|$", guide.read_text(encoding="utf-8"), re.M
        )
    }
    answered = {
        (method.upper(), path): {int(code) for code in operation["responses"]}
        for path, operations in app.openapi()["paths"].items()
        if "source-match" in path
        for method, operation in operations.items()
    }
    assert len(answered) == 8
    assert told == answered


@pytest.mark.parametrize(
    ("guide", "key_length", "pause"),
    [
        (GUIDES[0], "It needs {} characters or more", "pauses for {} minutes"),
        (GUIDES[1], "{}자 이상이어야 합니다", "매칭을 {}분 동안 일시 중지"),
    ],
    ids=["en", "ko"],
)
def test_the_guide_names_the_values_of_the_code(guide: Path, key_length: str, pause: str) -> None:
    text = " ".join(guide.read_text(encoding="utf-8").split())
    assert key_length.format(MIN_KEY_LENGTH) in text
    assert pause.format(PAUSE_SECONDS // 60) in text
    assert f"{URL_ENV}: https://" in text and f"{KEY_ENV}: " in text
