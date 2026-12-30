# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source matching guide names the status codes and limits the code has."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from integrations.bomlens.source_match import KEY_ENV, URL_ENV
from services.source_match_pause import (
    OTHER_REFS_A_DAY,
    OTHER_REFS_PAUSE_SECONDS,
    PAUSE_SECONDS,
    PLACE_PAUSE_SECONDS,
    PROJECTS_BEFORE_PAUSE,
    SCANS_BEFORE_PLACE_PAUSE,
)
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
    ("guide", "key_length", "pause", "place", "others"),
    [
        (
            GUIDES[0],
            "It needs {} characters or more",
            "For all projects, for {} minutes",
            "For one branch or change request, for a day",
            ("For everything in a project but its default branch, for a day", "more than ten"),
        ),
        (
            GUIDES[1],
            "{}자 이상이어야 합니다",
            "모든 프로젝트, {}분",
            "한 브랜치나 변경 요청, 하루",
            ("기본 브랜치를 뺀 프로젝트 전체, 하루", "24시간 안에 10회를 넘었을 때"),
        ),
    ],
    ids=["en", "ko"],
)
def test_the_guide_names_the_values_of_the_code(
    guide: Path, key_length: str, pause: str, place: str, others: tuple[str, str]
) -> None:
    text = " ".join(guide.read_text(encoding="utf-8").split())
    assert key_length.format(MIN_KEY_LENGTH) in text
    assert pause.format(PAUSE_SECONDS // 60) in text
    assert place in text and all(said in text for said in others)
    # Written as words in both.
    assert (PROJECTS_BEFORE_PAUSE, SCANS_BEFORE_PLACE_PAUSE) == (3, 3)
    assert PLACE_PAUSE_SECONDS == OTHER_REFS_PAUSE_SECONDS == 24 * 3600
    assert OTHER_REFS_A_DAY == 10
    assert f"{URL_ENV}: https://" in text and f"{KEY_ENV}: " in text
