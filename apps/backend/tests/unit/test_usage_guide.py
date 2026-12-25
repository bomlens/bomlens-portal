"""The usage guide (EN and KO) states the limits the code applies."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from services.admin_usage_service import (
    CACHE_AFTER_SECONDS,
    CACHE_SECONDS,
    DEFAULT_MONTHS,
    MAX_MONTHS,
    STAGE_MONTHS,
    STATEMENT_TIMEOUT_MS,
    TOP_PROJECTS,
)

ROOT = Path(__file__).resolve().parents[4]
PAGE = ROOT / "apps/frontend/src/features/admin/usage/AdminUsagePage.tsx"
EN = ROOT / "docs-site/docs/admin-guide/usage.md"
KO = ROOT / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/admin-guide/usage.md"


def _page_value(pattern: str) -> str:
    found = re.search(pattern, PAGE.read_text(encoding="utf-8"))
    assert found, pattern
    return found.group(1)


def _expected(language: str) -> list[str]:
    samples = _page_value(r"MIN_SAMPLES = (\d+);")
    periods = re.findall(r'"(\d+)"', _page_value(r"PERIODS = \[([^\]]*)\]"))
    seconds = STATEMENT_TIMEOUT_MS // 1000
    offered = f"{periods[0]}, {periods[1]}"
    if language == "en":
        return [
            f"takes a second or more is answered again for {int(CACHE_SECONDS)} seconds",
            f"`months` is 1 to {MAX_MONTHS} and {DEFAULT_MONTHS} when left out",
            f"offers {offered} and {periods[2]}",
            f"fewer than {samples} samples",
            f"The {TOP_PROJECTS} projects",
            f"from the most recent {STAGE_MONTHS} months of the period",
            f"stops after {seconds} seconds and the request answers 503",
        ]
    return [
        f"{int(CACHE_AFTER_SECONDS)}초 이상 걸린 보고서는 만든 API 프로세스가 "
        f"{int(CACHE_SECONDS)}초 동안",
        f"`months`는 1부터 {MAX_MONTHS}까지이며 생략하면 {DEFAULT_MONTHS}입니다",
        f"{offered}, {periods[2]}개월",
        f"표본이 {samples}건 미만",
        f"프로젝트 {TOP_PROJECTS}개",
        f"최근 {STAGE_MONTHS}개월",
        f"{seconds}초가 지나면 중단되고 요청은 503",
    ]


@pytest.mark.parametrize(("language", "path"), [("en", EN), ("ko", KO)])
def test_the_guide_states_the_limits(language: str, path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    missing = [claim for claim in _expected(language) if claim not in text]
    assert missing == []
