# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source matching guide names the status codes and limits the code has."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from api.v1.admin.source_match import PROBE_RATE_LIMIT
from integrations.bomlens.source_match import KEY_ENV, URL_ENV
from services.license_policy_service import _max_malicious_waive_days, _max_waive_days
from services.operator_alert_rules import PROBLEM_HOLD
from services.source_match_decisions import MAX_AT_ONCE
from services.source_match_items import MAX_HASHED_BYTES
from services.source_match_pause import (
    OTHER_REFS_A_DAY,
    OTHER_REFS_PAUSE_SECONDS,
    PAUSE_SECONDS,
    PLACE_PAUSE_SECONDS,
    PROJECTS_BEFORE_PAUSE,
    SCANS_BEFORE_PLACE_PAUSE,
)
from services.source_match_preview import MAX_INPUT_BYTES, READY_FOR
from services.source_match_registration import MIN_KEY_LENGTH
from services.source_match_retention import KEEP_ENDED_PREVIEWS, MAX_TOTAL_BYTES
from tasks.source_match_result import MAX_QUEUE_BYTES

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
    assert len(answered) == 14
    # The framework lists it for the header, which takes any text.
    answered["DELETE", "/v1/admin/source-match"].remove(422)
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


def _flat(guide: Path) -> str:
    return " ".join(guide.read_text(encoding="utf-8").split())


def test_the_guide_names_the_limits_of_the_test_and_the_alert() -> None:
    assert (PROBE_RATE_LIMIT, PROBLEM_HOLD) == ("6/minute", timedelta(minutes=15))
    en, ko = (_flat(guide) for guide in GUIDES)
    assert "`429` after six tests in a minute" in en and "the pause has lasted 15 minutes" in en
    assert "1분에 여섯 번을 넘으면 `429`" in ko and "중지 상태가 15분 이어지면" in ko


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_guide_names_the_buttons_and_fields_as_the_page_does(language: str) -> None:
    page = json.loads(
        (REPO / f"apps/frontend/src/locales/{language}/admin.json").read_text(encoding="utf-8")
    )["admin"]["source_match"]
    form, action = page["form"], page["action"]
    text = _flat(GUIDES[["en", "ko"].index(language)])
    for name in (
        *(action[key] for key in ("register", "edit", "delete", "save")),
        *(form[key] for key in ("url", "key", "secret_name", "secret_has_key", "apply_to")),
        form["enabled"],
        page["test"]["run"],
    ):
        assert f"**{name}**" in text, name


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_gate_guide_names_the_longest_exceptions(
    guide: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LICENSE_WAIVE_MAX_DAYS", raising=False)
    monkeypatch.delenv("MALICIOUS_WAIVE_MAX_DAYS", raising=False)
    text = _flat(guide.parents[1] / "user-guide" / "merge-gates.md")
    for days, name in (
        (_max_waive_days(), "LICENSE_WAIVE_MAX_DAYS"),
        (_max_malicious_waive_days(), "MALICIOUS_WAIVE_MAX_DAYS"),
    ):
        assert re.search(rf"{days}(?: days|일)? ?\(`{name}`\)", text), name


def test_a_library_named_after_its_repository_is_not_checked_for_vulnerabilities() -> None:
    """What the engine wrote for a scan with OpenSSL 1.1.1w among what it matched:
    the guides say that its vulnerabilities are not looked up."""
    folder = REPO / "apps/backend/tests/fixtures/bomlens-match/matched"
    sbom = json.loads((folder / "demo_1.0.0_bom.json").read_text(encoding="utf-8"))
    report = json.loads((folder / "demo_1.0.0_security.json").read_text(encoding="utf-8"))
    purls = {component.get("purl", "") for component in sbom["components"]}
    checked = {
        finding["PkgIdentifier"]["PURL"].partition("@")[0]
        for result in report["Results"]
        for finding in result.get("Vulnerabilities", [])
    }
    assert "pkg:github/openssl/openssl" in purls
    assert checked and not any(purl.startswith("pkg:github/") for purl in checked)


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_guides_name_the_limits_and_times_of_decisions(guide: Path) -> None:
    text = _flat(guide)
    assert f"{MAX_QUEUE_BYTES // 1024**2} MiB" in text
    assert f"{MAX_INPUT_BYTES // 1024**2} MiB" in text
    assert re.search(rf"{MAX_AT_ONCE}(?: decisions|건)", text)
    user = _flat(guide.parents[1] / "user-guide" / "components-and-licenses.md")
    assert f"{MAX_HASHED_BYTES // 1_000_000} MB" in user
    # Written as a word in English.
    assert READY_FOR == timedelta(days=7) and re.search(r"within seven days|7일 안에", user)
    kept = _flat(guide.parents[1] / "admin-guide" / "data-retention.md")
    assert f"{MAX_TOTAL_BYTES // 1024**3} GiB" in kept
    days = KEEP_ENDED_PREVIEWS.days
    assert f"{days} days after it ended" in kept or f"{days}일 뒤에 결정과 목록" in kept


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_user_guide_names_the_decisions_as_the_screen_does(language: str) -> None:
    words = json.loads(
        (REPO / f"apps/frontend/src/locales/{language}/source_match.json").read_text(
            encoding="utf-8"
        )
    )["review"]
    guide = GUIDES[["en", "ko"].index(language)]
    text = _flat(guide.parents[1] / "user-guide" / "components-and-licenses.md")
    for name in (
        words["title"],
        *words["decision"].values(),
        words["form"]["save"],
        words["bar"]["preview"],
        words["confirm"]["submit"],
        words["confirm"]["ask"],
        words["proposed"],
        words["state"]["recheck"],
    ):
        assert f"**{name}**" in text, name
