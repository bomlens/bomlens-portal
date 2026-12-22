# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The Korean and English text on a code host, the violation list and the
links (stage 4, unit 4-19)."""

from __future__ import annotations

import unicodedata
import uuid

import pytest

from core.config import host_text_language
from services.gate_checks import Violation
from services.gate_verdict_posting import plan_status
from services.host_text import (
    TEXT,
    TOP_VIOLATIONS,
    Links,
    clean,
    job_log_summary,
    verdict_links,
    violation_lines,
)
from services.portal_urls import gate_findings_url
from services.sca_comment import CommitStatusNote, build_pr_comment_markdown
from tests.unit.test_gate_verdict_host_output import PROJECT, VERDICT, _gate_result, _summary
from tests.unit.test_gate_verdict_posting import gate


@pytest.mark.parametrize(
    ("value", "language"),
    [(None, "en"), ("", "en"), ("en", "en"), (" KO ", "ko"), ("fr", "en"), ("kor", "en")],
)
def test_the_language_setting(
    monkeypatch: pytest.MonkeyPatch, value: str | None, language: str
) -> None:
    if value is None:
        monkeypatch.delenv("HOST_TEXT_LANGUAGE", raising=False)
    else:
        monkeypatch.setenv("HOST_TEXT_LANGUAGE", value)
    assert host_text_language() == language


def test_both_languages_hold_the_same_keys_and_placeholders() -> None:
    import re

    assert set(TEXT["en"]) == set(TEXT["ko"])
    for key, english in TEXT["en"].items():
        assert set(re.findall(r"\{(\w+)\}", english)) == set(
            re.findall(r"\{(\w+)\}", TEXT["ko"][key])
        ), key


def test_the_korean_description_fits_the_limit_of_each_host() -> None:
    checks = [
        gate(n, "violation", blocking=12) for n in ("sca", "sast", "iac", "dast", "container")
    ]
    short = plan_status([gate(state="violation", blocking=3)], language="ko")
    assert short.description == "차단: sca critical 이상 3건"
    for limit in (40, 140, 255):
        plan = plan_status(checks, [413], limit, "ko")
        assert len(plan.description) <= limit
        assert plan.description.startswith("차단: sca")


def test_a_value_cannot_add_a_line_a_command_or_markup() -> None:
    dirty = "a\n::error::x\r##[group]`[l](http://e)` \u202eb\u2028c::::d"
    cleaned = clean(dirty)
    assert "\n" not in cleaned and "\r" not in cleaned
    assert "::" not in cleaned and "##[" not in cleaned and "`" not in cleaned
    assert "\u202e" not in cleaned and "\u2028" not in cleaned
    assert len(clean("x" * 500)) == 120


@pytest.mark.parametrize(
    "value", ["##[error]x", "###[error]x", "#######[error]x", "`##\u202e#[error]x"]
)
def test_a_longer_run_of_hashes_leaves_no_runner_command(value: str) -> None:
    """Replacing ##[ once turned ###[ into ##[."""
    cleaned = clean(value)
    assert "##[" not in cleaned
    assert cleaned.endswith("#[error]x")


def test_the_list_names_each_finding_and_counts_the_rest() -> None:
    found = [Violation("sca", "critical", "CVE-1 a@1"), Violation("sast", "high", "r1 f.py:3")]
    assert violation_lines(found, 4, "en") == [
        "Most severe findings:",
        "  [critical] sca: CVE-1 a@1",
        "  [high] sast: r1 f.py:3",
        "  and 4 more",
    ]
    assert violation_lines(found, 0, "en")[-1] == "  [high] sast: r1 f.py:3"
    assert violation_lines([], 3, "en") == []


def test_the_markdown_list_keeps_values_inside_code_spans() -> None:
    found = [Violation("sast", "high", "@team`<img>` [x](https://evil.example)")]
    [_, line] = violation_lines(found, 0, "en", code_spans=True)
    assert line.count("`") == 2 and line.endswith("`")


def test_the_exception_link_filters_the_gate_of_the_worst_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example.com")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    checks = [gate("sca"), gate("iac", "violation", blocking=1)]
    worst = [Violation("iac", "critical", "r")]
    links = verdict_links(PROJECT, VERDICT, checks, worst)
    assert links.exception == (
        f"https://portal.example.com/projects/{PROJECT}"
        "?tab=devsecops&view=findings&gate_check=iac&gate_severity=critical"
    )
    assert links.exception_check == "iac"
    assert verdict_links(PROJECT, VERDICT, checks, []).exception is None
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    assert verdict_links(PROJECT, VERDICT, checks, worst).exception is None


def test_the_exception_link_is_https_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "http://portal.example.com")
    assert gate_findings_url(uuid.uuid4(), "sca", ("critical",)) is None


def test_the_job_log_in_korean(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = job_log_summary(
        language="ko",
        overall="fail",
        target_state="failure",
        posted=True,
        checks=[gate(state="violation", blocking=2)],
        violations=[Violation("sca", "critical", "CVE-1 a@1")],
        remaining=1,
        links=Links("https://p/v", "https://p/e", "sca"),
    )
    assert lines == [
        "=== BomLens Portal 게이트 판정 ===",
        "게이트가 실패해도 이 잡은 실패하지 않습니다. 결과는 커밋 상태에서 확인하세요.",
        "전체: fail (커밋 상태: failure, 게시: true)",
        "  sca: violation [block] 차단 대상=2",
        "심각도가 높은 탐지 결과:",
        "  [critical] sca: CVE-1 a@1",
        "  그 밖에 1건",
        "게이트 판정 상세: https://p/v",
        "예외 신청(sca 게이트의 탐지 결과): https://p/e",
        "=" * 35,
    ]


def _note() -> CommitStatusNote:
    return CommitStatusNote(
        target_state="failure",
        description="차단: sca critical 이상 1건",
        delivery_state="posted",
        verdict_url="https://p/v",
        violations=(Violation("sca", "critical", "CVE-1 a@1"),),
        remaining=2,
        exception_url="https://p/e",
        exception_check="sca",
    )


def test_the_korean_comment_has_the_verdict_list_and_both_links() -> None:
    summary = _summary(_note())
    summary = type(summary)(**{**summary.__dict__, "language": "ko"})
    body = build_pr_comment_markdown(gate_result=_gate_result(), summary=summary)
    assert "## BomLens Portal SCA 보고서" in body
    assert "**커밋 상태**: **실패**. 차단: sca critical 이상 1건" in body
    assert "- [critical] sca: `CVE-1 a@1`\n- 그 밖에 2건" in body
    assert (
        "[게이트 판정 상세](https://p/v)  \n[예외 신청(sca 게이트의 탐지 결과)](https://p/e)"
        in body
    )
    assert "**게이트**: **PASS**" in body and "### 취약점" in body and "- 치명: 0" not in body
    assert "- [!] **치명**: 0" in body


def test_the_top_list_is_five() -> None:
    assert TOP_VIOLATIONS == 5


def test_a_finding_of_a_gate_that_was_not_evaluated_gets_no_exception_link(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example.com")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    links = verdict_links(PROJECT, VERDICT, [gate("sca")], [Violation("iac", "critical", "r")])
    assert links.verdict and links.exception is None and links.exception_check is None


def test_a_value_is_composed_before_it_is_cut() -> None:
    decomposed = unicodedata.normalize("NFD", "é" * 8)
    assert clean(decomposed, 10) == "é" * 8
    assert clean(unicodedata.normalize("NFD", "é" * 12), 10) == "é" * 7 + "..."


def test_the_cut_keeps_a_mark_with_its_character() -> None:
    # No composed form exists for x with a circumflex: 2 code points each.
    marked = "x\u0302" * 8
    assert clean(marked, 10) == "x\u0302" * 3 + "..."
