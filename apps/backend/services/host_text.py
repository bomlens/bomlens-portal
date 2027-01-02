# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The words the portal writes on a code host, in English or Korean, and the
job log summary (stage 4, unit 4-19).

Gate names, severities and finding values stay as they are in both
languages; the blockers of a gate are written in words (unit 4-22a). Finding
values come from scan reports, so :func:`clean` takes out what a terminal, a
job log or a comment would act on."""

from __future__ import annotations

import re
import unicodedata
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from core.config import security_finding_states_enabled
from services.gate_checks import WORST_FIRST, CheckResult, Violation, counts_against
from services.portal_urls import gate_findings_url, gate_verdict_url

#: Findings named one by one; the rest are counted.
TOP_VIOLATIONS = 5

#: Longest finding value shown.
VALUE_MAX = 120

TEXT: dict[str, dict[str, str]] = {
    "en": {
        "blocked": "Blocked",
        "waiting": "Waiting",
        "passed": "Passed",
        "warning": "Warning",
        "observed": "Observe mode, not enforced: {count} gate(s) would block",
        "released": "{count} released by exception",
        "blocker_forbidden_license": "forbidden license",
        "blocker_epss": "EPSS",
        "blocker_kev": "KEV",
        "blocker_eol": "end of life",
        "blocker_incomplete_scan": "incomplete scan",
        "blocker_malicious": "malicious package",
        "blocker_too_many_refs": "asked for as more refs than can be judged",
        "blocker_source_match_unverified": "library of an earlier source match",
        "source_match_unconfirmed": "source match not confirmed",
        "source_match_hidden_by_declaration": "matched library hidden by a declared package",
        "source_match_excluded_by_decision": "library left out by a source match review",
        "source_match_decision_not_applied": "library of a decision this scan did not use",
        "source_match_release_pending": "source match evidence waiting to be released",
        "source_match_title_unconfirmed": "Source match not confirmed",
        "source_match_title_hidden_by_declaration": (
            "Matched libraries hidden by a declared package"
        ),
        "source_match_title_excluded_by_decision": (
            "Libraries left out by a source match review"
        ),
        "source_match_title_decision_not_applied": (
            "Libraries of a decision this scan did not use"
        ),
        "source_match_title_release_pending": "Source match evidence waiting to be released",
        "source_match_blocking": "Libraries of an earlier match that still block this build:",
        "source_match_no_evidence": "There is no earlier match to judge this scan on.",
        "source_match_nothing": "Nothing an earlier match found blocks this build.",
        "source_match_forbidden": "forbidden license {names}",
        "source_match_cves": "critical {names}",
        "source_match_malicious": "known-malicious package",
        "source_match_from": "scan of {date}",
        "source_match_resolve_unconfirmed": (
            "To resolve: scan again once the match service answers, or add an exception for "
            "the license or package, or record a verdict on a CVE that the project's "
            "vulnerabilities list. An exception needs no new scan."
            " Matching can pause for up to a day after repeated failures."
        ),
        "source_match_resolve_hidden_by_declaration": (
            "To resolve: remove the copy from the source and scan again, or add an exception "
            "for the license or package, or record a verdict on a CVE that the project's "
            "vulnerabilities list. An exception needs no new scan."
        ),
        "source_match_resolve_excluded_by_decision": (
            "To resolve: preview the decisions about the library again and confirm them, or "
            "take them back, and scan again, or add an exception for the license or package. "
            "An exception needs no new scan."
        ),
        "source_match_resolve_decision_not_applied": (
            "To resolve: preview the decisions of the branch again and confirm them, or take "
            "the decision about the library back, and scan again, or add an exception for the "
            "license or package, or record a verdict on a CVE that the project's "
            "vulnerabilities list. An exception needs no new scan."
        ),
        "source_match_resolve_release_pending": (
            "To resolve: ask a group administrator to release the evidence of the earlier "
            "match, or add an exception for the license or package, or record a verdict on "
            "a CVE that the project's vulnerabilities list. None of them needs a new scan."
        ),
        "upload_refused": "Upload refused: HTTP {codes}",
        "scope_excluded": "Scope-excluded components left out: {count}",
        "no_evidence": (
            "no finished scan or upload of this commit; "
            "scan or upload, then run the pipeline again"
        ),
        "evidence_removed": (
            "Blocked: the scan or runs this verdict was judged on were removed; "
            "run the pipeline again"
        ),
        "more": " +{count} more",
        "at_or_above": "{count} at or above {severity}",
        "priority_at_or_above": "{count} at priority {priority} or above",
        "priority": "priority {priority}",
        "violation": "violation",
        "no_run": "no completed run",
        "processing": "in progress",
        "priority_pending": "{count} finding(s) waiting for a priority",
        "priority_unavailable": "{count} finding(s) without a priority to judge",
        "other_commit": "scan does not record this commit",
        "log_title": "=== BomLens Portal gate verdict ===",
        "log_note": (
            "This job does not fail on a failing gate; read the result on the commit status."
        ),
        "log_overall": "Overall: {overall} (commit status: {state}, posted: {posted})",
        "log_gate": "  {check}: {state} [{mode}] blocking={count}",
        "violations": "Most severe findings:",
        "remaining": "and {count} more",
        "details": "Gate verdict details",
        "exception": "Request an exception (findings of the {check} gate)",
        "commit_status": "Commit status",
        "status_success": "PASSED",
        "status_failure": "FAILED",
        "status_pending": "PENDING",
        "status_error": "ERROR",
        "unconfirmed": " (not confirmed on the code host)",
        "report_title": "SCA Report",
        "gate": "Gate",
        "reason": "Reason",
        "components": "Components scanned",
        "vulnerabilities": "Vulnerabilities",
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "released_left_out": "Released by an approved exception, not counted above: {count}",
        "licenses": "Licenses",
        "allowed": "Allowed",
        "conditional": "Conditional",
        "forbidden": "Forbidden",
        "upgrades": "Recommended upgrades",
        "direct": " (direct)",
        "full_report": "View full report",
    },
    "ko": {
        "blocked": "차단",
        "waiting": "대기",
        "passed": "통과",
        "warning": "경고",
        "observed": "관찰 모드(적용 안 함): 차단 대상 게이트 {count}개",
        "released": "예외로 해제 {count}건",
        "blocker_forbidden_license": "금지 라이선스",
        "blocker_epss": "EPSS",
        "blocker_kev": "KEV",
        "blocker_eol": "지원 종료",
        "blocker_incomplete_scan": "불완전한 스캔",
        "blocker_malicious": "악성 패키지",
        "blocker_too_many_refs": "판정할 수 있는 것보다 많은 ref로 요청함",
        "blocker_source_match_unverified": "이전 소스 매칭에서 찾은 라이브러리",
        "source_match_unconfirmed": "소스 매칭을 확인하지 못함",
        "source_match_hidden_by_declaration": "선언된 패키지에 가려진 매칭 라이브러리",
        "source_match_excluded_by_decision": "소스 매칭 검토에서 뺀 라이브러리",
        "source_match_decision_not_applied": "이 스캔에 반영하지 않은 결정의 라이브러리",
        "source_match_release_pending": "소스 매칭 근거 해제 대기",
        "source_match_title_unconfirmed": "소스 매칭을 확인하지 못함",
        "source_match_title_hidden_by_declaration": "선언된 패키지에 가려진 매칭 라이브러리",
        "source_match_title_excluded_by_decision": "소스 매칭 검토에서 뺀 라이브러리",
        "source_match_title_decision_not_applied": "이 스캔에 반영하지 않은 결정의 라이브러리",
        "source_match_title_release_pending": "소스 매칭 근거 해제 대기",
        "source_match_blocking": "이전 매칭에서 찾았고 지금도 이 빌드를 막는 라이브러리:",
        "source_match_no_evidence": "이 스캔을 대신 판정할 이전 매칭이 없습니다.",
        "source_match_nothing": "이전 매칭에서 찾은 것 가운데 이 빌드를 막는 항목은 없습니다.",
        "source_match_forbidden": "금지 라이선스 {names}",
        "source_match_cves": "치명 {names}",
        "source_match_malicious": "알려진 악성 패키지",
        "source_match_from": "{date} 스캔",
        "source_match_resolve_unconfirmed": (
            "해결 방법: 매칭 서비스가 복구된 뒤 다시 스캔하거나, 라이선스나 패키지에 예외를 "
            "추가하거나, 프로젝트의 취약점 목록에 있는 CVE라면 판정을 기록하세요. 예외는 다시 "
            "스캔하지 않아도 적용됩니다."
            " 실패가 반복되면 매칭을 최대 하루까지 쉴 수 있습니다."
        ),
        "source_match_resolve_hidden_by_declaration": (
            "해결 방법: 소스에서 사본을 지우고 다시 스캔하거나, 라이선스나 패키지에 예외를 "
            "추가하거나, 프로젝트의 취약점 목록에 있는 CVE라면 판정을 기록하세요. 예외는 다시 "
            "스캔하지 않아도 적용됩니다."
        ),
        "source_match_resolve_excluded_by_decision": (
            "해결 방법: 그 라이브러리에 대한 결정을 다시 미리 보고 확정하거나 취소한 뒤 다시 "
            "스캔하세요. 라이선스나 패키지에 예외를 추가해도 됩니다. 예외는 다시 스캔하지 "
            "않아도 적용됩니다."
        ),
        "source_match_resolve_decision_not_applied": (
            "해결 방법: 브랜치의 결정을 다시 미리 보고 확정하거나 그 라이브러리에 대한 결정을 "
            "취소한 뒤 다시 스캔하세요. 라이선스나 패키지에 예외를 추가하거나, 프로젝트의 "
            "취약점 목록에 있는 CVE라면 판정을 기록해도 됩니다. 예외는 다시 스캔하지 않아도 "
            "적용됩니다."
        ),
        "source_match_resolve_release_pending": (
            "해결 방법: 그룹 관리자에게 이전 매칭의 근거 해제를 요청하거나, 라이선스나 "
            "패키지에 예외를 추가하거나, 프로젝트의 취약점 목록에 있는 CVE라면 판정을 "
            "기록하세요. 모두 다시 스캔하지 않아도 적용됩니다."
        ),
        "upload_refused": "업로드 거절: HTTP {codes}",
        "scope_excluded": "범위 제외로 뺀 컴포넌트: {count}개",
        "no_evidence": (
            "이 커밋의 완료된 스캔이나 업로드가 없습니다. "
            "스캔을 끝내거나 업로드한 뒤 파이프라인을 다시 실행하세요"
        ),
        "evidence_removed": (
            "차단: 이 판정의 근거인 스캔이나 실행이 삭제되었습니다. 파이프라인을 다시 실행하세요"
        ),
        "more": " 외 {count}개",
        "at_or_above": "{severity} 이상 {count}건",
        "priority_at_or_above": "우선순위 {priority} 이상 {count}건",
        "priority": "우선순위 {priority}",
        "violation": "위반",
        "no_run": "완료된 실행 없음",
        "processing": "실행 중",
        "priority_pending": "우선순위 계산 대기 {count}건",
        "priority_unavailable": "우선순위가 없어 판정하지 못한 결과 {count}건",
        "other_commit": "이 커밋이 기록되지 않은 스캔",
        "log_title": "=== BomLens Portal 게이트 판정 ===",
        "log_note": "게이트가 실패해도 이 잡은 실패하지 않습니다. 결과는 커밋 상태에서 확인하세요.",
        "log_overall": "전체: {overall} (커밋 상태: {state}, 게시: {posted})",
        "log_gate": "  {check}: {state} [{mode}] 차단 대상={count}",
        "violations": "심각도가 높은 탐지 결과:",
        "remaining": "그 밖에 {count}건",
        "details": "게이트 판정 상세",
        "exception": "예외 신청({check} 게이트의 탐지 결과)",
        "commit_status": "커밋 상태",
        "status_success": "통과",
        "status_failure": "실패",
        "status_pending": "대기",
        "status_error": "오류",
        "unconfirmed": " (코드 호스트 게시가 확인되지 않음)",
        "report_title": "SCA 보고서",
        "gate": "게이트",
        "reason": "사유",
        "components": "스캔한 컴포넌트",
        "vulnerabilities": "취약점",
        "critical": "치명",
        "high": "높음",
        "medium": "중간",
        "low": "낮음",
        "released_left_out": "승인된 예외로 해제되어 위 건수에서 뺀 결과: {count}건",
        "licenses": "라이선스",
        "allowed": "허용",
        "conditional": "조건부",
        "forbidden": "금지",
        "upgrades": "권장 업그레이드",
        "direct": " (직접)",
        "full_report": "전체 보고서 보기",
    },
}


def words(language: str) -> dict[str, str]:
    return TEXT.get(language, TEXT["en"])


def clean(value: str, limit: int = VALUE_MAX) -> str:
    """One line of a report value: no control or formatting characters, no
    backtick (it ends a code span), no run a job runner reads as a command
    (``::``, ``##[``), at most ``limit`` characters. Composed (NFC) before it
    is cut, and the cut does not separate a character from its marks."""
    composed = unicodedata.normalize("NFC", value)
    text = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in composed).replace(
        "`", "'"
    )
    while "::" in text:
        text = text.replace("::", ":")
    text = " ".join(re.sub(r"#+\[", "#[", text).split())
    if len(text) <= limit:
        return text
    end = limit - 3
    while end > 0 and unicodedata.category(text[end])[0] == "M":
        end -= 1
    return text[:end] + "..."


@dataclass(frozen=True)
class Links:
    verdict: str | None = None
    exception: str | None = None
    #: The gate the exception link filters on.
    exception_check: str | None = None


def verdict_links(
    project_id: uuid.UUID,
    verdict_id: uuid.UUID,
    checks: Sequence[CheckResult],
    violations: Sequence[Violation],
) -> Links:
    """The verdict page, and for the gate of the worst finding its findings,
    where an exception is requested (only while the findings view exists)."""
    link = gate_verdict_url(project_id, verdict_id)
    exception = check_type = None
    if violations and security_finding_states_enabled():
        check_type = violations[0].check_type
        check = next((c for c in checks if c.check_type == check_type), None)
        if check is not None:
            # A finding that counts by priority can have any severity.
            counted = tuple(
                s
                for s in WORST_FIRST
                if check.priority_blocking_count or counts_against(s, check.policy.block_severity)
            )
            exception = gate_findings_url(project_id, check_type, counted)
    return Links(link, exception, check_type if exception else None)


def violation_lines(
    violations: Sequence[Violation], remaining: int, language: str, *, code_spans: bool = False
) -> list[str]:
    """The list, or nothing when no finding counts. ``code_spans`` wraps the
    report values for Markdown, where they could otherwise link or mention."""
    if not violations:
        return []
    t = words(language)
    lines = [t["violations"]]
    for v in violations:
        title = clean(v.title)
        label = v.severity
        if v.priority is not None:
            label += ", " + t["priority"].format(priority=v.priority)
        lines.append(
            f"- [{label}] {v.check_type}: `{title}`"
            if code_spans
            else f"  [{label}] {v.check_type}: {title}"
        )
    if remaining:
        more = t["remaining"].format(count=remaining)
        lines.append(f"- {more}" if code_spans else f"  {more}")
    return lines


def job_log_summary(
    *,
    language: str,
    overall: str,
    target_state: str,
    posted: bool,
    checks: Sequence[CheckResult],
    violations: Sequence[Violation],
    remaining: int,
    links: Links,
) -> list[str]:
    """The block the CI job prints in status mode. Words only, so it reads the
    same without colour."""
    t = words(language)
    lines = [
        t["log_title"],
        t["log_note"],
        t["log_overall"].format(
            overall=overall, state=target_state, posted="true" if posted else "false"
        ),
    ]
    lines.extend(
        t["log_gate"].format(
            check=c.check_type,
            state=c.state,
            mode=c.policy.commit_status_enforcement_mode,
            count=c.blocking_count,
        )
        for c in checks
    )
    lines.extend(violation_lines(violations, remaining, language))
    if links.verdict:
        lines.append(f"{t['details']}: {links.verdict}")
    if links.exception:
        label = t["exception"].format(check=links.exception_check)
        lines.append(f"{label}: {links.exception}")
    lines.append("=" * 35)
    return lines


__all__ = [
    "TEXT",
    "TOP_VIOLATIONS",
    "Links",
    "clean",
    "job_log_summary",
    "verdict_links",
    "violation_lines",
    "words",
]
