---
id: gate-verdicts-api
title: 게이트 판정과 커밋 상태
description: POST gate-verdicts로 커밋의 게이트 판정을 기록하고 GitHub나 GitLab에 커밋 상태로 게시합니다.
sidebar_label: 게이트 판정
---

# 게이트 판정과 커밋 상태

:::note 설정으로 켜는 기능
이 엔드포인트는 기본으로 꺼져 있습니다. `GATE_VERDICTS_ENABLED=true`
(Helm은 `env.gateVerdicts=true`)로 켭니다. 꺼져 있는 동안
`POST /v1/projects/{project_id}/gate-verdicts`는 404로 답하고 OpenAPI 문서에도
나오지 않습니다. 상태를 게시하려면
[코드 호스트 연결](../admin-guide/vcs-connections.md)(`VCS_CONNECTIONS_ENABLED`, 기본으로 켜져 있음)도
필요합니다. 연결이 없으면 판정만 저장하고, 응답에 게시하지 않았다고 적습니다.

이 설정을 쓰려면 Celery beat 프로세스가 재게시 작업 `trustedoss.gate_verdict_repost`를
돌려야 합니다(5분마다, 기본 일정에 들어 있습니다). 배포의 beat 일정에서 이 작업을 빼면
백엔드는 설정 오류 `config.gate_verdicts_without_repost`를 로그에 남기고 엔드포인트를
꺼진 것으로 다룹니다. 재게시가 없으면 제한 시간을 넘기거나 실패한 게시의 상태가 호스트에
잘못 남은 채로 있기 때문입니다.
:::

CI 잡은 파이프라인이 끝나면 이 엔드포인트를 부릅니다. 포털은 그 커밋의 모든
게이트를 평가하고([게이트별 결과](gate-result-checks.md)와 같은 결과), 판정을
저장한 뒤, 프로젝트의 코드 호스트 연결로 그 커밋에 커밋 상태를 게시합니다.
머지 요청이나 풀 리퀘스트에는 파이프라인의 상태 옆에 포털의 상태가 함께
보이고, 이 상태를 필수로 지정한 브랜치 규칙은 상태가 실패인 동안 병합을
막습니다.

## 요청 {#request}

API 키나 사용자의 액세스 토큰을 받습니다. 호출자는 SARIF 업로드와 마찬가지로
프로젝트에서 `developer` 역할이 있어야 합니다. 프로젝트 API 키는 자기 프로젝트에만
쓸 수 있고, 읽기 전용 키는 거절됩니다.

본문은 JSON입니다.

- `commit_sha`(필수): 파이프라인이 빌드한 커밋입니다. 16진수 40자나 64자입니다
  (GitLab `CI_COMMIT_SHA`, GitHub `github.sha`).
- `pipeline_id`: 호스트의 파이프라인 id입니다(GitLab `CI_PIPELINE_ID`). GitLab은
  상태를 파이프라인에 붙이므로, GitLab에서는 이 값이 있을 때만 게시합니다.
  GitHub에서는 쓰지 않습니다.
- `scan_id`: 잡이 시작한 스캔입니다. `commit_sha`를 체크아웃해 성공한 이 프로젝트의
  스캔이어야 하고, 전체 이름의 `ref`가 없는 요청이면 그중 가장 최근 스캔이어야 합니다.
  SCA 게이트가 판정할 스캔을 이 값으로 고르지는 않습니다. 그 커밋의 가장 최근 스캔을
  쓰고, ref가 있고 소스 매칭 결정이 승인되어 있으면 그 ref의 가장 최근 스캔을 씁니다.
- `repository`: 잡이 실행된 저장소입니다(GitLab `CI_PROJECT_PATH`, GitHub
  `github.repository`). 값을 보내면 대소문자를 구분하지 않고 상태를 게시할 저장소와
  비교합니다. 다른 프로젝트의 id를 보낸 파이프라인은 아무것도 쓰기 전에 거절됩니다.
- `ref`: 파이프라인이 실행된 ref의 전체 이름입니다(`refs/heads/main`,
  `refs/tags/v1.2.0`, GitHub `github.ref`). 이 ref에 승인된
  소스 매칭 결정을 셉니다. 이름만 보내거나 형식이 맞지 않아도 거절하지 않고 ref 없는
  요청으로 다루며, 이때는 승인된 결정을 세지 않습니다. 커밋의 상태는 하나이므로, 한
  커밋을 여러 ref로 물으면 ref마다 판정해 가장 나쁜 결과를 게시합니다. 모든 ref가
  통과해야 `success`입니다. 응답의 `asked_refs`는 판정한 ref의 목록이고(ref 없는
  요청은 null) `ref`는 판정에 담긴 결과의 ref입니다. 다음 요청이 이어받는 ref는
  [커밋을 판정하는 ref](#refs)에서 설명합니다. 판정에 담긴 결과가 다른 ref의
  것이면 요청한 ref는 감사 로그(`requested_ref`)에 남습니다. 풀 리퀘스트의
  ref(`refs/pull/<n>/head`, 액션은 포크에서 온 풀 리퀘스트에 이 ref를 보냅니다)와 병합
  결과 파이프라인에서는 승인된 결정을 세지 않습니다. 브랜치로 보낸 풀 리퀘스트는 그
  브랜치로 다룹니다.

상태를 게시할 저장소는 프로젝트가 정합니다. 프로젝트의 코드 호스트 연결이, 연결이
없으면 프로젝트의 저장소 주소가 그 저장소입니다. `repository`는 프로젝트 id를 잘못
설정한 파이프라인을 잡아내는 일관성 검사입니다. 선택 필드이고 경로만 비교하며 보안
경계가 아닙니다. 이 필드를 빼도 상태가 다른 저장소로 가지는 않습니다.

`developer` 역할이 있는 호출자(또는 프로젝트 API 키)는 프로젝트의 어느 커밋에든 판정을
기록할 수 있습니다. 그래서 스캔이 없는 커밋에 `scan_id`를 빼고 보내는 식으로 `failed`
상태를 붙일 수도 있습니다. 이는 허용합니다. developer 키를 가진 CI 잡은 이미 자기
파이프라인을 실패시킬 수 있고, 상태는 언제나 그 커밋에 대한 프로젝트 게이트의 결과만
나타냅니다. 실패하는 커밋을 통과시킬 수는 없고, 판정에는 요청한 사용자나 키가 남습니다.

이 예시는 브랜치 파이프라인용입니다. 태그 파이프라인에서는
`refs/tags/${CI_COMMIT_TAG}`를 보냅니다.

<!-- docs-uat: id=gate-verdicts-request kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS -X POST \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-verdicts" \
    -H "Content-Type: application/json" \
    -d "{\"commit_sha\":\"${CI_COMMIT_SHA}\",\"pipeline_id\":${CI_PIPELINE_ID},\"repository\":\"${CI_PROJECT_PATH}\",\"ref\":\"refs/heads/${CI_COMMIT_BRANCH}\"}"
```

## 커밋을 판정하는 ref {#refs}

요청이 오면 그 요청의 ref와 앞 판정의 ref로 커밋을 판정합니다. 앞 판정에서 이어받는
것은 다음과 같습니다.

- 그 ref로 이 커밋을 스캔해 성공한 기록이 있는 ref
- ref 없는 요청(목록에서는 null)

그런 스캔이 없는 ref는 그 요청에서만 셉니다. 다음 요청까지 이 커밋을 스캔한 기록이
생기지 않고 대기하거나 실행 중인 스캔도 없으면 목록에서 빠집니다. ref 없이 시작한 스캔은
기본 브랜치의 스캔으로 봅니다. 응답의 `ref_results`에는 ref마다 상태, 판정에 쓴 스캔,
다음 판정이 이어받는지(`kept`)가 있습니다. [재평가](#reevaluation)는 저장된 판정의 ref로
판정합니다.

브랜치나 태그를 삭제하면 다음 판정이나 재평가에서 그 ref를 빼고, 그 판정의 감사 로그
행(`deleted_refs`)에 남깁니다. 포털은 프로젝트의 [웹훅](../ci-integration/webhooks.md)으로
삭제를 알게 되므로(GitLab에서 태그 삭제는 태그 푸시 이벤트로 알게 됩니다), 웹훅이 없으면
삭제한 ref도 목록에 남습니다. 판정의 ref가 모두
삭제되었으면 재평가는 그 ref들을 그대로 둡니다. ref의 마지막 요청이나 마지막 스캔보다
먼저 있었던 삭제는 세지 않습니다. 같은 이름으로 ref를 다시 만든 것이기 때문입니다.

목록에는 ref를 64개까지 둡니다. 더 많은 ref로 스캔한 커밋은 통과하지 않습니다. SCA
게이트가 `too_many_refs`로 실패하고, 목록에서는 null이 나머지 ref를 나타냅니다. 그 뒤에
ref를 삭제해도 [목록을 비울](#clear-refs) 때까지 이 상태가 유지됩니다. 목록이 가득 찬
동안에는 스캔이 없는 ref도 null로 나타내며, 그 때문에 커밋이 실패하지는 않습니다.

### 목록 비우기 {#clear-refs}

`POST /v1/projects/{project_id}/gate-verdicts/{verdict_id}/clear-refs`는 목록을 비우고 커밋을
다시 판정합니다. 로그인한 사용자의 토큰(API 키 아님)과 `group_admin` 역할이 필요하고
본문은 없습니다. `verdict_id`는 그 커밋에 지금 적용 중인 판정입니다. 커밋은 ref 없는
요청으로 한 번 판정하므로 승인된 결정을 세지 않으며, 결과는 같은 파이프라인에
게시합니다. 다음 요청부터 목록을 새로 시작하므로, 세어야 할 ref의 파이프라인을 다시
실행하세요. 응답은 판정 요청의 응답과 같습니다. 새 판정의 감사 로그 행에는 실행한
사람, 비운 ref(`cleared_refs`), 앞 판정(`previous_verdict_id`)이 남습니다.

### 태그의 결정 승인 {#tag}

소스 매칭 결정은 브랜치나 태그 하나에 승인하고, 그 ref의 다음 스캔부터 적용됩니다.
브랜치에 승인한 결정은 같은 커밋의 태그에 세지 않으며, 그 반대도 같습니다. 소스 매칭
결정이 필요한 태그는 다음 순서로 배포합니다.

1. 태그를 푸시합니다. 태그의 파이프라인이 태그를 스캔하고 `refs/tags/<name>`으로
   판정을 요청합니다.
2. 그 태그에 필요한 결정을 승인받습니다.
3. 태그의 파이프라인을 다시 실행합니다. 새 스캔에 결정이 적용되고, 그 스캔으로
   커밋을 판정합니다.

커밋의 상태는 하나이므로, 브랜치로도 판정을 요청한 커밋은 브랜치까지 통과해야
`success`입니다.

## 상태가 말하는 것 {#status}

게이트마다 커밋 상태 모드(`checks[].policy.commit_status_enforcement_mode`)에 따라
셉니다.

| 모드 | 게이트가 실패하면 | 게이트가 대기 중이면 |
|---|---|---|
| `block` | 상태는 `failed`, 설명은 `Blocked:`로 시작합니다 | 상태는 `pending`입니다(다른 게이트가 실패하지 않았을 때) |
| `warn` | 상태는 `success`로 두고 설명에 `Warning:`을 더합니다 | 영향 없음 |
| `observe` | 상태는 `success`로 두고 설명에 차단했을 게이트 수를 `Observe mode, not enforced` 표시와 함께 적습니다 | 영향 없음 |

커밋 상태 모드는 게이트의 `enforcement_mode`와 같습니다. 다만 컨테이너와 DAST,
그리고 지금은 SAST, 시크릿 탐지, IaC도 `observe`로 제한됩니다. 업로드는 CI 잡이
보고하는 값이라, 상태를 정하는 업로드에 쓸 보호된 키를 프로젝트가 지정할 수 있기
전까지는 푸시 권한이 있는 사람이 빈 보고서를 보낼 수 있기 때문입니다. `GET
gate-result`와 그 종료 코드는 이 게이트들도 `enforcement_mode`대로 정하지만, 여기에
저장하는 `overall`은 커밋 상태와 같은 제한을 따릅니다.

같은 커밋과 같은 스캔 대상에 새 업로드가 오면, 결과가 하나도 없는 업로드라도 다음
판정은 이전 업로드 대신 새 업로드를 씁니다. `block` 정책에서는 이 때문에 업로드
게이트 자체의 판정이 실패에서 통과로, 또는 그 반대로 바뀔 수 있습니다. 게이트가
`observe`로 제한되어 있는 동안에는 커밋 상태도 저장하는 `overall`도 바뀌지 않습니다.

실행이 없는 것은 통과가 아닙니다. 그 커밋에 완료된 실행이 없는 게이트는
`no_run`이고, `missing_run_mode`(기본값 `failed`)에 따라 실패 판정이 됩니다.
아직 진행 중인 스캔은 `pending`입니다. 스캔이 아예 없을 때 `gate` 필드가 통과로
답하는 `GET gate-result`와 다른 점입니다.

`warn`이나 `observe` 게이트도 실행이 없는 것을 통과로 만들지 않습니다. 위 표대로라면
`success`이지만 그 커밋에 완료된 스캔도 업로드 실행도 없고 프로젝트에 해당하는 게이트가
하나라도 있으면, 상태와 `overall`은 `pending`이고 설명은 `Waiting: no finished scan or
upload of this commit; scan or upload, then run the pipeline again`입니다. 그 커밋의
스캔이 끝나면 CI의 다음 판정이 결과를 정합니다. 상태가 저절로 바뀌지는 않으므로, 잡이
이미 끝났으면 파이프라인을 다시 실행하세요. 결과를 업로드하면 CI의 다음 판정과
[재평가](#reevaluation) 가운데 먼저 온 쪽이 정하므로, 파이프라인이 다시 요청하기 전에
포털이 `success`를 게시할 수도 있습니다.
[커밋 상태 모드](../ci-integration/gate-mode.md)의 CI 잡은 상태가 `pending`이면 다시
요청하므로 진행 중인 스캔은 끝날 때까지 기다립니다. 파이프라인이 그 커밋을 스캔하지도
결과를 업로드하지도 않으면, 잡은 판정 대기 한도(GitLab 템플릿은
`TRUSTEDOSS_VERDICT_TIMEOUT`, GitHub Action은 `verdict-timeout-seconds`, 기본값
600초)까지 기다린 뒤 실패합니다.

이번 시간대나 직전 시간대에 이
프로젝트로 올린 업로드가 거절된 적이 있으면 설명에 HTTP 상태 코드를 적어, 실행이
없는 경우와 업로드가 거절된 경우를 구분할 수 있게 합니다.

설명은 `HOST_TEXT_LANGUAGE`(`en`(기본값) 또는 `ko`)로 작성합니다(위 표의 단어는
영어 기준입니다). 색 없이 읽을 수 있으며 GitHub은 140자, GitLab은 255자를 넘지
않습니다. 실패한 게이트마다 사유를 적습니다. 차단 심각도 이상으로 아직 세는 결과 수,
심각도는 그보다 낮지만 [우선순위](check-policies-api.md#block-priority)로 세는 결과
수(`2 at priority high or above`, `BLOCK_PRIORITY_ENABLED`가 켜져 있을 때만),
다른 차단 사유(`forbidden license`, `EPSS`, `KEV`, `end of life`, `incomplete scan`,
`malicious package`), 예외로 해제한 결과 수이며, 예를 들면
`Blocked: sca forbidden license, 2 released by exception`입니다. `observe` 게이트
가운데 막았을 게이트 수는 그 뒤에 `Observe mode, not enforced: N gate(s) would block`으로
적습니다. 문구를 모두 담을 수 없으면 `observe` 게이트의 상세, 그 게이트 수, `warn`
게이트의 상세, 범위 제외로 뺀 컴포넌트 수, 결정하는 게이트의 사유, 앞의 두 개를 넘는
이름 순서로 뺍니다. 맨 앞의 결과 단어와 업로드 거절 코드는 남습니다. 연결이 없으면 140자 형식으로 저장합니다.

`PORTAL_PUBLIC_URL`이 사용자 정보, 쿼리, 조각이 없는 https 주소이고 링크가 255자
이하이면 커밋 상태는 판정 화면
`<PORTAL_PUBLIC_URL>/projects/{project_id}/gate-verdicts/{verdict_id}`로 연결됩니다.
그렇지 않으면 링크 없이 게시합니다. 게이트 판정이 켜져 있으면 스캔의 머지 요청·풀
리퀘스트 코멘트도 검사한 커밋의 커밋 상태, 실패한 게이트의 가장 심각한 탐지 결과
5건과 나머지 건수, 같은 링크, 그리고 예외를 신청하는 실패 게이트의 탐지 결과 링크로
시작합니다. 탐지 결과는 코멘트를 쓸 때 읽으므로 저장한 설명의 건수와 다를 수
있습니다. 응답의 `summary_lines`에는 잡 로그용 같은 목록이 담깁니다.

## 상태 이름 {#status-name}

상태는 `bomlens-portal/<프로젝트 슬러그>`라는 이름으로 게시합니다. 슬러그는 ASCII로
바꿉니다. 소문자로 쓰고, 영문자·숫자·`.`·`_`·`-`가 아닌 글자가 이어진 부분은 `-`
하나로 바꾸며, 영문자나 숫자로 시작하고 끝납니다. 같은 저장소의 다른 프로젝트가
같은 슬러그로 먼저 만들어졌거나 이미 그 이름으로 게시하고 있으면 id 앞 8자를
붙입니다(`bomlens-portal/payments-api-1a2b3c4d`). 프로젝트는 처음 게시한 이름을
계속 씁니다. 나중에 슬러그를 바꿔도 이름은 그대로이므로, 이 이름을 필수로 지정한
브랜치 규칙이 계속 동작합니다. 이름은 255자를 넘지 않습니다.

저장된 판정은 이 형식의 이름만 받습니다. 아래 쿼리가 데이터베이스 규칙과 대조합니다.

<!-- docs-uat: id=gate-verdicts-status-name-rule kind=sql ctx=postgres expect=rows:1 tier=nightly -->
```sql
WITH rule AS (
  SELECT substring(pg_get_constraintdef(oid) FROM '''(\^[^'']+)''') AS pattern
  FROM pg_constraint WHERE conname = 'ck_gate_verdicts_status_name'
)
SELECT count(*) FROM rule
WHERE 'bomlens-portal/payments-api' ~ pattern
  AND 'bomlens-portal/payments-api-1a2b3c4d' ~ pattern
  AND 'bomlens-portal/payments.api_v2' ~ pattern
  AND NOT 'bomlens-portal/Payments' ~ pattern
  AND NOT 'bomlens-portal/-api' ~ pattern
  AND NOT 'other/payments-api' ~ pattern;
```

## 응답 {#response}

판정을 저장하면 `201 Created`로 답합니다.

```json
{
  "id": "0b6e…",
  "project_id": "5d1a…",
  "commit_sha": "4f2c9a1b7d3e5081ac6420f9e8b1d7c3a5920e64",
  "ref": "refs/heads/main",
  "asked_refs": ["refs/heads/main"],
  "ref_results": [
    {"ref": "refs/heads/main", "state": "failure", "scan_id": "6f1c…", "kept": true}
  ],
  "status_name": "bomlens-portal/payments-api",
  "overall": "fail",
  "target_state": "failure",
  "description": "Blocked: sca 2 at or above critical",
  "verdict_url": "https://portal.example.com/projects/5d1a…/gate-verdicts/0b6e…",
  "summary_lines": ["=== BomLens Portal gate verdict ===", "…"],
  "sha_source": "ref_head",
  "evidence_scan_id": "6f1c…",
  "evidence_run_ids": [],
  "checks": [{"check_type": "sca", "state": "violation", "verdict": "fail"}],
  "posted": true,
  "delivery_state": "posted",
  "reason": null,
  "created_at": "2026-12-20T09:14:03.120Z"
}
```

`checks`는 [게이트별 결과](gate-result-checks.md#response)와 같은 필드입니다(여기서는
줄였습니다). `overall`은 커밋 상태를 막는 게이트들의 결론(`pass`, `fail`,
`pending`)이고 `target_state`는 커밋 상태입니다.

`delivery_state`는 호스트에서 상태가 어떻게 되어 있는지 나타냅니다.

| `delivery_state` | 뜻 |
|---|---|
| `posted` | 호스트가 받아들였고, 그 커밋의 이전 게시가 이보다 늦게 반영될 일이 없습니다. |
| `unknown` | 요청은 보냈지만 결과를 모릅니다(제한 시간 안에 답이 없거나, 게이트웨이가 502, 503, 504로 답함). 또는 호스트가 받아들였지만 그 커밋의 이전 요청(이 판정 자신의 이전 요청 포함)이 아직 늦게 반영될 수 있습니다. 포털이 가장 최근 판정을 다시 게시합니다. |
| `failed` | 호스트가 거절했거나 닿지 못했습니다. 다음 판정이나 재게시가 가장 최근 판정을 다시 보냅니다. |
| `none` | 아무것도 보내지 않았습니다(연결이 없거나, GitLab인데 `pipeline_id`가 없음). |

게시에 실패해도 요청은 실패하지 않습니다. 판정은 저장되고 `reason`은 다음 중
하나입니다.

| `reason` | 뜻 |
|---|---|
| `no_connection` | 프로젝트에 쓸 연결이 없습니다. `VCS_CONNECTIONS_ENABLED`가 꺼져 있거나, 프로젝트에 저장소 주소가 없거나, 그 저장소를 맡는 연결이나 앱 설치가 없습니다. |
| `pipeline_id_required` | GitLab 연결인데 요청에 `pipeline_id`가 없습니다. |
| `host_unauthorized` | 호스트가 연결의 자격 증명을 거절했습니다(401, 403). |
| `host_not_found` | 호스트가 404로 답했습니다. 저장소나 커밋이 없거나, 파이프라인이 다른 커밋의 것입니다. |
| `host_unavailable` | 호스트에 닿지 못했거나, 연결이 끊겼거나, 오류로 답했습니다. 요청을 보낸 뒤 연결이 끊기거나 게이트웨이가 502, 503, 504로 답하면 `unknown`으로 둡니다. |
| `host_refused` | 포털이 요청을 보내기 전에 거절했거나, GitLab이 상태를 지금 상태에서 다른 상태로 바꾸는 것을 거절했습니다. |
| `host_timeout` | 6초 안에 답이 없었습니다. 요청을 보낸 뒤라면 호스트가 나중에 반영할 수 있고(`unknown`), 보내기 전(자격 증명을 만드는 중)이었다면 `failed`입니다. |
| `credential_unavailable` | 이번 게시에 쓸 자격 증명을 만들지 못했습니다. 설치 토큰을 발급받지 못했거나 토큰을 복호화하지 못한 경우입니다. 게시 대상은 그대로 두고 다음 게시에서 다시 시도합니다. |
| `earlier_post_unsettled` | 받아들여졌지만(`posted: true`), 제한 시간을 넘긴 그 커밋의 이전 게시가 이보다 늦게 반영될 수 있습니다(`unknown`). |

응답과 서버 로그에는 호스트의 응답 본문이나 연결의 토큰이 들어가지 않고, 서버
로그에 남기는 `repository`에서는 사용자 정보와 쿼리를 뺍니다. 판정 행에는 게시 상태,
호스트의 상태 코드, 시도 횟수, 게시한 계정, 게시할 때 쓴 파이프라인 id와 설명을 남겨
같은 상태를 다시 게시할 수 있게 합니다.

## 쓰기 순서 {#ordering}

같은 커밋에 대한 두 요청은 하나씩 처리합니다. 두 번째 요청은 첫 번째 요청이 판정을
저장하고 게시를 마칠 때까지 기다린 뒤, 그 시점의 상태로 게이트를 평가합니다. 그래서
상태는 판정을 저장한 순서대로 호스트에 도착하고, 오래된 판정이 새 판정을 호스트에서
덮어쓰지 않습니다. 10초 넘게 기다린 두 번째 요청은 409 `verdict-busy`로 거절되므로
다시 보냅니다. 이미 저장된 판정은 평가에 쓴 스캔과 실행을 그대로 가리킵니다.

포털이 포기한 게시만은 이 순서로 막을 수 없습니다. 호스트가 그 요청을 나중에, 새
판정의 게시보다 늦게 반영할 수 있기 때문입니다. 그래서 판정은 요청을 보내기 전에
`unknown`으로 저장되고 결과를 모르면 그대로 남습니다. 그 뒤 5분 안에 받아들여진 새
판정도 `unknown`으로 두며, 이전 요청이 더는 반영될 수 없게 되면 포털이 가장 최근 판정을
다시 게시합니다. 이때 그 커밋에서 답 없이 나갔을 수 있는 요청을 모두 셉니다. 판정 자신의
이전 요청도 포함하므로, 자기 요청이 제한 시간을 넘긴 뒤 다시 게시해도 기다림이 끝나지
않습니다. 게시에 실패한 가장 최근 판정도 같은 방식으로 다시 게시합니다.

요청 하나는 처음부터 끝까지 데이터베이스 연결 하나만 쓰고, 호스트 호출은 설치 토큰 발급과
이름 확인을 포함해 모두 6초가 지나면 포기합니다. 그래서 느린 호스트나 토큰 발급 엔드포인트도
연결을 정해진 시간 넘게 잡지 못하고, 커밋 잠금도 그 시간을 넘겨 잡지 못합니다. 상태를 게시할
곳은 쓰기 슬롯을 잡기 전에 설정만으로 정하고, 자격 증명은 그 6초 안에서만 만듭니다.

## 저장한 판정 읽기 {#reads}

저장한 내용은 읽기 요청 두 개로 가져옵니다. 로그인한 사용자의 토큰(API 키 아님)과
프로젝트의 `viewer` 역할이 필요하며, 설정이 꺼져 있으면 함께 꺼집니다.

| 요청 | 응답 |
|---|---|
| `GET /v1/projects/{project_id}/gate-verdicts` | 판정을 최신순으로 페이지(`page`, `page_size`)에 담아 줍니다. `heads_only=true`는 커밋별로 지금 적용 중인 판정만, `commit_sha`는 한 커밋의 판정만 남깁니다. 항목마다 게시 관련 필드 외에 `is_head`(그 커밋과 상태 이름에서 지금 적용 중인 판정인지), `failed_checks`(`overall`을 결정하면서 실패한 게이트), `excepted_count`(예외로 풀린 결과 수)가 있습니다. |
| `GET /v1/projects/{project_id}/gate-verdicts/{verdict_id}` | 판정 하나와 게이트별 결과(`checks`), 근거 ID, `evaluated_at`, `reevaluation_note`를 줍니다. |

호출자가 볼 수 없는 프로젝트와 그 프로젝트의 것이 아닌 판정은 `404`입니다. API 키는
`401`로 거절합니다.

포털에서는 프로젝트의 DevSecOps 탭 **판정**에 커밋별로 적용 중인 판정이 나오고,
각 판정은 `/projects/{project_id}/gate-verdicts/{verdict_id}`에서 열립니다. 게이트별
결과, 예외로 해제한 탐지 결과, 실패한 게이트의 탐지 결과로 가는 링크(프로젝트의 현재
차단 수준 탐지 결과이므로 판정에 저장한 건수와 다를 수 있습니다), 같은 커밋의 다른
판정을 볼 수 있습니다. 커밋 상태 모드가 `block`이 아닌 게이트는 결과에 반영되지
않았다고 표시합니다. 상태 문구는 `HOST_TEXT_LANGUAGE`로 작성하며, 화면 언어와 상관없이
게시한 그대로 보여 줍니다. 이 주소의 링크는 비밀번호 로그인이든 통합 로그인(SSO)이든
로그인 뒤에도 유지됩니다.

<!-- docs-uat: id=gate-verdicts-list-off-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-verdicts expect=status:404 tier=nightly -->
- 설정이 꺼져 있으면(기본값) 읽기 요청도 누구에게나 404를 답합니다.

## 재평가와 재게시 {#reevaluation}

저장된 판정은 그 근거가 바뀌면 다시 평가하고, 결과가 다를 때만 상태를 다시 게시합니다.
다시 평가하는 경우는 다음과 같습니다.

- 예외를 승인하거나 철회했을 때, 예외의 마지막 날이 지났을 때
- 게이트 정책, 라이선스 정책, "해당 없음" 선언, 조직 설정을 바꿨을 때(직접 바꾼 경우와
  승인된 변경 요청으로 바뀐 경우 모두)
- 사람이 결과의 판정이나 상태를 바꿨을 때
- 판정의 근거 스캔을 재매칭했을 때
- 기준 출처를 전환했거나 근거 업로드 키를 지정하거나 철회했을 때
- 프로젝트를 다른 그룹으로 옮겼거나 그룹을 다른 그룹 아래로 옮겼을 때
- 브랜치나 태그를 삭제했을 때(그 커밋을 다른 ref로도 물은 경우만)
- 다시 계산한 탐지 결과의 우선순위 등급이 바뀌었을 때(`BLOCK_PRIORITY_ENABLED`가 켜져
  있고 그 게이트의 정책 중 [우선순위 기준](check-policies-api.md#block-priority)을 정한
  것이 있는 경우만)

변경은 그것이 바꿀 수 있는 판정에만 닿습니다. 프로젝트의 행은 그 프로젝트에, 그룹의 정책은
그 그룹과 하위 그룹의 프로젝트에, 조직의 정책이나 설정은 그 조직의 프로젝트에 닿습니다. 1분
안에 온 신호는 한 번의 실행으로 합치므로, 연달아 저장하거나 여러 스캔을 재매칭해도 판정마다
한 번만 평가합니다. 재게시 기간 안의 판정이 근거로 삼은 스캔은 브랜치가 더 새 커밋으로 넘어간
뒤에도 주기적인 취약점 재매칭 대상에 남으므로, 새 취약점도 그 판정에 반영됩니다.

다시 평가할 때는 저장된 판정과 같은 SCA 스캔을 쓰고, 업로드 실행은 그 커밋에 지금 있는
것을 읽습니다. `HOST_TEXT_LANGUAGE`만 바꾸면 아무것도 저장하거나 게시하지 않습니다. 새 판정은
그때 설정한 언어로 작성하고, 재게시는 저장된 문구를 보냅니다. 스캔 없이 평가한 판정은 그 커밋의 스캔이 생기면 다시 평가하지 않고 CI의
다음 판정에 맡깁니다. 판정의 근거인 SCA 스캔에 그 커밋이 더 이상 기록되어 있지 않으면,
통과하지 못한 판정은 결과를 그대로 둡니다. 통과한 판정은 그 스캔으로 다시 판정하며,
SCA 게이트가 차단 모드이면 실패합니다(`baseline_sha_mismatch`). 통과를 더 이상 확인할
수 없기 때문입니다. 포털은 끝난 스캔의 커밋 기록을 지우지 않으므로, 이 경우는 스캔
행이 포털 밖에서 바뀌었다는 뜻입니다.

상태, 설명, `overall`, 판정이 기록하는 예외, 게이트별 건수와 사유와 적용 방식, ref
목록과 ref별 상태가 모두 같으면 아무것도 저장하거나 게시하지 않습니다. 줄인 문구 뒤에서 critical 결과가 2건에서
3건이 된 경우처럼 설명에 보이지 않는 내용만 다르면, 이전 판정의 게시 정보를 이어받은 새
판정을 저장하고 게시는 하지 않습니다. 이때 호스트의 상태는 이전 판정으로 연결되며, 그
화면의 이력에 새 판정이 나옵니다. 그 밖에 다르면 사람도 키도 아닌 주체로 새 판정을 저장하고, 저장된 `pipeline_id`로
게시합니다. 이 판정의 감사 로그 행은 요청 ID가 `gate_verdict_reevaluation`이고 원인이 된
변경을 기록합니다. 재평가와 같은 커밋의 CI 요청은 두 요청이 그러듯 서로를 기다립니다. 재평가와
재게시도 요청처럼 프로젝트의 `GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT` 쓰기 슬롯 하나를 씁니다.
빈 슬롯이 없으면 CI 요청을 막지 않고 다음 실행을 기다립니다.

우선순위는 자주 바뀌므로(EPSS와 KEV를 날마다 읽습니다) 우선순위만 바뀌었을 때는 상태나
`overall`, 또는 게이트의 사유 종류가 달라져야 게시합니다. 사유 종류는 심각도로 센 결과,
우선순위로 센 결과, 우선순위 대기, 그 밖의 차단 사유입니다. 건수만 바뀌면 새 건수를 담은
판정을 저장하되 게시하지 않습니다. 이 판정은 게시한 설명과 앞 판정의 재게시 기간을 그대로 이어받습니다.
우선순위를 기다리는 판정(`priority_pending`)은
[대기가 끝나면](check-policies-api.md#priority-wait) 다시 평가합니다. `BLOCK_PRIORITY_ENABLED`가 켜져 있을 때 저장한
판정은 설정을 끈 뒤에도 응답에 우선순위 필드를 그대로 담습니다. 그 판정의 근거이기
때문입니다.

아무것도 저장하지 않은 재평가는 판정의 `evaluated_at`을 기록하고, `reevaluation_note`에
다시 매기지 않은 이유를 남깁니다. 다시 매겼으면 null입니다.

| `reevaluation_note` | 뜻 |
|---|---|
| `scan_commit_changed` | 통과하지 못한 판정이며, 근거인 스캔에 그 커밋이 더 이상 기록되어 있지 않습니다. CI의 다음 판정이 결과를 정합니다. |
| `scan_appeared` | 스캔 없이 평가한 판정인데 이제 그 커밋의 스캔이 있습니다. CI의 다음 판정이 결과를 정합니다. |
| `status_name_moved` | 프로젝트가 다른 상태 이름으로 게시합니다. |

판정 화면은 이 이유를 평이한 이유 한 줄 아래에 보여 줍니다.

판정의 근거였던 스캔이나 실행이 없어지면(삭제됐거나 통과 판정의 실행이 보존 정리로 지워진 경우)
그 판정은 더 이상 확인할 수 없으므로, 근거가 지워졌다고 적은 `failure`를 한 번 저장하고 게시합니다.
업로드만 근거였던 판정에서 그 실행이 삭제되었고 실패한 `block` 게이트가 없으면,
[완료된 스캔이나 업로드가 없는](#status) 커밋으로 평가하므로 상태가 `pending`이 됩니다.

모든 판정은 자신이 센 결과를 제외한 예외를 기록합니다. SCA 게이트는 제외된 결과마다 그때
유효한 예외를, 업로드 게이트는 모든 발생이 제외된 결과의 발생을 제외한 예외를 기록합니다.
마지막 날이 지났거나 철회된 예외는 기록하지 않으므로, 그 뒤에 재평가가 저장하는 판정은 그
예외를 더 이상 가리키지 않습니다.

재게시 작업은 5분마다 안전망도 돌립니다.

- 가장 새 판정의 게시가 `unknown`이나 `failed`이면 다시 게시합니다. 처음에는 마지막
  시도 5분 뒤에, 그다음부터는 시도할 때마다 두 배씩 기다리며 최대 6시간까지 늘립니다.
  아직 도착할 수 있는 게시는 먼저 5분을 기다립니다.
- 가장 오래전에 평가한 열린 판정 50개를 다시 평가합니다. 재게시와 따로 시간 예산을 두므로
  재게시가 시간을 다 써도 이 단계는 돕니다. 신호 없이 바뀐 경우(매일 도는 만료 처리보다 먼저
  예외의 마지막 날이 지난 경우)와 브로커에서 잃어버린 신호를 이것이 잡습니다. 이렇게 평가를
  건너뛴 판정과 오류로 평가하지 못한 판정도 평가한 것으로 기록하므로 다음 실행은 다른 판정으로 넘어갑니다. 안전망이 그
  판정에 닿을 때까지는 상태가 이전 그대로 남을 수 있습니다.

관리자 [시스템 상태](../admin-guide/disk-and-health.md) 화면은 재게시 작업이 마지막으로 실행을
마친 시각을 보여 주고, 15분 이상 지나면 주의(degraded)로 표시합니다.

포털은 상태 요청을 보내기 전에 그 요청이 호스트에 닿을 수 있다는 사실을 먼저 기록합니다. 그래서
응답을 받기 전에 작업자가 멈춰도 그 요청은 늦게 도착할 수 있는 요청으로 셉니다.

다시 평가하거나 다시 게시하는 것은 열린 판정뿐입니다. 열린 판정은 보관되지 않은
프로젝트의 커밋별 가장 새 판정으로, `GATE_VERDICT_REPOST_WINDOW_DAYS`(기본 30일) 안에
저장된 것입니다. 재평가가 새 판정을 저장하면 그 기간이 다시 시작됩니다.
다만 게이트별 건수나 사유, 적용 방식만 달라졌으면 이전 판정의 기간을 그대로 이어갑니다.
`GATE_VERDICTS_ENABLED`가 꺼져 있으면 이 중 아무것도 돌지 않습니다.

## 한도 {#limits}

`GATE_VERDICT_RATE_LIMIT`(기본값 `60/minute`)는 API 키마다, 사용자 토큰이면 사람마다
쓰기 횟수를 제한합니다. 넘으면 429 `rate-limited`와 `Retry-After`로 답합니다.
`GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT`(기본값 4)는 모든 백엔드 프로세스를 합쳐 한
프로젝트에서 동시에 진행하는 쓰기 수를 제한합니다. 넘는 요청은 데이터베이스 연결을
기다리지 않고 바로 429 `too-many-writes`(`Retry-After: 1`)로 거절합니다. 둘 다
프로젝트의 404와 역할의 403 뒤에 판정합니다.

## 오류 {#errors}

오류는 `application/problem+json`이며 다음 순서로 판정합니다.

| 경우 | 상태 | `type` |
|---|---|---|
| 토큰이 없거나 유효하지 않음 | `401` | `about:blank` |
| 읽기 전용 API 키 | `403` | `about:blank` |
| 없는 프로젝트, 호출자가 볼 수 없는 프로젝트, 다른 프로젝트의 API 키 | `404`(`Project Not Found`) | `about:blank` |
| `developer` 미만의 역할 | `403` | `…/gate-verdict-role-insufficient` |
| `GATE_VERDICT_RATE_LIMIT` 초과 | `429` | `…/gate-verdict-rate-limited` |
| JSON 객체가 아닌 본문, 모르는 필드나 형식이 틀린 필드, 16KiB를 넘는 본문 | `422` | `…/gate-verdict-invalid-body` |
| 40~64자이지만 16진수 커밋 id가 아닌 `commit_sha` | `422` | `…/gate-verdict-invalid-commit-sha` |
| 이 프로젝트의 성공한 스캔이 아닌 `scan_id` | `404` | `…/gate-verdict-scan-not-found` |
| 다른 커밋을 체크아웃한 `scan_id` | `422` | `…/gate-verdict-commit-mismatch` |
| 전체 이름의 `ref` 없이 보낸, 그 커밋의 가장 최근 스캔이 아닌 `scan_id` | `422` | `…/gate-verdict-scan-not-selectable` |
| 상태를 게시할 저장소가 아닌 `repository` | `422` | `…/gate-verdict-repository-mismatch` |
| 보관된 프로젝트 | `409` | `…/gate-verdict-project-archived` |
| 프로젝트의 쓰기 슬롯이 모두 사용 중 | `429` | `…/gate-verdict-too-many-writes` |
| 쓰기에 필요한 잠금(그 커밋의 잠금, 또는 보존 정리 작업이 잡은 근거)이 10초 넘게 잡혀 있음 | `409` | `…/gate-verdict-verdict-busy` |
| 그 저장소에서 프로젝트가 쓸 상태 이름이 남아 있지 않음 | `409` | `…/gate-verdict-status-name-unavailable` |
| 판정을 쓰는 사이에 근거가 바뀜 | `409` | `…/gate-verdict-evidence-changed` |

[목록 비우기](#clear-refs)는 API 키를 `401`, `group_admin` 미만의 역할을 `403`으로 거절하고,
그 프로젝트의 것이 아닌 판정에는 `404`(`Verdict Not Found`)로 답합니다. 더 이상 적용 중이
아닌 판정이면 `409` `…/gate-verdict-verdict-superseded`입니다. 호출 한도와 나머지 `409`는
위 표와 같습니다.

`…`는 `https://docs.trustedoss.io/errors`를 줄인 것입니다. 프로젝트의 404와 역할의
403이 언제나 먼저이므로, 프로젝트 밖의 호출자는 본문의 형식이나 프로젝트의 상태를
알 수 없습니다.

<!-- docs-uat: id=gate-verdicts-off-404 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-verdicts expect=status:404 tier=nightly -->
- 기본값처럼 설정이 꺼져 있으면 이 경로는 누구에게나 404로 답합니다.
