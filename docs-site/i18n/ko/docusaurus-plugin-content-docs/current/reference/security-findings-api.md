---
id: security-findings-api
title: 보안 결과 API
description: 프로젝트의 보안 검사 결과 목록, 결과 하나의 이력, 실행 하나와 직전 실행의 비교를 읽고, 결과의 상태와 담당자, 티켓을 바꿉니다.
sidebar_label: 보안 결과 API
---

# 보안 결과 API

:::caution 아직 켜지 않은 기능
이 엔드포인트는 아직 만드는 중인 결과 관리 기능의 일부입니다.
`SECURITY_FINDING_STATES_ENABLED`가 켜져 있을 때만 응답하며, 이번 릴리스에서는
켜는 것을 지원하지 않습니다. 꺼져 있으면 여기의 모든 엔드포인트가 호출자와
프로젝트에 관계없이 문제 유형 `security-findings-disabled`와 함께 404를 돌려줍니다.
:::

결과는 보안 검사가 프로젝트에서 보고한 문제 하나이고, 검사 종류와 결과의 지문으로
구분합니다. 여러 실행이 같은 결과를 보고해도 결과는 하나입니다. 앞의 세
엔드포인트는 결과를 읽고, 나머지는 결과를 바꿉니다([결과 바꾸기](#changes) 참고).

```
GET   /v1/projects/{project_id}/findings
GET   /v1/projects/{project_id}/findings/{finding_id}
GET   /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes
PATCH /v1/projects/{project_id}/findings/{finding_id}/status
POST  /v1/projects/{project_id}/findings:bulk-transition
PATCH /v1/projects/{project_id}/findings/{finding_id}/assignment
POST  /v1/projects/{project_id}/findings/{finding_id}/ticket-status/refresh
Authorization: Bearer <액세스 토큰>
```

모든 엔드포인트는 로그인한 사용자의 액세스 토큰을 받습니다. 읽으려면 프로젝트 팀에서
Viewer 이상, 바꾸려면 Developer 이상의 역할이 필요합니다. API 키로 호출하면 401을
받습니다.

## 응답 순서 {#answer-order}

API는 다음 중 처음 해당하는 것으로 응답합니다. 인증(401), 형식이나 허용 값에서
벗어난 쿼리 매개변수(422), 결과 기능이 꺼져 있음(404), 프로젝트(볼 수 없으면 404,
없는 프로젝트와 같은 응답), 쓸 수 없는 `cursor`나 `ref`(422), 마지막으로 결과나
실행(404) 순서입니다. 보관된 프로젝트의 결과도 계속 읽을 수 있습니다.

<!-- docs-uat: id=security-findings-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/findings expect=status:401 tier=nightly -->
- 토큰이 없으면 프로젝트와 관계없이 401입니다.

<!-- docs-uat: id=security-findings-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings expect=status:404 tier=nightly -->
- 볼 수 없는 프로젝트는 404입니다.

<!-- docs-uat: id=security-findings-status-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?status=open expect=status:422 tier=nightly -->
- `status=open`처럼 허용 목록에 없는 필터 값은 422입니다.

## 결과 목록 {#list}

`GET /v1/projects/{project_id}/findings`는 결과 한 페이지와 다음 페이지의 커서를
돌려줍니다.

| 매개변수 | 값 | 남기는 결과 |
|---|---|---|
| `check_type` | `secret_detection`, `sast`, `sca`, `container`, `iac`, `dast` | 이 검사의 결과 |
| `status` | `new`, `analyzing`, `exploitable`, `not_affected`, `false_positive`, `suppressed`, `fixed`, `none` | 이 상태의 결과. `none`은 관리 흐름 밖의 결과(상태 null)입니다 |
| `severity` | `critical`, `high`, `medium`, `low`, `info`, `unknown` | 이 심각도의 결과 |
| `assignee` | `me`, `none` 또는 사용자 id | 나에게, 아무에게도, 또는 그 사용자에게 배정된 결과 |
| `fingerprint_basis` | `tool`, `resource`, `line`, `package` | 지문을 이것으로 계산한 결과 |
| `pr_only` | `true`, `false` | `true`이면 근거 실행이 한 번도 보지 않은 결과 |
| `ref` | `main`, `refs/pull/7/merge` 같은 브랜치나 ref | 보관 기간이 남은 실행 가운데 이 ref의 실행이 보고한 결과 |
| `held` | `true`, `false` | `true`이면 해결 처리가 Group Admin을 기다리는 결과 |
| `hold_reason` | `rules_listing`, `tool_version_changed`, `drop`, `unit_retired`, `initial_calc` | 이 이유로 보류된 결과 |
| `include_secondary` | `true`, `false`(기본값) | `true`이면 아래에서 설명하는 보조 출처의 SCA·컨테이너 결과도 포함 |
| `sort` | `severity`(기본값), `last_seen`, `first_seen` | 정렬 순서. 아래에서 설명합니다 |
| `limit` | 1~100, 기본값 50 | 한 페이지의 결과 수 |
| `cursor` | 직전 페이지의 `next_cursor` | 다음 페이지 |

API 스키마에서 반복 가능으로 표시된 매개변수(`check_type`, `status`, `severity`,
`fingerprint_basis`, `hold_reason`)는 `?status=new&status=analyzing`처럼 값을 여러
개 받습니다. 결과는 지정한 매개변수를 모두 만족해야 목록에 남습니다.

`severity`는 가장 심각한 결과부터, 심각도가 같으면 가장 최근에 보인 결과부터
나열합니다. `last_seen`과 `first_seen`은 최신순입니다. 이 값이 같은 결과끼리도
순서가 고정되어 있어서, 페이지를 넘기는 사이에 새 결과가 들어와도 같은 결과가
두 번 나오거나 빠지지 않습니다. 커서는 그 커서를 만든 `sort`와 함께 보냅니다.
다른 정렬의 커서는 422입니다.

결과의 `status`가 null이면 관리 흐름 밖의 결과입니다. 근거 실행이 한 번도 보지
않았거나(`pr_only`가 `true`), 보조 출처의 SCA·컨테이너 업로드 결과이거나, 그
검사의 첫 상태 계산이 아직 돌지 않은 경우입니다.

### SCA와 컨테이너의 기준 출처 {#baseline-source}

`sca`와 `container` 검사는 포털 자체 스캔과 SARIF 업로드라는 두 출처를 가질 수
있고, 그중 하나가 기준 출처입니다. 포털 자체 스캔이 기준 출처인 동안 그 검사의
SARIF 결과는 보조 출처입니다. 실행이 상태를 붙이지 않고, 목록은
`include_secondary`가 `true`일 때만 이 결과를 보여 줍니다. 이런 결과는
`secondary_source`가 `true`입니다. 출처가 바뀌기 전의 상태가 남아 있을 수
있지만, 실행이 그 상태를 더 바꾸지는 않습니다. 그 검사에 대한 포털 자체 스캔의
결과는 프로젝트의 취약점 탭에 있습니다.

`baseline_sources`는 두 검사를 항상 `sca`, `container` 순서로 보여 줍니다. 지금
적용되는 출처(`baseline_source`), Group Admin이 고정한 출처(`configured_source`,
기본 규칙이면 null), 다른 필터와 관계없이 접어 둔 결과 수(`secondary_total`)를
담습니다. 출처를 정하고 바꾸는 방법은
[SCA와 컨테이너의 기준 출처](../admin-guide/security-check-uploads.md#baseline-source)에
있습니다. 출처 변경으로 관리 흐름에 들어온 결과에는 `source_switched_at`이 있고,
SLA는 그때부터 셉니다.

### 결과를 해결할 수 없는 검사 {#baseline-key-missing}

`baseline_key_missing_check_types`는 업로드는 받았지만 활성 근거 업로드 키가 없는
검사의 목록입니다. 결과는 근거 실행만 해결할 수 있으므로, Group Admin이 키를
지정하기 전까지 이 검사의 결과는 열린 채로 남습니다.
[근거 업로드 키](../admin-guide/security-check-uploads.md#baseline-keys)를 봅니다.

## 결과 하나 {#detail}

`GET /v1/projects/{project_id}/findings/{finding_id}`는 결과와 함께 다음을 돌려줍니다.

- `occurrences`: 결과를 보고한 실행. 최신순으로 최대 50개이고,
  `occurrence_total`은 전체 수입니다. 보관 정책이 지운 실행은 나오지 않습니다.
- `units`: 검사 대상(도구 계열과 `scan_target`)마다의 상태. `present`, `absent`,
  또는 보류 이유·보류 id와 함께 `held`입니다.
- 처음·마지막 관측(`first_seen_at`, `last_seen_at`), 관리 흐름에 들어온
  시각(`first_detected_at`), 해결 시각(`resolved_at`과 `resolution_context`),
  다시 나타난 횟수(`reopened_count`).
- `gate_baseline_source`: `sca`와 `container`에서는 결과가 속한 검사의 기준
  출처이고, 다른 검사에서는 null입니다. `secondary_source`와 함께 보면 결과가 두
  출처 중 어디에 속하는지 알 수 있습니다.

다른 프로젝트의 결과는 없는 결과와 같은 404입니다.

## 실행 하나의 변화 {#run-changes}

`GET /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes`는
실행을 직전 완료 실행과 비교합니다. 직전 실행은 검사 종류, 도구 계열, 검사 대상,
ref가 모두 같은 실행입니다.
`appeared`는 이 실행에만 있는 결과, `disappeared`는 직전 실행에만 있는 결과이고,
심각한 것부터 각각 `limit`(1~100, 기본값 50)개까지 나옵니다. 합계는 전체를 세고,
`new_total`은 어떤 실행도 전에 보고한 적이 없는 결과의 수입니다.

같은 ref에 이전 실행이 없으면 이 실행의 결과가 모두 `appeared`에 들어가고
`previous_run_id`는 null입니다. 실행 처리가 끝나지 않았거나, 이 실행이나 직전
실행이 보고한 내용을 보관 정책이 이미 지웠으면 `comparable`이 `false`이고 이유는
`not_comparable_reason`에 있습니다.

## 시크릿 {#secrets}

시크릿 결과(`secret`이 `true`)는 규칙, 위치, 커밋만 보여 줍니다. 포털은 탐지된 값을
저장하지 않고, 시크릿의 발생 기록에는 메시지가 없습니다. `no_longer_detected`는
시크릿을 보여 준 모든 검사 대상에서 더 이상 탐지되지 않으면 `true`가 됩니다. 이때도
자격 증명은 따로 폐기해야 합니다.

## 결과 바꾸기 {#changes}

결과의 상태는 SCA 취약점과 같은 흐름을 따릅니다. 상태 목록, 허용되는 이동, 사유
규칙이 모두 같고, 다른 점은 두 가지입니다.

- 어느 검사도 `suppressed`를 허용하지 않습니다. 결과 계층에서 위험을 받아들일 때는
  억제 대신 만료일이 있는 예외를 씁니다. 요청하면 `reason`이 `invalid_transition`인
  422를 받습니다.
- 시크릿을 `fixed`로 옮기려면 `revocation_confirmed: true`와, 자격 증명을 어떻게
  폐기했는지 적은 10자 이상의 `justification`이 필요합니다. 둘 중 하나라도 없으면
  `reason`이 `revocation_required`인 422를 받습니다. 포털은 확인한 사람, 시각, 메모를
  기록하고, `fixed`에서 벗어나면 이 기록을 지웁니다.

변경 요청은 다음 순서로 응답합니다. 인증(401), 형식에 맞지 않는 본문(422), 결과
기능이 꺼져 있음(404), 프로젝트(볼 수 없으면 404), 결과(404), 역할(403), 보관된
프로젝트(409), 그다음 결과의 상태(409)와 흐름 규칙(422) 순서입니다. 보관된
프로젝트의 결과는 바꿀 수 없습니다.

<!-- docs-uat: id=security-findings-bulk-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/findings:bulk-transition expect=status:401 tier=nightly -->
- 토큰이 없으면 변경 요청은 401입니다.

<!-- docs-uat: id=security-findings-bulk-422 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings:bulk-transition expect=status:422 tier=nightly -->
- 본문이 없는 변경 요청은 422입니다.

변경은 바뀐 결과마다 감사 로그 항목을 하나씩 남기고, 이전 값과 새 값을 함께
기록합니다. 아무것도 바꾸지 않은 요청은 항목을 남기지 않습니다.

### 결과 하나의 상태 {#status}

`PATCH /v1/projects/{project_id}/findings/{finding_id}/status`는 다음 필드를 받습니다.

| 필드 | 뜻 |
|---|---|
| `status` | 옮길 상태 |
| `justification` | 사유. `exploitable`, `not_affected`, `false_positive`와 시크릿의 `fixed`는 10자 이상이어야 합니다 |
| `expected_status` | 선택. 요청하는 사람이 본 상태입니다. 그사이 결과가 바뀌었으면 `reason`이 `status_changed`이고 `current_status`가 담긴 409를 받습니다 |
| `revocation_confirmed` | 시크릿의 `fixed`에서, 자격 증명을 폐기했다는 확인 |

응답은 [결과 하나](#detail)가 돌려주는 형태의 결과입니다. 이미 그 상태인 결과에
같은 상태를 요청하면 아무것도 바꾸지 않고 200을 돌려줍니다. 관리 흐름 밖의 결과(상태
null)는 `reason`이 `no_status`인 409를 받습니다. 흐름이 허용하지 않는 이동은 422를
받고, `allowed_to`에 옮길 수 있는 상태가 담깁니다.

`fixed`는 해결 시각을 기록합니다. `new`, `analyzing`, `exploitable`로 되돌리면 이
시각을 지웁니다. 사람이 `fixed`로 표시한 결과를 이후 근거 실행이 여전히 보고하면
결과는 `new`로 다시 열리고 `reopened_count`가 하나 늘어납니다. 폐기를 확인한 시크릿은
`fixed`로 남습니다.

조직의 게이트 정책이 `approval_required_statuses`에 넣은 상태는 바로 적용되지
않습니다. 응답은 두 사람 승인 요청과 함께 202이고, 요청한 사람이 아닌 Group Admin이
[승인 대기 목록](../user-guide/approvals.md)에서 요청을 승인할 때 적용됩니다. 승인할
때 그 시점의 결과 상태를 기준으로 흐름 규칙을 다시 확인합니다. 여기서든
`POST /v1/transition-approvals`에서든 요청하려면 프로젝트가 속한 그룹에서 Developer
역할이 필요하고, 다른 그룹의 역할은 인정하지 않습니다. 프로젝트가 보관된 동안에는
요청을 열 수도 승인할 수도 없고(409), 거절은 할 수 있습니다.

같은 검사의 업로드를 처리하는 중이면 변경은 모두 합쳐 최대 10초까지 기다립니다.
일괄 변경이 여러 검사에 걸쳐 있어도 같습니다. 그래도 처리가 끝나지 않으면
`Retry-After` 헤더와 함께 503을 받습니다.

### 여러 결과를 한 번에 {#bulk}

`POST /v1/projects/{project_id}/findings:bulk-transition`은 결과를 최대 200개까지
하나의 `target_status`로 옮깁니다. 대상은 다음 두 방법 중 하나로 고릅니다.

- `finding_ids`: 결과 id 목록. 같은 id가 여러 번 있으면 한 번으로 셉니다.
- `secret_location`: 시크릿의 `rule_id`, `location_uri`, `ref`. 그 ref의 실행이
  보고한 결과 가운데 같은 규칙과 위치의 시크릿 결과를 모두 고르므로, 여러 커밋에서
  발견된 자격 증명 하나를 한 번에 닫을 수 있습니다.

`justification`과 `revocation_confirmed`는 모든 결과에 적용됩니다. 응답은 고른
결과를 요청 순서대로 나열하고, 결과마다 `status_code`를, 거부된 결과에는 `error`와
`allowed_to`를 담습니다. 통과한 결과는 함께 바뀌고, 하나가 거부되어도 나머지는
바뀝니다. 두 사람 승인이 필요한 `target_status`는 요청 전체가 `reason`이
`approval_required`인 409로 거부됩니다. 이런 상태는 결과 하나씩 요청합니다.

### 담당자와 티켓 {#assignment}

`PATCH /v1/projects/{project_id}/findings/{finding_id}/assignment`는
`assignee_user_id`, `ticket_url`, `ticket_key` 가운데 보낸 필드를 바꿉니다. 보내지
않은 필드는 그대로 두고, `null`은 값을 지웁니다. 담당자는 변경 시점에 프로젝트가 속한
그룹의 활성 구성원이어야 하며, 그렇지 않으면 `reason`이 `assignee_not_assignable`인
422를 받습니다. `ticket_url`은 사용자 이름이나 비밀번호가 없는 `http` 또는 `https`
주소여야 하고(422 `invalid_ticket_url`), `ticket_key`에는 제어 문자를 넣을 수
없습니다(422 `invalid_ticket_key`). 티켓을 바꾸면 마지막 티켓 확인 결과를
지웁니다.

`POST /v1/projects/{project_id}/findings/{finding_id}/ticket-status/refresh`는 이슈
트래커에 티켓 상태를 묻습니다. 트래커 자격 증명과 외부 주소 검사는
[SCA 티켓](../admin-guide/ticket-integration.md)과 같습니다. 티켓이 없는 결과는
`reason`이 `no_ticket`인 422를 받습니다. 확인에 실패하면 그 내용이
`ticket_check_error`에 담기고 마지막으로 알던 상태는 그대로 둡니다. 트래커가 응답하는
사이에 티켓이 바뀌었으면 `reason`이 `ticket_changed`인 409를 받고 아무것도 기록하지
않습니다.

### 요청 수 제한 {#rate-limits}

상태 변경, 일괄 변경, 담당자 변경과 `/v1/transition-approvals`의 요청·결정,
[기준 출처](../admin-guide/security-check-uploads.md#baseline-source) 변경은 어떤
결과나 프로젝트, 검사를 다루든 사용자마다 하나의 한도를 함께 씁니다. 한도는
`SECURITY_FINDING_MUTATION_RATE_LIMIT`(기본값 `30/minute`)입니다. 보안 결과와 SCA
결과의 티켓 확인은 `TICKET_STATUS_REFRESH_RATE_LIMIT` 한도 하나를 함께 씁니다. 한도를
넘으면 429를 받습니다.
