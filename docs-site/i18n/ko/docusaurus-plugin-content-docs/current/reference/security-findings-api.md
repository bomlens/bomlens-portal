---
id: security-findings-api
title: 보안 결과 API
description: 프로젝트의 보안 검사 결과 목록, 결과 하나의 이력, 실행 하나와 직전 실행의 비교를 읽습니다.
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
구분합니다. 여러 실행이 같은 결과를 보고해도 결과는 하나입니다. 이 엔드포인트는
결과를 읽기만 하고 바꾸지 않습니다.

```
GET /v1/projects/{project_id}/findings
GET /v1/projects/{project_id}/findings/{finding_id}
GET /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes
Authorization: Bearer <액세스 토큰>
```

모든 엔드포인트는 로그인한 사용자의 액세스 토큰을 받고, 프로젝트 팀에서 Viewer
이상의 역할이 필요합니다. API 키로 호출하면 401을 받습니다.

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
않았거나(`pr_only`가 `true`), 포털이 직접 스캔하는 프로젝트에 올린 SCA·컨테이너
업로드의 결과이거나, 그 검사의 첫 상태 계산이 아직 돌지 않은 경우입니다.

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
