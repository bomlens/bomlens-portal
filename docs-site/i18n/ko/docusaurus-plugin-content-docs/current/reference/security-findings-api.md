---
id: security-findings-api
title: 보안 결과 API
description: 프로젝트의 보안 검사 결과 목록, 결과 하나의 이력, 실행 하나와 직전 실행의 비교를 읽고, 결과의 상태와 담당자, 티켓을 바꾸고, 보류된 해결을 결정합니다.
sidebar_label: 보안 결과 API
---

# 보안 결과 API

:::note 설정으로 켜고 끄는 기능
이 엔드포인트는 결과 관리 기능의 일부이며, `SECURITY_FINDING_STATES_ENABLED`로
켭니다(기본값은 켜짐). 이 값을 `false`로 둔 배포에서는 여기의 모든 엔드포인트가
호출자와 프로젝트에 관계없이 문제 유형 `security-findings-disabled`와 함께 404를
돌려줍니다.
:::

결과는 보안 검사가 프로젝트에서 보고한 문제 하나이고, 검사 종류와 결과의 지문으로
구분합니다. 여러 실행이 같은 결과를 보고해도 결과는 하나입니다. 앞의 세
엔드포인트는 결과를 읽고, 다음 네 엔드포인트는 결과를 바꾸며([결과 바꾸기](#changes)
참고), 그다음 네 엔드포인트는 [보류](#holds)를 나열하고 결정하며, 마지막 여덟
엔드포인트는 [예외](#exceptions)를 요청하고 읽고 철회합니다.

```
GET   /v1/projects/{project_id}/findings
GET   /v1/projects/{project_id}/findings/{finding_id}
GET   /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes
PATCH /v1/projects/{project_id}/findings/{finding_id}/status
POST  /v1/projects/{project_id}/findings:bulk-transition
PATCH /v1/projects/{project_id}/findings/{finding_id}/assignment
POST  /v1/projects/{project_id}/findings/{finding_id}/ticket-status/refresh
GET   /v1/projects/{project_id}/security-checks/{check_type}/holds
POST  /v1/projects/{project_id}/security-checks/{check_type}/holds:release
POST  /v1/projects/{project_id}/security-checks/{check_type}/holds:dismiss
POST  /v1/projects/{project_id}/security-checks/{check_type}/targets/retire
POST  /v1/projects/{project_id}/finding-exceptions
GET   /v1/projects/{project_id}/finding-exceptions
GET   /v1/projects/{project_id}/finding-exceptions/{exception_id}
POST  /v1/projects/{project_id}/finding-exceptions/{exception_id}/revoke
POST  /v1/groups/{group_id}/finding-exceptions
GET   /v1/groups/{group_id}/finding-exceptions
GET   /v1/groups/{group_id}/finding-exceptions/{exception_id}
POST  /v1/groups/{group_id}/finding-exceptions/{exception_id}/revoke
Authorization: Bearer <액세스 토큰>
```

모든 엔드포인트는 로그인한 사용자의 액세스 토큰을 받습니다. 읽으려면 프로젝트 팀에서
Viewer 이상, 바꾸려면 Developer 이상의 역할이 필요하고, 보류를 결정하거나 검사 대상을
폐기하려면 팀 관리자 역할이 필요합니다([보류와 검사 대상](#holds) 참고). API 키로
호출하면 401을 받습니다.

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
| `source` | `sarif`, `portal` | 이 출처가 보고한 결과(`observed_by`). `sarif`는 업로드, `portal`은 포털 자체 스캔입니다 |
| `assignee` | `me`, `none` 또는 사용자 id | 나에게, 아무에게도, 또는 그 사용자에게 배정된 결과 |
| `fingerprint_basis` | `tool`, `resource`, `line`, `package` | 지문을 이것으로 계산한 결과 |
| `pr_only` | `true`, `false` | `true`이면 근거 실행이 한 번도 보지 않은 결과(포털의 결과는 기본 브랜치 스캔이 한 번도 보지 않은 결과) |
| `ref` | `main`, `refs/pull/7/merge` 같은 브랜치나 ref | 보관 기간이 남은 실행 가운데 이 ref의 실행이 보고한 결과 |
| `held` | `true`, `false` | `true`이면 해결 처리가 팀 관리자를 기다리는 결과 |
| `hold_reason` | `rules_listing`, `tool_version_changed`, `drop`, `unit_retired`, `initial_calc` | 이 이유로 보류된 결과 |
| `include_secondary` | `true`, `false`(기본값) | `true`이면 아래에서 설명하는 보조 출처의 SCA·컨테이너 결과도 포함 |
| `excepted` | `true`, `false` | `true`이면 승인된 예외가 적용되는 결과 |
| `sla` | `overdue`, `due_soon`, `paused`, `none` | 조치 기한에 따른 결과. [조치 기한](#sla)에서 설명합니다 |
| `due_within_days` | 1~365, 기본값 7 | `sla=due_soon`의 기간 |
| `priority_tier` | `urgent`, `high`, `medium`, `low` | 저장된 우선순위 등급이 이 가운데 하나인 결과. [우선순위 정렬](#priority)에서 설명합니다. 값은 최대 4개 |
| `priority_reason` | `kev`, `secret` 같은 [근거 코드](../user-guide/devsecops-findings.md#priority-rules) | 저장된 근거 코드에 이 가운데 하나라도 있는 결과. 값은 최대 15개. `DEPLOYMENT_RECORDS_ENABLED`가 켜져 있으면 16개이고, 이때만 `deployed_production`을 받음 |
| `sort` | `severity`(기본값), `last_seen`, `first_seen`, `priority` | 정렬 순서. 아래에서 설명합니다 |
| `limit` | 1~100, 기본값 50 | 한 페이지의 결과 수 |
| `cursor` | 직전 페이지의 `next_cursor` | 다음 페이지 |

API 스키마에서 반복 가능으로 표시된 매개변수(`check_type`, `status`, `severity`,
`source`, `fingerprint_basis`, `hold_reason`, `priority_tier`, `priority_reason`)는 `?status=new&status=analyzing`처럼 값을 여러
개 받습니다. 결과는 지정한 매개변수를 모두 만족해야 목록에 남습니다.

`severity`는 가장 심각한 결과부터, 심각도가 같으면 가장 최근에 보인 결과부터
나열합니다. `last_seen`과 `first_seen`은 최신순입니다. 이 값이 같은 결과끼리도
순서가 고정되어 있어서, 페이지를 넘기는 사이에 새 결과가 들어와도 같은 결과가
두 번 나오거나 빠지지 않습니다. 커서는 그 커서를 만든 `sort`와 함께 보냅니다.
다른 정렬의 커서는 422입니다.

`status`는 사람이나 실행이 정한 결과의 상태입니다. `effective_status`는 결과가
실제로 어떻게 보이는지를 나타냅니다. 승인된 [예외](#exceptions)가 적용되고
`status`가 `new`, `analyzing`, `exploitable` 중 하나이면 `suppressed`이고, 그 밖에는
`status`와 같습니다. `active_exception_id`는 그 예외를, `exception_expires_on`은
예외의 마지막 날을, `sla_paused`는 그 예외가 조치 기한 계산을 멈추는지를 나타냅니다.
예외의 마지막 날이 지나면 매일 도는 작업이 예외를 끝내기 전이라도 이 값들은 예외가
없는 것처럼 보이고, `excepted` 필터도 같은 기준을 따릅니다. 보관된 프로젝트의 결과에는
예외를 기록하지 않으며, 프로젝트를 되살리면 그때 적용되는 예외를 되살리는 과정에서
바로 기록합니다.

결과의 `status`가 null이면 관리 흐름 밖의 결과입니다. 근거 실행이 한 번도 보지
않았거나(`pr_only`가 `true`), 보조 출처의 SCA·컨테이너 업로드 결과이거나, 그
검사의 첫 상태 계산이 아직 돌지 않은 경우입니다.

### 우선순위 정렬 {#priority}

`sort=priority`, `priority_tier`, `priority_reason`과 결과의 우선순위 필드는
`PRIORITY_STORAGE_ENABLED`가 켜져 있을 때만 있습니다(기본값은 꺼짐.
[환경 변수](./env-variables.md) 참고). 꺼져 있으면 `sort=priority`는 목록에 없는 값과
같은 422를 받고, 두 필터는 모르는 매개변수처럼 무시되며, 목록과 상세와 변경 응답
어디에도 아래 필드가 없습니다.

`sort=priority`는 저장된 우선순위([계산 방법](../user-guide/devsecops-findings.md#priority))로
가장 급한 결과부터 나열합니다. 등급, 등급 안의 순서, 처음 발견한 시각
(`first_seen_at`, 오래된 순), 결과 id 순입니다. 포털이 아직 계산하지 않은 결과(예를
들어 마지막 계산 뒤에 들어온 결과)는 값이 있는 결과 모두의 뒤에 처음 발견한 시각과
id 순으로 놓이고, 계산되면 앞으로 올라갑니다. 어떤 결과를 나열할지는 다른 정렬과
마찬가지로 상태 필터가 정합니다. 닫힌 결과에도 우선순위가 있습니다.

이 정렬의 쪽은 계산이 돌지 않는 동안 빠지거나 겹치지 않습니다. 두 쪽 사이에
계산(업로드, 스캔, 판정, EPSS나 KEV 갱신, 매일 계산)이 돌면 결과가 쪽 경계를 넘어
두 쪽에 모두 나오거나 어느 쪽에도 나오지 않을 수 있습니다. 목록이 빠짐없이 필요하면
첫 쪽부터 다시 읽습니다. 커서는 어느 경우에도 계속 쓸 수 있습니다. 커서는 한
프로젝트에 묶여 있어서, 다른 프로젝트 목록의 커서는 다른 정렬의 커서처럼 422입니다.

이때 결과마다 다음 필드가 붙습니다.

| 필드 | 뜻 |
|---|---|
| `priority_tier` | 서비스 없이 계산해 저장한 등급. 포털이 처음 계산하기 전에는 null |
| `priority_reasons` | 근거 코드. 규칙 순서입니다 |
| `priority_model` | 계산한 모델. `p1`, [배포 기록](./deployment-records-api.md)이 켜져 있으면 `p2` |
| `priority_computed_at` | 저장된 값이 마지막으로 바뀐 시각. 같은 값이 나온 계산은 이 시각을 바꾸지 않습니다 |
| `service_priorities` | 프로젝트가 속한 서비스 가운데 내가 볼 수 있는 서비스마다, 서비스 이름 순으로 `service_id`, `service_name`, 서비스의 `exposure`와 `environment`, 그 서비스 기준의 `priority_tier`와 `priority_reasons`. 해당 서비스가 없으면 빈 목록이고, 결과에 현재 모델의 저장값이 없으면 null |

결과에 저장된 등급은 노출과 환경을 모름으로 보고 계산하므로 등급이 올라가 있습니다.
서비스 기준의 등급은 목록을 읽을 때마다 저장된 근거 코드와 서비스가 선언한 값으로
계산하므로, 서비스의 노출을 바꾸면 다음에 읽을 때 반영됩니다. 내가 볼 수 없는
서비스는 나오지 않고, 연결이 더는 유효하지 않은 서비스(프로젝트가 서비스 소유 그룹이나
조직 밖으로 옮겨졌거나 보관된 경우)도 나오지 않습니다. 목록은 쪽 길이와 관계없이
문장 두 개를 더 실행해 서비스를 읽습니다.

이 등급은 무엇을 먼저 고칠지 정하는 사람을 위한 값입니다. 빌드 게이트 조건이
아니며 게이트는 이 값을 읽지 않습니다.

### 조치 기한 {#sla}

상태가 있는 결과에는 모두 조치 기한이 있습니다. `due_on`은 기한의 마지막 날(UTC)이며,
`sla_started_at`의 UTC 날짜에 검사와 심각도별 기간과 `sla_paused_days`를 더한 날입니다.
기한 계산은 근거 실행이 처음 결과를 본 때부터 시작합니다. 시크릿은 처음 탐지한 때부터,
[기준 출처](#baseline-source) 전환으로 관리 흐름에 들어온 결과는 전환한 때부터 셉니다.
같은 실행에서 다른 결과를 대신하는 결과(패키지 버전을 올린 경우, 또는 줄 번호에 따라
지문이 정해지던 결과가 위치만 옮긴 경우)는 대신한 결과의 시작 시각을 이어받습니다.
`fixed` 뒤에 다시 나타난 결과도 원래 시작 시각을 유지하므로 바로 기한 초과일 수 있습니다.

기간은 `SECURITY_FINDING_SLA_DAYS_<CHECK>_<SEVERITY>`가 설정되어 있으면 그 값을,
없으면 검사의 기본값(시크릿 탐지는 critical·high·medium·low 순서로 7·7·14·30일)을,
그것도 없으면 `VULN_SLA_DAYS_<SEVERITY>`를 씁니다. [환경 변수 참조](./env-variables.md)를
봅니다. `info`와 `unknown`에는 기간이 없고, 관리 흐름 밖의 결과와 보조 출처의 결과에도
없습니다. 이 결과들의 `due_on`은 null입니다.

`pauses_sla`가 켜진 승인된 예외는 기한 계산을 멈춥니다. 예외가 적용되는 동안
`sla_paused`는 `true`이고 `due_on`은 null입니다. 예외가 끝나면 멈춘 일수를
`sla_paused_days`에 더하고 기한도 그만큼 뒤로 옮기므로, 결과는 남아 있던 일수를 그대로
가집니다. 일수는 UTC 기준 하루 단위로 셉니다. 한 시간마다 도는 작업과 기한을 바꿀 수 있는
모든 변경이 `due_on`을 최신으로 유지합니다. 예외의 마지막 날이 지난 뒤 최대 한 시간 동안은
결과에 기한이 없는 것처럼 보일 수 있습니다.

`overdue`는 결과가 열려 있고(`new`, `analyzing`, `exploitable`) 멈추지 않았으며
`due_on`이 오늘(UTC)보다 앞이면 `true`입니다. 보관된 프로젝트의 결과는 기한 초과나 기한 임박으로 보지 않습니다. `sla` 필터는 다음 결과를 남깁니다.

| 값 | 결과 |
|---|---|
| `overdue` | `overdue`가 `true`인 결과 |
| `due_soon` | 열려 있고 멈추지 않았으며 `due_on`이 오늘이거나 `due_within_days`일 안인 결과 |
| `paused` | 오늘 `pauses_sla`가 켜진 예외가 적용되는 결과 |
| `none` | `due_on`이 없고 멈추지도 않은 결과 |

<!-- docs-uat: id=security-findings-sla-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?sla=late expect=status:422 tier=nightly -->
- `sla=late`처럼 목록에 없는 값은 422입니다.

<!-- docs-uat: id=security-findings-due-within-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?sla=due_soon&due_within_days=366 expect=status:422 tier=nightly -->
- `due_within_days`가 365보다 크면 422입니다.

매일 03:05 UTC에 도는 작업이, 직전 실행 이후 기한을 넘긴 열린 결과가 있으면 그
프로젝트를 볼 수 있는 사람에게 프로젝트마다 앱 알림 하나를 보냅니다.
[관리자 가이드](../admin-guide/security-check-uploads.md#finding-sla)를 봅니다.

### SCA와 컨테이너의 기준 출처 {#baseline-source}

`sca`와 `container` 검사는 포털 자체 스캔과 SARIF 업로드라는 두 출처를 가질 수
있고, 그중 하나가 기준 출처입니다. 포털 자체 스캔이 기준 출처인 동안 그 검사의
SARIF 결과는 보조 출처입니다. 실행이 상태를 붙이지 않고, 목록은
`include_secondary`가 `true`일 때만 이 결과를 보여 줍니다. 이런 결과는
`secondary_source`가 `true`입니다. 출처가 바뀌기 전의 상태가 남아 있을 수
있지만, 실행이 그 상태를 더 바꾸지는 않습니다. 그 검사에 대한 포털 자체 스캔의
결과는 프로젝트의 취약점 탭에 있습니다.

프로젝트에서 그 검사의 취약점 판정이 결과 기록으로 옮겨졌고(프로젝트의
`verdict_cutover`) 포털 자체 스캔이 기준이면, 이 목록에 포털의 결과도 나옵니다.
패키지와 취약점마다 결과가 하나이고, 포털의 기본 브랜치 스캔이 판정합니다. 결과마다
어느 출처가 보고했는지 `observed_by`(`sarif`, `portal`)에 적힙니다. 이때 보조 출처
규칙은 결과마다 적용됩니다. 포털 스캔도 보고한 SARIF 결과는 포털의 결과이고, SARIF만
보고한 결과만 보조 출처입니다. 판정을 옮기기 전이거나 SARIF 업로드가 기준인 동안에는
목록에 포털의 결과가 나오지 않습니다.

<!-- docs-uat: id=security-findings-source-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?source=ci expect=status:422 tier=nightly -->
- `source` 필터는 그 출처가 보고한 결과만 남깁니다. `source=ci`처럼 `sarif`나
  `portal`이 아닌 값은 422입니다.

판정을 옮긴 검사에서는 `verdict_cut_over`가 `true`이고 결과에 상태가 두 가지
있습니다. `status`는 생명주기입니다. 기준 스캔이 더 이상 보고하지 않으면 해결되고,
다시 나타나면 다시 열립니다. `verdict_status`는 사람이 내린 판정이고, 아무도 판정하지
않았으면 `new`입니다. 상태 변경은 이 값에서 시작하므로 `expected_status`에도 이 값을
적습니다. 그 밖의 결과에서는 `verdict_cut_over`가 `false`, `verdict_status`가
null이고 `status` 하나만 있습니다. `due_source`는 `due_on`이 어느 기한인지 알려
줍니다. 취약점 탭에서 사람이 정한 날짜가 정책 기한보다 늦지 않으면 `manual`, 아니면
`sla`입니다.

`baseline_sources`는 두 검사를 항상 `sca`, `container` 순서로 보여 줍니다. 지금
적용되는 출처(`baseline_source`), 팀 관리자가 고정한 출처(`configured_source`,
기본 규칙이면 null), 다른 필터와 관계없이 접어 둔 결과 수(`secondary_total`)를
담습니다. 출처를 정하고 바꾸는 방법은
[SCA와 컨테이너의 기준 출처](../admin-guide/security-check-uploads.md#baseline-source)에
있습니다. 출처 변경으로 관리 흐름에 들어온 결과에는 `source_switched_at`이 있고,
SLA는 그때부터 셉니다.

### 결과를 해결할 수 없는 검사 {#baseline-key-missing}

`baseline_key_missing_check_types`는 업로드는 받았지만 활성 근거 업로드 키가 없는
검사의 목록입니다. 결과는 근거 실행만 해결할 수 있으므로, 팀 관리자가 키를
지정하기 전까지 이 검사의 결과는 열린 채로 남습니다.
[근거 업로드 키](../admin-guide/security-check-uploads.md#baseline-keys)를 봅니다.

## 결과 하나 {#detail}

`GET /v1/projects/{project_id}/findings/{finding_id}`는 결과를 돌려줍니다. 우선순위 필드가
켜져 있으면 목록과 같은 [우선순위 필드](#priority)도 함께 돌려주고, 다음을 돌려줍니다.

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
- `observations`: `sca`와 `container`에서 결과를 보고한 포털 자체 스캔. 최신순으로
  최대 50개이고, 스캔과 그 종류·상태·ref, 일치한 패키지 버전(`package`, 버전만은
  `installed_version`), 수정된 버전을 담습니다. `observation_total`은 전체 수입니다. 항목마다 취약점 탭의 해당
  스캔 행(`vulnerability_finding_id`)을 가리킵니다. 다른 검사이거나 SARIF 업로드만
  보고한 결과에서는 비어 있습니다.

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

[기준 출처](../admin-guide/security-check-uploads.md#baseline-source)가 포털 자체
스캔인 SCA·컨테이너 검사는 업로드한 결과를 보조 출처로 둡니다(판정이 결과 기록으로
옮겨진 검사에서는 포털 스캔이 보고하지 않은 SARIF 결과만). 이런 결과의 상태는
여기서 바꾸지 않습니다. 변경 요청은 문제 유형 `security-finding-secondary-source`와
`reason` `secondary_source`인 409를 받고, 일괄 변경은 결과마다 같은 이유를 알립니다.
두 사람 승인을 요청하거나, 출처가 바뀌기 전에 열린 요청을 승인해도 같은 문제 유형과
`reason` `subject_state`인 409를 받습니다. 이런 요청을 거절하는 것은 그대로
가능합니다.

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
않습니다. 응답은 두 사람 승인 요청과 함께 202이고, 요청한 사람이 아닌 팀 관리자가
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

`justification`과 `revocation_confirmed`는 모든 결과에 적용됩니다. 응답은 `target_status`,
`total`, `succeeded`, `failed`를 담고, 고른 결과를 `results`에 요청 순서대로 나열하며 결과마다 `status_code`를, 거부된 결과에는 `error`와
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

상태 변경, 일괄 변경, 담당자 변경, 보류 결정, 검사 대상 폐기, 예외 요청과 철회,
`/v1/transition-approvals`의 요청·결정,
[기준 출처](../admin-guide/security-check-uploads.md#baseline-source) 변경은 어떤
결과나 프로젝트, 검사를 다루든 사용자마다 하나의 한도를 함께 씁니다. 한도는
`SECURITY_FINDING_MUTATION_RATE_LIMIT`(기본값 `30/minute`)입니다. 보안 결과와 SCA
결과의 티켓 확인은 `TICKET_STATUS_REFRESH_RATE_LIMIT` 한도 하나를 함께 씁니다. 한도를
넘으면 429를 받습니다.

## 보류와 검사 대상 {#holds}

어떤 해결은 자동으로 기록하지 않습니다. 근거 실행 하나가 한꺼번에 많은 결과를
해결하려 할 때, 도구 버전이 바뀌었을 때, 실행의 규칙 목록으로는 규칙을 검사했는지 알
수 없을 때, 검사 대상을 더 이상 검사하지 않을 때는 그 해결을 사람이 정하도록
보류합니다. 보류 하나는 근거 실행 하나가 검사 대상 하나(도구 계열과 검사 대상의 쌍)에서
기록했을 해결의 묶음이고, 이유를 함께 담습니다. 보류된 동안 결과는 열린 채로 남습니다.

### 보류 목록 {#holds-list}

`GET /v1/projects/{project_id}/security-checks/{check_type}/holds`는 그 검사의
보류를 최신순으로 돌려주고, 다음 페이지의 커서를 함께 돌려줍니다. Viewer 역할이
필요합니다.

| 매개변수 | 값 | 남기는 보류 |
|---|---|---|
| `status` | `open`, `released`, `dismissed` | 이 상태의 보류. 여러 번 줄 수 있고, 없으면 모든 상태입니다 |
| `limit` | 1~200, 기본값 50 | |
| `cursor` | 이전 페이지의 `next_cursor` | |

보류마다 검사 대상(`unit`), 해결을 보류한 실행(`run_id`, `run_received_at`),
`reason`, 처음 보류한 결과 수(`finding_count`), 지금 보류 중인 결과 수(`held_count`),
기다리는 두 사람 해제 요청이 있으면 `pending_approval_id`, 그리고
`designator_known`(아래 참고)이 담깁니다.

<!-- docs-uat: id=security-findings-holds-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds expect=status:401 tier=nightly -->
- 토큰이 없으면 목록 요청은 401입니다.

<!-- docs-uat: id=security-findings-holds-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds expect=status:404 tier=nightly -->
- 볼 수 없는 프로젝트는 404입니다.

### 해제와 기각 {#holds-decide}

`POST .../holds:release`는 보류된 해결을 기록하고, `POST .../holds:dismiss`는 결과를
열린 채로 둡니다. 둘 다 `hold_ids`를 최대 50개, 앞뒤 공백을 빼고 10자 이상인 `justification`을 받고,
팀 관리자 역할이 필요합니다. 응답은 일괄 상태 변경처럼 요청 순서대로 보류마다
`status_code`, `error`, `hold_status`를 담습니다.

해제는 보류를 만든 실행이 해결했을 방식 그대로 결과를 해결합니다. 해결 시각은 해제한
시각이 아니라 그 실행의 수신 시각(`run_received_at`)이고, `resolution_context`에는
보류 이유가 담깁니다(`drop_hold`, `tool_version_changed`, `rules_listing_hold`,
`unit_retired_hold`, `initial_calc`). 폐기된 검사 대상의 보류는 예외입니다. 그
실행은 결과를 마지막으로 보고한 실행이므로 결과는 해제한 시각에 해결되고,
`unit_retired_hold` 해결은 평균 해결 시간 계산에서 뺍니다. 같은 검사의 다른 활성 검사 대상이 아직 보고하는
결과는 보류에서 빠지지만 해결되지는 않습니다. 사람이 닫은 결과는 상태를 그대로 두고
해결 시각만 기록합니다. 해제한 결과를 이후 근거 실행이 다시 보고하면 평소처럼 다시
열립니다.

기각은 보류된 결과를 검사 대상에서 보고된 상태로 되돌립니다. 결과는 열린 채로 남고,
그 대상의 다음 근거 실행이 다시 판정합니다.

해제할 수 없는 사람(업로드 명세 4.5절): 보류를 만든 실행의 근거 업로드 키를 지정한
사람과 그 키를 만든 사람은 해제할 수 없습니다(`error` `baseline_key_holder`, 403).
키가 지정과 함께 삭제되었거나 지정한 사람의 계정이 삭제되어 누가 지정했는지 알 수
없으면, 키를 만들지 않은 슈퍼 관리자만 해제할 수 있습니다(`designator_unknown`, 403).
포털 자체 스캔의 보류에는 키가 없습니다. 포털 실행을 저장할 때 기록한 스캔 요청자가 키
지정자의 자리에 서서 해제할 수 없습니다(`baseline_key_holder`, 403, 슈퍼 관리자도
같음). 이 기록은 계정이나 스캔에 연결되어 있지 않으므로 보존 정책이 스캔을 삭제하거나
계정이 지워진 뒤에도 유지됩니다. 예약 스캔의 요청자는 예약을 마지막으로 고친
사람(고친 사람이 없으면 만든 사람)입니다. 웹훅이 시작한 스캔은 아무도 빼지 않고(푸시한
계정은 메타데이터의 `vcs_sender`에 참고용으로만 남습니다), 포털이 스캔을 시작한 주체를 기록하기 전에 저장된 포털 실행은 지정자를 알 수
없는 경우로 다룹니다(`designator_unknown`). 이런 보류에서 목록의 `designator_known`은
시작한 주체가 기록되었는지를 나타냅니다.
검사 대상을 직접 폐기한 사람은 그 폐기가 연 보류를 해제할 수 없습니다(`target_retirer`,
403. `/v1/transition-approvals`에서 결정하면 `reason`이 `self_decision`이고 문제 유형이
`security-finding-hold-target-retirer`인 403을 받습니다).
기각은 아무것도 해결하지 않으므로 이런 제한이 없습니다.

보류마다 받을 수 있는 다른 응답은 404 `not_found`(이 프로젝트 검사의 보류가 아님)와,
403 다음에 오는 아래 `error` 값의 409입니다.

| `error` | 뜻 |
|---|---|
| `hold_closed` | 이미 해제되었거나 기각된 보류 |
| `secondary_source` | 보조 출처의 보류. 기준 출처가 포털 자체 스캔인 검사에서 SARIF 업로드가 만든 보류이거나, SARIF 업로드가 판정하는 검사에서 포털 자체 스캔이 만든 보류입니다. 해제하지 않습니다(기각은 가능하고, 해제 요청은 문제 유형 `security-finding-secondary-source`인 409를 받습니다) |
| `approval_required` | 게이트 정책의 `approval_required_statuses`에 `fixed`가 있음. `POST /v1/transition-approvals`에 `hold_id`와 `target_status` `fixed`로 해제를 요청하고, 그 요청을 승인하면 해제가 기록됩니다 |
| `findings_have_open_requests` | 보류의 모든 결과에 각자의 상태 변경 요청이 기다리는 중(`skipped_finding_ids`) |

자기 상태 변경 요청이 기다리는 결과는 보류에 남고, 나머지 결과만 해제됩니다. 이때
보류는 열린 채로 남습니다(`skipped_finding_ids`, `hold_status` `open`). 그 요청이
결정된 뒤 다시 해제합니다. 승인된 해제 요청도 같은 규칙을 따르고, 아무것도 해제하지
못하는 요청을 승인하면 409 `subject_state`를 받으며 요청은 그대로 남습니다.

보류가 다른 방법(기각, 직접 해제, 결과를 다시 보고하는 근거 실행, 보관 처리)으로
닫히면, 그 보류에서 기다리던 해제 요청은 결정한 사람 없이 이유를 적은 메모와 함께
거절된 것으로 닫힙니다.

<!-- docs-uat: id=security-findings-holds-release-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds:release expect=status:401 tier=nightly -->
- 토큰이 없으면 해제 요청은 401입니다.

<!-- docs-uat: id=security-findings-holds-release-422 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds:release expect=status:422 tier=nightly -->
- 본문이 없는 해제 요청은 422입니다.

### 검사 대상 폐기 {#targets-retire}

`POST .../targets/retire`는 근거 실행 없이 `SECURITY_CHECK_TARGET_RETIRE_DAYS`가
지나기를 기다리지 않고 그 검사의 검사 대상을 바로 폐기합니다. `unit_ids`를 최대
50개(결과의 `units`에 있는 `unit_id`나 보류의 `unit`)와 10~500자의 `reason`을 받고,
팀 관리자 역할이 필요합니다. 폐기는 아무것도 해결하지 않습니다. 폐기한 대상만 아직
보고하던 결과는 `unit_retired` 이유로 보류되어 폐기한 사람이 아닌 팀 관리자가
해제하거나 기각합니다.
이후 그 대상의 근거 실행이 오면 대상은 다시 활성이 됩니다. 이 검사에 없는 대상은
404, 이미 폐기된 대상은 `reason`이 `unit_retired`인 409를 받고, 어느 경우든 아무
대상도 폐기하지 않습니다.

기각된 폐기 보류는 같은 근거로 다시 열지 않습니다. 더 새로운 근거 실행 없이 대상이
돌아왔다가 다시 폐기되면, 그 결과는 폐기된 대상에서 열린 채로 남습니다.

<!-- docs-uat: id=security-findings-targets-retire-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/targets/retire expect=status:401 tier=nightly -->
- 토큰이 없으면 폐기 요청은 401입니다.

### 응답 순서, 잠금, 감사 {#holds-order}

이 쓰기 요청은 다음 순서로 응답합니다. 인증(401), 형식에 맞지 않는 본문(422), 결과
기능이 꺼져 있음(404), 프로젝트(404), 역할(403), 보관된 프로젝트(409), 그다음
보류나 대상 하나하나입니다. 결과 변경과 마찬가지로 같은 검사의 업로드를 최대 10초까지
기다리고, 그래도 끝나지 않으면 `Retry-After`와 함께 503을 받습니다. 해제된 결과,
보류 결정, 폐기된 대상, 보류와 함께 닫힌 요청마다 감사 로그 항목을 하나씩 남기며,
행동한 사람을 기록합니다(업로드나 보관 처리가 보류를 닫았으면 사람은 비어 있습니다).

## 예외 {#exceptions}

예외는 결과의 위험을 정해진 날까지 받아들이는 기록이며, 사유와 승인한 두 번째 사람이
함께 남습니다. 예외는 결과의 `status`를 바꾸지 않습니다. 예외가 적용되는 동안 결과는
`effective_status`에서 `suppressed`로 보이고, 예외가 끝나면 원래 상태로 다시
보입니다. 그래서 어느 게이트에서도 사람이 `suppressed`를 직접 정할 수 없습니다.

| `scope_kind` | 적용 대상 | 필드 |
|---|---|---|
| `finding` | 결과 하나 | `security_finding_id`. 게이트는 그 결과의 게이트입니다 |
| `project_rule` | 프로젝트에서 한 게이트의 규칙 하나에 해당하는 모든 결과 | `check_type`, `rule_id` |
| `path_pattern` | 위치가 패턴에 맞는 모든 결과. 모든 게이트 또는 게이트 하나 | `path_pattern`. 선택으로 `check_type`, 그리고 그와 함께 `rule_id` |
| `group_rule` | 그룹의 모든 프로젝트와, `GROUP_CASCADE_ENABLED`가 켜져 있으면 하위 그룹의 모든 프로젝트에서 한 게이트의 규칙 하나에 해당하는 모든 결과 | `check_type`, `rule_id`. 그룹에서 요청합니다 |

경로 패턴은 결과의 `location_uri`에 맞추는 glob입니다. `*`는 디렉터리 하나 안의
임의 문자열, `?`는 디렉터리 하나 안의 문자 하나, `**`는 디렉터리를 넘는 임의
문자열이며, `**/`는 디렉터리가 없는 경우에도 맞습니다(`src/**/test_*.py`는
`src/test_a.py`에도 적용됩니다). 위치 전체가 맞아야 하며, 위치 안의 줄바꿈은 일반
문자로 다룹니다. 패턴의 첫 디렉터리나 파일 이름은 와일드카드 없이 적어야 합니다.
`tests/**`는 받지만 `**/tests/*`나 `*`는 `reason`이 `path_pattern_too_wide`인 422로
거절합니다. 패턴 하나에는 와일드카드 문자(`*`, `?`)를 16개까지 쓸 수 있으며, 더 많으면
`reason`이 `path_pattern_too_complex`인 422를 받습니다. 위치가 없는 결과에는 패턴이
적용되지 않습니다.

승인된 예외 여러 개가 한 결과에 적용되면 결과는 범위가 가장 좁은 예외를
기록합니다. 순서는 `finding`, `project_rule`, `path_pattern`, `group_rule`이고, 같은
범위끼리는 더 오래 유지되는 예외를 고릅니다. 그 예외가 끝나면 결과는 다음 예외로
넘어갑니다.

### 예외 요청 {#exceptions-request}

앞의 세 범위는 `POST /v1/projects/{project_id}/finding-exceptions`로, 그룹 규칙은
`POST /v1/groups/{group_id}/finding-exceptions`로 요청합니다. 두 엔드포인트 모두 다음
필드를 받습니다.

| 필드 | 뜻 |
|---|---|
| `justification` | 위험을 받아들이는 이유. 10자에서 4000자 |
| `decision_kind` | `accept`, 또는 다른 통제가 위험을 줄이면 `compensating_control` |
| `expires_on` | 예외가 적용되는 마지막 날(UTC). 오늘 이후이고 `SECURITY_FINDING_EXCEPTION_MAX_DAYS`일(기본값 180) 이내여야 합니다 |
| `pauses_sla` | 선택. 기본값 `false`. `true`이면 승인된 동안 적용 대상 결과의 조치 기한 계산을 멈춥니다. 기한을 멈출지는 요청자가 직접 정하고 승인자가 그 선택을 봅니다 |
| `approval_target_user_id` | 선택. 승인을 부탁할 팀 관리자 |

응답은 201이며, `requested` 상태의 예외와 같은 호출이 연 두 사람 승인 요청의
`approval_id`를 돌려줍니다. 요청자가 아닌 그룹의 팀 관리자가
[승인 대기 목록](../user-guide/approvals.md)에서 승인하거나 거절하며, 거절하려면
사유가 필요합니다. 승인하면 예외가 적용되는 모든 결과에 바로 기록되고, 나중에 업로드로
들어오는 결과에도 기록됩니다.

요청할 수 있는 사람은 다음과 같습니다. 결과 하나의 예외는 프로젝트 그룹의
Developer가 요청할 수 있습니다. 더 넓은 범위(`project_rule`, `path_pattern`,
`group_rule`)는 팀 관리자가 요청하므로 팀 관리자 두 사람이 합의하게 됩니다.
Developer가 요청하면 `reason`이 `wide_scope_needs_group_admin`인 403을 받습니다.
승인을 부탁할 사람은 결정할 수 있는 사람이어야 하고(422
`approval_target_ineligible`), 요청자 본인일 수 없습니다(422
`approval_target_is_requester`).

응답은 다음 순서를 따릅니다. 인증(401), 형식에 맞지 않는 본문(422), 결과 기능이
꺼져 있음(404), 프로젝트나 그룹(볼 수 없으면 404), 역할(403), 결과(404), 범위에
필요한 역할(403), 보관된 프로젝트(409), 범위에 없는 필드(422 `scope_fields`)나
허용되지 않는 패턴, 만료일(422 `expiry_not_after_today` 또는 `expiry_beyond_cap`,
`latest_allowed` 포함), 승인을 부탁할 사람, 그리고 같은 범위의 예외가 이미 요청되었거나
승인된 경우(409 `exception_exists`, 그 예외의 `exception_id` 포함) 순서입니다.

<!-- docs-uat: id=finding-exceptions-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/finding-exceptions expect=status:401 tier=nightly -->
- 토큰이 없으면 요청은 401입니다.

<!-- docs-uat: id=finding-exceptions-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/finding-exceptions expect=status:404 tier=nightly -->
- 볼 수 없는 프로젝트는 404입니다.

기준이 포털 자체 스캔인 SCA·컨테이너 검사에서는 업로드가
[보조 출처](../admin-guide/security-check-uploads.md#baseline-source)이며, 그 결과에는
상태가 없으므로 예외도 둘 수 없습니다(판정이 결과 기록으로 옮겨진 검사에서는 포털
스캔이 보고하지 않은 SARIF 결과만 해당합니다. 포털의 결과에는 예외를 둘 수 있고, SLA를
멈추는 예외는 그 결과의 SLA를 멈춥니다). 그런 결과 하나의 예외를 요청하면 프로젝트,
역할, 보관 여부에 대한 응답 다음에 `reason`이 `secondary_source`이고 문제 유형이
`finding-exception-secondary-source`인 409를 받습니다. 요청이 기다리는 동안 검사가 보조
출처로 바뀌었으면 승인도 같은 문제 유형의 409를 받습니다. 더 넓은 범위의 예외는 요청할
수 있지만, 그 검사의 업로드가 다시 기준이 되기 전까지는 그 결과에 기록되지 않고, 기준이
되는 즉시 기록됩니다.

요청이 기다리는 동안 `SECURITY_FINDING_EXCEPTION_MAX_DAYS`를 줄여서 요청한 날부터
센 기간이 새 상한을 넘게 되면, 그 요청은 승인할 수 없고(409) 거절만 할 수 있습니다.
보관된 프로젝트의 예외는 요청하거나 승인할 수 없습니다.

### 예외 읽기 {#exceptions-read}

`GET /v1/projects/{project_id}/finding-exceptions`는 프로젝트의 예외와, 프로젝트
그룹 및 상위 그룹의 그룹 규칙을 최신순으로 나열하며, 그룹 규칙에는
`inherited: true`가 붙습니다. `GET /v1/groups/{group_id}/finding-exceptions`는 그룹과
상위 그룹의 그룹 규칙을 나열합니다. 두 엔드포인트 모두 `status`(반복 가능, `requested`, `approved`, `rejected`, `expired`, `revoked` 중 하나),
`limit`(1~100, 기본값 50), `cursor`를 받고, 프로젝트 목록은 결과 하나의 예외만
읽는 `security_finding_id`도 받습니다. `covered_finding_count`는 지금 그
예외를 기록한 결과의 수이며, 프로젝트 목록에서는 그 프로젝트 안의 결과만 셉니다.
결과 하나의 예외에는 `subject_ref`(패키지 결과는 권고 ID, 그 밖의 결과는 규칙 ID),
`subject_package_purl`, `subject_location`도 들어 있어 화면이 다시 조회하지 않고
이름을 보여 줄 수 있습니다. 더 넓은 범위의 예외에서는 null입니다. 읽으려면 Viewer
역할이 필요합니다.

SCA API의 취약점(`GET /v1/vulnerability_findings/{finding_id}`)에는
`security_finding_id`가 있고, 예외 요청이 가리키는 결과입니다. 그 행이 아직 결과와
연결되지 않았거나, 업로드가 기준 출처인데 연결된 결과를 포털 자체 스캔만 본 경우에도
null입니다. 이런 결과는 결과 API에 없어서 예외를 요청할 수 없습니다.

### 예외 철회 {#exceptions-revoke}

`POST .../finding-exceptions/{exception_id}/revoke`에 `reason`을 보내면 승인된
예외를 마지막 날 전에 끝냅니다. 그룹의 팀 관리자나 예외를 요청한 사람이 철회할
수 있고, 그 밖의 사람은 403을 받습니다. 승인되지 않은 예외와 보관된 프로젝트의
예외는 `reason`이 `not_approved`인 409를 받습니다. 그룹 규칙은 그룹에서
철회합니다. 철회된 예외가 적용되던 결과는 다음으로 적용되는 예외로 넘어가거나, 적용되는
예외가 없게 됩니다.

철회는 상태 변경과 마찬가지로 같은 검사의 업로드를 모두 합쳐 최대 10초까지
기다립니다. 그래도 업로드가 처리 중이면 `Retry-After` 헤더와 함께 503을 받습니다.
승인도 같고, 다른 변경과 잠금이 충돌해 PostgreSQL이 요청 하나를 실패시킨 경우도
같습니다. 여러 검사나 프로젝트에 걸친 예외는 프로젝트를 다루기 전에 정해진 순서로 각
검사의 잠금을 잡습니다.

### 만료 {#exceptions-expiry}

예외는 `expires_on`까지 적용됩니다. 매일 도는 작업(02:55 UTC, 보안 검사 작업자)이
마지막 날이 지난 승인된 예외를 `expired`로 바꾸고, 그 예외를 기록한 결과에서 지우며,
그룹의 팀 관리자에게, 그리고 아직 그 프로젝트나 그룹을 볼 수 있는 요청자와 승인자에게
앱 알림을 보냅니다. 마지막 날이 끝난 뒤
작업이 돌기 전까지는 업로드가 새 결과에 그 예외를 기록하지 않습니다.

예외는 지우지 않으며, 기록은 프로젝트나 그룹과 함께 남습니다. 요청, 결정, 철회는
각각 예외에 대한 감사 로그 항목을 남기고, 기록된 예외가 바뀐 결과도 사람, 업로드,
만료 작업 중 무엇이 바꾸었든 결과마다 항목을 하나씩 남깁니다.
