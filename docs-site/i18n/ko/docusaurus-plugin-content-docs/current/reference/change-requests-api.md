---
id: change-requests-api
title: 변경 요청 API
description: 정책 변경 요청을 읽고, 다른 사람이 낸 요청을 적용하거나 거절하고, 내가 낸 요청을 철회합니다.
sidebar_label: 변경 요청 API
---

# 변경 요청 API

:::note 설정으로 켭니다
변경 요청은 0.32.0부터 기본으로 켜져 있습니다. `CHANGE_REQUESTS_ENABLED=false`(Helm은
`env.changeRequests=false`)로 끕니다. 꺼져 있는 동안 아래 경로는 모두 없는 경로와
똑같이 404로 응답하고, 승인 대기열(`GET /v1/transition-approvals`)에는
`change_requests`와 `change_requests_total` 필드가 없습니다. OpenAPI 문서(`/openapi.json`)에도 이 경로와
필드가 나오지 않습니다.
:::

변경 요청은 두 번째 사람의 결정을 기다리는 정책 변경입니다. [아래에 적은
변경](#what-waits)이 차단을 약하게 만들면 정책을 바꾸는 대신 요청을 기록하고, 요청자가 아닌
관리자가 그 요청을 적용하거나 거절합니다. 게이트별 정책과 조직의 변경 설정은
[검사 정책 API](check-policies-api.md)가 요청을 만들고, 빌드 게이트 정책, 적용 제외
선언, 근거 업로드 키 쓰기도 요청을 만듭니다([자세히](check-policies-api.md#other-writes)).
서비스의 노출이나 환경을 낮추는 변경과, 프로젝트의 서비스 등급을 낮추는 연결이나 해제도 요청을 엽니다([자세히](services-api.md#approval)). 이 문서는 요청을 읽고 결정하는 방법을 다룹니다.

```
GET   /v1/change-requests
GET   /v1/change-requests/{change_request_id}
POST  /v1/change-requests/{change_request_id}/decision
POST  /v1/change-requests/{change_request_id}/cancel
```

모든 엔드포인트는 로그인한 사용자가 필요합니다. 오류는 Problem Details
(`application/problem+json`) 형식이며 `reason` 값을 함께 보냅니다.

`GET /v1/change-requests`는 `state`를 필터로 받으며, 이 파라미터는 반복할 수
있습니다(`?state=pending&state=applied`). 응답은 오래된 순서로 한 페이지이며
`{"items": [...], "total": N, "page": 1, "page_size": 50}` 형태입니다. `total`은 조건에
맞고 볼 수 있는 요청 전체의 수이므로, `page * page_size`가 `total`보다 작으면 읽을 것이
더 있습니다. `page`는 1부터 시작하고 `page_size`는 지정하지 않으면 50, 최대 200입니다.
범위를 벗어난 값에는 422로 응답합니다. 결정한 요청은 `state=pending`에서 빠지고 뒤의
요청이 앞으로 당겨지므로, 결정한 뒤에는 다음 페이지가 아니라 같은 페이지를 다시 읽으세요.

## 승인을 기다리는 변경과 기다리지 않는 변경 {#what-waits}

조직이 승인을 요구하는 동안([`policy_change_approval`](check-policies-api.md#approval))
다음 변경은 차단을 약하게 만들 때 승인을 기다립니다.

- 그룹이나 조직의 검사별 정책
- 그룹이나 조직의 빌드 게이트 정책
- 차단하는 게이트의 적용 제외 선언과 기준 업로드 키 지정, 교체, 해제
- 서비스의 노출이나 환경을 낮추는 변경, 프로젝트의 서비스 등급을 낮추는 연결과 해제
- 이전 [소스 매칭의 근거](../admin-guide/source-matching.md#off) 해제
- 프로젝트의 문제 항목을 줄이는
  [소스 매칭에 대한 결정](../user-guide/components-and-licenses.md#source-match-decide)의 사용
- 조직의 [변경 설정](check-policies-api.md#settings): `policy_change_approval`을 낮추거나
  `gate_policy_floor`를 끄거나 `gate_reflects_exceptions`를 켜는 변경

위 목록은 `loosening_only`일 때입니다. `all`에서는 이 항목들을 약하게 하지 않는 변경도
게이트의 차단 여부와 관계없이 승인을 기다립니다. 프로젝트의 서비스 등급을 낮추지 않는
연결과 해제만 바로 적용됩니다.

다음 변경은 설정과 관계없이 바로 적용됩니다.

- [라이선스 정책](license-policies.md): 분류 재정의, 라이선스 예외,
  `malicious_exceptions`. 실패하던 빌드가 이 변경으로 통과할 수 있습니다.
- 그룹을 다른 상위 그룹 아래로 옮기는 것. 이동의 감사 기록에는 빌드 게이트 정책이나
  검사별 정책이 약해지는 프로젝트의 전체 수와 ID(최대 100개)가 남습니다. 이동으로 달라지는
  라이선스 정책과, 이동으로 적용되거나 적용되지 않게 되는 그룹
  [예외](gate-result-checks.md#exceptions-in-gate)는 세지 않습니다. 서비스 등급을 낮추는 이동은 거절됩니다.
- `sca`나 `container` 점검의 [기준 출처](../admin-guide/security-check-uploads.md#baseline-source)를
  고르는 것. 프로젝트의 팀 관리자에게 알림이 갑니다.

## 요청에 기록되는 내용 {#fields}

| 필드 | 뜻 |
|---|---|
| `target_kind` | 무엇을 바꾸는 요청인지 나타냅니다. `gate_policy`, `check_policy`, `not_applicable`, `baseline_key`, `org_setting`, `service_attribute`, `service_link`, `source_match` 중 하나입니다. |
| `target_id`, `target_key` | 변경 대상인 그룹, 프로젝트, 서비스 또는 조직입니다. 대상 하나에 여러 부분이 있으면 `target_key`가 그 부분(검사 종류, 설정 이름)을 가리킵니다. |
| `group_id` | 결정하는 관리자가 속한 그룹입니다. 조직 전체에 걸친 변경이면 비어 있고 슈퍼 관리자가 결정합니다. |
| `payload` | 요청한 변경 내용입니다. |
| `base_revision` | 변경 내용을 계산할 때 기준으로 삼은 조직 정책 리비전입니다. 그사이 다른 정책 변경이 반영되면 승인 시 409(`revision_conflict`)로 응답합니다. |
| `classification` | 변경이 어디서든 차단을 약하게 만들면 `loosening`, 아니면 `other`입니다. |
| `state` | `pending`, `applied`, `rejected`, `cancelled`, `expired` 중 하나입니다. |
| `justification` | 요청자가 적은 사유입니다. 없으면 null입니다. |
| `requested_by_user_id` | 요청을 연 사용자입니다. 그 계정이 삭제되었으면 null입니다. |
| `target_name`, `target_project_name` | 대상의 이름과, `service_link`일 때 프로젝트의 이름입니다. 그 그룹이나 프로젝트, 서비스를 직접 읽을 수 없으면 null이고, 조직 전체에 걸친 요청도 null입니다. 결정과 철회의 응답에서는 비어 있습니다. |
| `requested_by_name` | 요청자의 이름이며, 이름이 없으면 이메일 주소입니다. `group_id`의 구성원 목록을 읽을 수 없거나 요청자가 그 목록에 없으면 null입니다. |
| `decided_by_user_id`, `decision_note` | 결정한 사용자와 그가 남긴 메모입니다. 대기 중에는 null입니다. |
| `created_at`, `closed_at` | 요청을 연 시각과 `pending`을 벗어난 시각입니다(대기 중에는 `closed_at`이 null). |
| `expires_at` | 요청 후 14일입니다. 이 시각이 지난 대기 요청은 한 시간 안에 `expired`로 닫히고 결정할 수 없습니다. |

대상 하나에는 대기 중인 요청이 하나만 있을 수 있습니다. 대기 중인 요청이 있을 때
새 요청을 열면 409(`already_open`)로 응답합니다.

`source_match` 요청은 `payload`에 따라 두 가지입니다. `action`이 없으면 프로젝트의 근거를 해제하는
요청입니다. `apply_bundle`이면 한 브랜치에서 미리보기 하나의 결정을 사용하겠다는 요청이며
`bundle_id`, `ref`, `decision_count`, `recheck_count`(쓰지 않는 결정의 수), `allowed`(더 이상 문제로
보지 않는 항목), `newly_blocking`이 들어 있습니다. 두 목록에는 전체 수와 최대 200건이 담깁니다. 결정
자체는
[`GET /v1/projects/{project_id}/source-match/bundles/{bundle_id}`](../admin-guide/source-matching.md#api)로
읽습니다. 새 미리보기를 `"replace": true`로 확정하면 그 브랜치의 대기 중인 요청을 철회하고, 사유를
그 요청의 `decision_note`로 남기며, 요청자에게 알립니다.

## 보는 사람과 결정하는 사람 {#who-decides}

요청은 그 그룹의 구성원, 중첩 그룹이 아래로 이어질 때 상위 그룹의 구성원,
슈퍼 관리자가 볼 수 있습니다. 요청 그룹의 팀 관리자와 슈퍼 관리자가 결정합니다.
팀 관리자가 요청자 한 명뿐이면 슈퍼 관리자가 결정합니다.

요청 대상이 다른 그룹으로 옮겨지면(예: 프로젝트를 다른 그룹 아래로 옮긴 경우)
요청도 따라갑니다. 다음 결정이나 철회 때 호출한 사람을 대상이 지금 속한 그룹
기준으로 다시 확인하고, 요청에 새 그룹을 기록합니다. 그 뒤로는 목록과 승인
대기열에서도 새 그룹 사람에게 보입니다. 조직 전체로 옮겨지거나 조직 전체에서
그룹으로 옮겨지는 경우도 같습니다. 대상이 조직 전체로 옮겨진 요청에 대해 팀 관리자는
볼 수 없는 그룹의 요청과 같이 404를 받습니다.

### 관리자가 한 명인 배포 {#one-administrator}

요청자는 슈퍼 관리자라도 자기 요청을 결정할 수 없습니다(403 `self_decision`). 이 규칙은
계정을 구분할 뿐 사람을 확인하지는 않으므로, 한 사람이 계정 두 개를 쓰는 것은 막지 못합니다. 새로
설치한 포털에는 슈퍼 관리자가 한 명이고 완화에 승인이 필요하므로, 혼자서는 정책을 완화할
수 없습니다. 두 번째 사람이 결정하게 하십시오.

- 그룹 정책이면 그룹에 팀 관리자를 한 명 더 두거나 슈퍼 관리자를 한 명 더 둡니다.
- 조직 정책이나 조직의 승인 설정이면 슈퍼 관리자를 한 명 더 둡니다. **/admin/users**에서
  승격하거나, 다른 사람의 `ADMIN_EMAIL`로
  [`create_super_admin`](../admin-guide/users-and-teams.md#recovering-a-deactivated-super-admin)을
  다시 실행합니다([Helm](../installation/helm.md#first-admin)).

요청은 14일 동안 기다리므로 요청을 연 뒤에 두 번째 사람을 추가해도 됩니다. 그사이 조직의
다른 정책이 바뀌면 승인은 409 `revision_conflict`로 응답하며, 변경을 다시 요청해야 합니다.
요청자가 철회할 수도 있습니다. 승인을 끄는 것(`policy_change_approval`을 `off`로 변경)도
완화이므로 마찬가지로 두 번째 슈퍼 관리자가 필요하고, `CHANGE_REQUESTS_ENABLED`와
`CHECK_POLICIES_WRITE_ENABLED`가 모두 켜져 있어야 합니다.

프로젝트의 `sca` 점검에 첫 [근거 업로드 키](../admin-guide/security-check-uploads.md#baseline-keys)를
지정할 때도 두 번째 사람이 필요합니다. 이 게이트는 따로 정책을 두지 않으면 차단하고, 차단하는
게이트에 키를 지정하면 승인을 기다리기 때문입니다. 다른 점검은 정책으로 차단하게 하기 전까지
관찰만 하므로 첫 키가 바로 적용됩니다.

## 결정하기 {#decide}

```http
POST /v1/change-requests/{change_request_id}/decision
Content-Type: application/json

{"approve": true, "note": "Agreed for the release freeze"}
```

`note`는 선택이며 2000자까지 쓸 수 있습니다.

승인하면 같은 트랜잭션 안에서 변경이 적용되고, 조직의 정책 리비전이 1 올라가며,
요청은 `applied`가 되고, 요청자에게 알림이 갑니다. 거절은 요청만 바꿉니다.

정책 변경을 승인하려면 결정하는 사람이 요청 그룹뿐 아니라 변경으로 값이 바뀌는 모든
그룹을 관리해야 합니다(아니면 403 `not_group_admin`). 승인 시점에 요청자도 여전히 그
그룹들을 관리해야 합니다. 더는 관리하지 않으면 승인은 409 `requester_not_authorized`로
응답하고, 요청은 요청자가 철회하거나 만료될 때까지 대기 상태로 남습니다. 두 확인 모두
결정이 조직 잠금을 잡은 시점의 그룹과 소속을 기준으로 하므로, 결정이 기다리는 동안
그룹이 옮겨지거나 소속이 지워졌다면 지금 상태를 기준으로 응답합니다.

응답은 다음 순서로 정해집니다. 먼저 요청을 볼 수 있는지, 다음으로 결정할 수
있는지, 마지막으로 요청의 상태를 봅니다.

| 상태 코드 | `reason` | 경우 |
|---|---|---|
| 404 | `not_found` | 요청이 없거나 그 그룹을 볼 수 없습니다. |
| 403 | `not_group_admin` | 요청은 보이지만 그 그룹의 관리자가 아니거나, 승인할 때 변경이 미치는 그룹 중 관리하지 않는 그룹이 있습니다. |
| 403 | `self_decision` | 내가 낸 요청입니다. |
| 409 | `already_closed` | 요청이 이미 대기 상태가 아닙니다. |
| 409 | `expired` | `expires_at`이 지났습니다. |
| 409 | `requester_gone` | 요청자 계정이 삭제되었습니다. 다시 요청하십시오. |
| 409 | `revision_conflict` | 요청 이후 정책이 바뀌었습니다. 요청은 대기 상태로 남습니다. 요청을 철회하고 현재 정책을 기준으로 다시 요청하십시오. |
| 409 | `requester_not_authorized` | 요청자가 변경이 미치는 그룹 중 일부를 더는 관리하지 않습니다. 요청은 대기 상태로 남고 아무것도 바뀌지 않습니다. |
| 409 | `apply_unavailable` | 이 종류의 요청은 아직 적용할 수 없거나, [검사 정책 API](check-policies-api.md)가 꺼져 있거나, 요청 이후 그룹 상속 설정이 바뀌었거나, 요청한 변경을 더는 할 수 없습니다(읽기 전용이 된 근거 업로드 키, 사라진 프로젝트나 서비스, 다른 조직으로 옮긴 서비스, 요청이 `previous`에 기록한 값을 더는 갖지 않은 서비스나 프로젝트, 요청 이후 연결된 프로젝트가 바뀐 서비스, 더는 맞지 않는 연결), `service_attribute`나 `service_link` 요청인데 서비스 기능이 꺼져 있습니다. 요청은 대기 상태로 남고 아무것도 바뀌지 않습니다. |
| 429 | | 짧은 시간에 결정과 철회가 너무 많습니다. 다른 승인·결과 변경과 같은 한도(`SECURITY_FINDING_MUTATION_RATE_LIMIT`)를 씁니다. |
| 503 | `busy` | 다른 결정이 요청을 잡고 있습니다. `Retry-After` 뒤에 다시 시도하십시오. |

## 철회하기 {#cancel}

`POST /v1/change-requests/{change_request_id}/cancel`은 대기 중인 요청을
철회합니다. 요청자만 철회할 수 있고, 다른 사람은 403(`not_requester`)을 받습니다.
닫혔거나 만료된 요청은 409로 응답합니다. 요청자는 슈퍼 관리자가 아니어도 자기가 낸
조직 전체 요청을 철회할 수 있습니다. 다만 그 요청을 조회하거나 결정할 수는 없습니다.
대상이 지금 속한 그룹을 더는 볼 수 없는 요청자는 404를 받습니다.

## 승인 대기열에서 {#queue}

변경 요청이 켜져 있으면 `GET /v1/transition-approvals`가 볼 수 있는 대기 중
변경 요청 가운데 가장 오래된 50건을 `change_requests` 목록에, 전체 수를
`change_requests_total`에 함께 돌려줍니다. `page`와 `page_size`는 `items`에만
적용되고 `total`은 여전히 상태 변경 요청만 셉니다. 변경 요청을 모두 읽으려면
`GET /v1/change-requests?state=pending`을 페이지별로 읽으세요.
