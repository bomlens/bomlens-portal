---
id: check-policies-api
title: 검사 정책 API
description: 보안 검사 게이트별 적용 방식을 그룹과 조직 단위로 읽고 쓰며, 어떤 변경이 두 번째 사람의 승인을 기다리는지 정합니다.
sidebar_label: 검사 정책 API
---

# 검사 정책 API

:::note 설정으로 켭니다
검사 정책 API는 기본적으로 꺼져 있습니다. `CHECK_POLICIES_WRITE_ENABLED=true`
(Helm은 `env.checkPoliciesWrite=true`)로 켭니다. 설정이 꺼져 있는 동안 아래 모든
경로는 없는 경로와 똑같이 404로 응답하고, OpenAPI 문서(`/openapi.json`)에서도
빠집니다. 아직 이 정책을 읽는 게이트가 없으므로 API를 켜도 빌드 결과는 바뀌지
않습니다.
:::

검사 정책은 게이트 하나(`sca`, `sast`, `secret_detection`, `iac`, `container`,
`dast`)를 어떻게 적용할지 정합니다. 어느 심각도부터 막을지(`block_severity`),
막을지, 경고할지, 관찰만 할지(`enforcement_mode`), 필요한 실행이 없을 때 무엇을
보고할지(`missing_run_mode`)입니다. 조직과 각 그룹이 게이트마다 행 하나를 둘 수
있습니다.

```
GET    /v1/check-policies/projects/{project_id}
GET    /v1/check-policies/groups/{group_id}
PUT    /v1/check-policies/groups/{group_id}/gates/{check_type}
DELETE /v1/check-policies/groups/{group_id}/gates/{check_type}
GET    /v1/check-policies/organizations/{organization_id}
PUT    /v1/check-policies/organizations/{organization_id}/gates/{check_type}
DELETE /v1/check-policies/organizations/{organization_id}/gates/{check_type}
PUT    /v1/check-policies/organizations/{organization_id}/settings
```

모든 엔드포인트는 로그인한 사용자가 필요합니다. 오류는 Problem Details
(`application/problem+json`)이며 `reason` 토큰이 붙습니다.

## 프로젝트의 정책을 정하는 방법 {#resolution}

필드마다 따로 정합니다. 그룹 값은 프로젝트의 그룹 경로에서 그 필드를 정한 가장
가까운 그룹의 값입니다. 하위 그룹이 상속하지 않는 동안(`GROUP_CASCADE_ENABLED=false`)에는
프로젝트가 속한 그룹만 봅니다. 나중에 `GROUP_CASCADE_ENABLED`를 켜면 그룹 행이 새 승인 없이
하위 그룹으로 퍼집니다([사용자와 팀](../admin-guide/users-and-teams.md) 참고). 조직 행은 하한입니다. 실제로 적용되는 값은 그룹 값과
조직 값 가운데 더 엄격한 쪽입니다. 조직이 정하지 않은 필드는 기본값이 하한입니다.
SCA는 `critical`부터 막고, 다른 게이트는 관찰만 하며, 실행이 없으면 `failed`입니다.

`GET /v1/check-policies/projects/{project_id}`는 모든 게이트의 적용 정책과, 필드마다
값이 어디서 왔는지(`origin`: `group`, `organization`, `default`)를 돌려줍니다.
`floored_group_id`는 더 느슨한 값을 정했지만 하한에 밀린 그룹입니다.
`GET .../groups/{group_id}`는 그룹 자신의 행과 그 그룹의 프로젝트에 적용되는 정책을
돌려줍니다. `GET .../organizations/{organization_id}`는 조직의 행, 게이트별 하한,
변경 설정, `policy_revision`을 돌려줍니다.

## 쓰기 {#write}

```http
PUT /v1/check-policies/groups/{group_id}/gates/sast
Content-Type: application/json

{"enforcement_mode": "warn", "justification": "Rolling out SAST to this group"}
```

빠뜨린 필드는 null로 저장됩니다. 그 그룹이 더는 그 필드를 정하지 않고 다시
상속한다는 뜻입니다. `DELETE`는 행을 지웁니다. 본문에 `justification`을 넣을 수
있습니다.

그룹 행은 그 그룹의 관리자, 하위 그룹이 상속하는 동안에는 위 그룹의 관리자, 그리고
super admin이 씁니다. 조직 행과 설정은 super admin이 씁니다.

쓰기 응답은 둘 중 하나입니다.

| 상태 코드 | `outcome` | 뜻 |
|---|---|---|
| 200 | `applied` | 변경이 적용되었습니다. `policy_revision`은 조직의 새 리비전입니다. |
| 202 | `requested` | 아직 바뀐 것이 없습니다. [변경 요청](change-requests-api.md)(`change_request_id`)이 두 번째 사람의 승인을 기다립니다. |

두 응답 모두 `classification`(`loosening` 또는 `other`), `loosened`(그룹별로 약해지는
필드, 최대 100개), `loosened_count`, `affected_project_count`,
`loosened_project_count`를 담습니다.

## 승인을 기다리는 쓰기 {#approval}

쓰기 뒤에 조직의 어느 그룹이든 어느 필드든 더 약하게 정해지면 완화입니다. 막는
심각도가 낮아지는 경우(`critical`은 `high`보다 덜 막습니다), 모드가 약해지는
경우(`observe`는 `warn`보다, `warn`은 `block`보다 약합니다), `failed` 대신
`pending`이 되는 경우가 해당합니다. 아직 프로젝트가 없는 그룹도 비교하므로, 나중에
만든 프로젝트가 승인받지 않은 완화를 물려받지 않습니다. 조직 행 쓰기는 조직의 하한
자체가 낮아질 때도 완화입니다. SCA 기본값보다 낮추는 경우가 그 예입니다.

조직 설정 `policy_change_approval`이 처리 방식을 정합니다.

| 값 | 완화하는 쓰기 | 그 밖의 쓰기 |
|---|---|---|
| `off`(0.31.x 동안 기본값) | 적용 | 적용 |
| `loosening_only` | 변경 요청 | 적용 |
| `all` | 변경 요청 | 변경 요청 |

변경 요청은 `CHANGE_REQUESTS_ENABLED=true`가 필요합니다. 이 설정이 꺼져 있으면 요청이
필요한 쓰기는 409 `change_requests_disabled`로 응답하고 아무것도 바꾸지 않습니다.

적용된 변경은 바로 적용했든 승인을 거쳤든 조직의 `policy_revision`을 1 올립니다.
요청은 계산 기준이 된 리비전을 기록하므로, 승인 전에 다른 변경이 바로 적용되면 승인은
409 `revision_conflict`로 응답합니다. 그룹을 다른 상위 그룹 아래로 옮겨도 리비전이
오릅니다. 그 그룹 프로젝트들이 정책을 정하는 경로가 바뀌기 때문입니다.

## 변경 설정 {#settings}

```http
PUT /v1/check-policies/organizations/{organization_id}/settings
Content-Type: application/json

{"policy_change_approval": "loosening_only"}
```

`policy_change_approval`은 `off`, `loosening_only`, `all` 중 하나입니다.
`gate_policy_floor`(불리언, 기본 꺼짐)는 이후 릴리스의 게이트 정책 하한을 위해
저장해 둡니다. `policy_change_approval`을 낮추거나 `gate_policy_floor`를 끄는 것은
완화입니다. `loosening_only`나 `all`에서는 변경 요청이 되고, 다른 super admin이
결정합니다. 판단에는 쓰기 전의 설정 값을 씁니다.

## 오류 {#errors}

응답은 다음 순서로 정해집니다. 먼저 그룹이나 조직을 볼 수 있는지, 다음으로 쓸 수
있는지, 마지막으로 상태를 봅니다.

| 상태 코드 | `reason` | 경우 |
|---|---|---|
| 404 | `not_found` | 그룹, 조직, 프로젝트가 없거나 볼 수 없습니다. |
| 403 | `not_group_admin` | 그룹은 보이지만 그 그룹의 관리자가 아닙니다. |
| 403 | `not_super_admin` | 조직 행과 설정은 super admin만 씁니다. |
| 404 | `not_set` | 행이 없는 게이트를 `DELETE`했습니다. |
| 409 | `already_open` | 같은 행(또는 설정)에 대기 중인 변경 요청이 있습니다. |
| 409 | `change_requests_disabled` | 변경 요청이 필요한데 `CHANGE_REQUESTS_ENABLED`가 꺼져 있습니다. |
| 422 | | 알 수 없는 게이트, 필드, 값입니다. |
| 429 | | 짧은 시간에 변경이 너무 많습니다(`SECURITY_FINDING_MUTATION_RATE_LIMIT`). |
| 503 | `busy` | 다른 정책 변경이 조직을 잡고 있습니다. `Retry-After` 뒤에 다시 시도하십시오. |
