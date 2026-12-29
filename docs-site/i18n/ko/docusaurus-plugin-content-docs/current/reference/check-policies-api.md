---
id: check-policies-api
title: 검사 정책 API
description: 보안 검사 게이트별 적용 방식을 그룹과 조직 단위로 읽고 쓰며, 어떤 변경이 두 번째 사람의 승인을 기다리는지 정합니다.
sidebar_label: 검사 정책 API
---

# 검사 정책 API

:::note 설정으로 켭니다
검사 정책 API는 0.32.0부터 기본으로 켜져 있습니다. `CHECK_POLICIES_WRITE_ENABLED=false`
(Helm은 `env.checkPoliciesWrite=false`)로 끕니다. 설정이 꺼져 있는 동안 아래 모든
경로는 없는 경로와 똑같이 404로 응답하고, OpenAPI 문서(`/openapi.json`)에서도
빠집니다. 이 정책은 [게이트별 검사](gate-result-checks.md)와
[게이트 판정](gate-verdicts-api.md)이 읽습니다. 종료 코드 방식의 CI 잡이 사용하는
`gate-result`의 `gate` 필드는 읽지 않습니다.
:::

검사 정책은 게이트 하나(`sca`, `sast`, `secret_detection`, `iac`, `container`,
`dast`)를 어떻게 적용할지 정합니다. 어느 심각도부터 막을지(`block_severity`: `critical`, `high`, `medium`, `low`, `info` 중 하나),
선택으로 어느 저장 우선순위부터 막을지([`block_priority`](#block-priority)),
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
`GET .../groups/{group_id}`는 그룹 자신의 행(`rows`)과 그 그룹의 프로젝트에 적용되는 정책(`effective`)을
돌려줍니다. `GET .../organizations/{organization_id}`는 조직의 행, 게이트별 하한(`floors`),
변경 설정, `policy_revision`을 돌려줍니다.

## 우선순위 기준 {#block-priority}

:::note 설정으로 켭니다
`block_priority`는 `BLOCK_PRIORITY_ENABLED=true`(Helm은
`env.blockPriority=true`)인 동안에만 있습니다. 설정이 꺼져 있으면
`block_priority`를 담은 쓰기는 값이 `null`이어도 모르는 필드와 같이 422로
거절되고, 쓰기는 행에 이미 있는 값을 그대로 둡니다. 응답과 OpenAPI 문서에서도 이
필드가 빠지고, 게이트별 결과는 심각도로만 셉니다.
:::

`block_priority`는 `block_severity`와 함께 쓰는 두 번째 기준입니다. 저장된 결과
[우선순위](../user-guide/devsecops-findings.md#priority-storage)(`urgent`,
`high`, `medium`, `low`)가 이 값 이상이면 그 결과도 게이트에 걸립니다. 두 기준
중 하나라도 걸리면 차단하므로, 둘을 함께 정하면 막는 범위는 넓어지기만 합니다.
`urgent`가 가장 적게, `low`가 가장 많이 셉니다. `null`은 우선순위 기준이 없다는
뜻이며, 어떤 행도 정하지 않은 게이트도 이 값이 됩니다. 우선순위에는 내장 기본값이
없습니다.

다른 필드와 같은 방식으로 정해집니다. 가장 가까운 그룹 값을 쓰고, 조직 값을 하한으로
두어 둘 중 엄격한 쪽을 남깁니다. 이 값을 지우거나 `urgent` 쪽으로 옮기면 완화이며,
다른 완화와 같이 [승인](#approval)을 거칩니다.

판정할 수 없는 기준은 조용히 통과하지 않습니다. `block_severity`보다 심각도가 낮고
예외로 풀리지 않은 열린 결과에 저장된 우선순위가 없거나 변경 전에 계산한 값만 있고,
달리 차단할 것이 없으면 다음과 같이 됩니다.

- 우선순위 저장이 켜져 있으면(`PRIORITY_STORAGE_ENABLED=true`) 게이트는
  `processing`이고 사유는 `priority_pending`입니다. 언제 끝나는지는
  [대기가 끝나는 때](#priority-wait)를 참고하십시오.
- 꺼져 있으면 우선순위를 계산할 곳이 없으므로 게이트는 `no_run`이고 사유는
  `priority_unavailable`이며, 정책의 `missing_run_mode`를 따릅니다. 기준을 정하기
  전에 우선순위 저장을 켜십시오.

이런 결과가 몇 건인지는 [게이트 결과](gate-result-checks.md)의
`priority_unjudged_count`에 나옵니다.

### 대기가 끝나는 때 {#priority-wait}

우선순위를 계산하는 데 쓰는 값이 바뀌면, 그 변경이 새 우선순위를 직접 계산하지 않는 한
그 프로젝트와 게이트에 재계산이 필요하다는 사실도 함께 저장합니다. 그 게이트의 결과를
모두 다시 계산할 때까지는 저장된 우선순위를 쓰지 않으므로, 심각도가 올라간 결과를 예전
등급으로 판정하지 않습니다. 재계산이 필요해지는 경우는 다음과 같습니다.

- 결과를 1000건 넘게 건드린 업로드, 또는 업로드가 직접 한 계산이 실패한 경우
- 도달 가능성 분석 결과가 나왔거나, 스캔이 지워졌거나, KEV 등재나 EPSS 백분위가 등급을
  바꿀 수 있게 달라진 경우
- 우선순위 저장이 꺼져 있는 동안 값이 바뀌었고, 그 뒤 저장을 다시 켠 경우
- 우선순위 저장을 처음 켰을 때, 그리고 배포 기록을 켜거나 껐을 때
- 배포 기록을 켠 경우, 운영 배포가 보고되거나 서비스 연결이 바뀌거나, 그룹을 옮겨 유효한
  운영 배포가 달라진 경우

변경은 재계산 작업에 계산을 요청합니다. 그 요청이 사라지거나 실패하거나 결과가 잠겨
있으면 보충 작업(`trustedoss.finding_priority_catch_up`)이 다시 계산합니다. 이 작업은
`BLOCK_PRIORITY_ENABLED`와 `PRIORITY_STORAGE_ENABLED`가 켜져 있는 동안 5분마다 실행되며,
게이트 판정을 켰는지와는 상관없습니다. 한 번에 최대 200건을 시작하고 60초가 지나면 새로
시작하지 않습니다. 가장 오래전에 시도한 것부터 계산하므로, 매번 실패하는 프로젝트가 다른
프로젝트를 막지 않습니다. 우선순위 저장을 처음 켠 직후처럼 기다리는 프로젝트가 많으면
여러 번에 나눠 계산합니다. 매일 03:35(UTC) 계산은 모두 다시 계산하며, 관리자가 이 계산을
직접 시작할 수도 있습니다([우선순위 기능 켜기](../admin-guide/prioritisation.md)).

워커가 멈춰 있으면 아무것도 계산하지 않으므로 게이트는 워커가 돌아올 때까지 기다립니다.
CI 작업은 끝없이 기다리지 않습니다. `TRUSTEDOSS_VERDICT_TIMEOUT`초(GitHub Action은
`verdict-timeout-seconds`, 기본 600)가 지나면 통과하지 않은 채 끝납니다
([게이트 모드](../ci-integration/gate-mode.md) 참고). 보관된 프로젝트의 결과는 보관을
해제할 때까지 다시 계산하지 않습니다.

저장된 우선순위는
입력(EPSS, KEV, 프로젝트가 속한 서비스)이 바뀌면 다시 계산되므로, 기준을 정해 두면
같은 커밋의 [게이트 결과](gate-result-checks.md)가 두 번 조회하는 사이에 바뀔 수
있습니다. 저장된 [게이트 판정](gate-verdicts-api.md#reevaluation)은 우선순위 등급이
바뀌면 다시 평가합니다.

[제외 컴포넌트](../user-guide/components-and-licenses.md#excluded-scope)의 결과는
우선순위로도 세지 않습니다. 정책 화면에는 아직 이 필드를 고치는 칸이 없으며, 화면에서
다른 필드를 저장해도 저장된 값은 그대로 남습니다.

설정이 꺼져 있는 동안에도 저장된 값은 알리지 않고 지우지 않습니다. 정책 화면과 API
클라이언트에 똑같이 적용됩니다.

- 값이 있는 행을 `DELETE`하면 다른 필드만 비우고 그 값과 함께 행을 남기며, 응답은 그
  행을 돌려줍니다. 같은 요청을 다시 보내면 아무것도 바뀌지 않으며 `policy_revision`도
  그대로입니다. 설정이 켜져 있으면 `DELETE`는 행을 지우고, 기준이 없어지는 것은 다른
  경우와 같이 완화입니다.
- 그동안 만든 변경 요청은 `payload.values`와 `payload.previous`에 이 값을 담습니다.
  요청을 승인할 때 값이 지워지지 않게 하기 위해서입니다.
- 그룹을 옮겨 기준이 없어지면 완화로 셉니다. 설정을 다시 켜면 그 값이 다시 적용되기
  때문입니다.

## 쓰기 {#write}

<!-- docs-uat: id=check-policy-put kind=manual tier=manual -->
```http
PUT /v1/check-policies/groups/{group_id}/gates/sast
Content-Type: application/json

{"enforcement_mode": "warn", "justification": "Rolling out SAST to this group"}
```

빠뜨린 필드는 null로 저장됩니다. 그 그룹이 더는 그 필드를 정하지 않고 다시
상속한다는 뜻입니다. `DELETE`는 행을 지웁니다(설정 때문에 보이지 않는
[우선순위 기준](#block-priority)이 있는 행은 그 값을 남깁니다). 본문에 `justification`을 넣을 수
있습니다.

그룹 행은 그 그룹의 관리자, 하위 그룹이 상속하는 동안에는 위 그룹의 관리자, 그리고
슈퍼 관리자가 씁니다. 조직 행과 설정은 슈퍼 관리자가 씁니다. 그룹 행은 하위 그룹에도
적용되므로, 다른 그룹의 값을 바꾸는 쓰기는 그 그룹들 각각의 관리자 권한도 필요합니다.
상위 그룹의 관리자이면서 하위 그룹에는 viewer로 직접 소속된 사람은(역할은 가장 가까운
소속이 정합니다) 그 하위 그룹의 값을 바꾸는 상위 그룹 쓰기에 403 `not_group_admin`을
받습니다. 바로 적용될 쓰기든 변경 요청을 여는 쓰기든 같습니다.

쓰기가 조직 잠금을 잡은 뒤에 볼 수 있는지와 쓸 수 있는지를 다시 확인합니다. 쓰기가
기다리는 동안 그룹이 옮겨지거나 소속이 지워졌다면 지금 상태를 기준으로 응답합니다.
더는 볼 수 없는 그룹은 404, 더는 관리하지 않는 그룹은 403이며, 아무것도 쓰거나 요청하지
않습니다.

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
심각도가 낮아지는 경우(`critical`은 `high`보다 덜 막습니다), 우선순위 기준을
지우거나 `urgent` 쪽으로 옮기는 경우, 모드가 약해지는
경우(`observe`는 `warn`보다, `warn`은 `block`보다 약합니다), `failed` 대신
`pending`이 되는 경우가 해당합니다. 아직 프로젝트가 없는 그룹도 비교하므로, 나중에
만든 프로젝트가 승인받지 않은 완화를 물려받지 않습니다. 조직 행 쓰기는 조직의 하한
자체가 낮아질 때도 완화입니다. SCA 기본값보다 낮추는 경우가 그 예입니다.

그룹 자체의 값은 지금 결과를 정하지 않더라도 판단에 들어갑니다. 조직 하한이나 내장
기본값 때문에 적용 값이 그대로여도, 그룹 값이 약해지거나 지워지면 완화입니다(`loosened`
항목의 `hidden`이 `true`입니다). 그렇지 않으면 나중에 하한이 낮아질 때 아무도 승인하지
않은 약한 값이 적용됩니다.

조직 설정 `policy_change_approval`이 처리 방식을 정합니다.

| 값 | 완화하는 쓰기 | 그 밖의 쓰기 |
|---|---|---|
| `off` | 적용 | 적용 |
| `loosening_only`(0.32.0부터 만든 조직의 기본값) | 변경 요청 | 적용 |
| `all` | 변경 요청 | 변경 요청 |

0.32.0 전에 만든 조직은 원래 값을 유지하며, 바꾼 적이 없으면 `off`입니다
([업그레이드 안내](../installation/upgrade.md#policy-change-approval)).

변경 요청에는 `CHANGE_REQUESTS_ENABLED`가 필요하며 기본으로 켜져 있습니다. 이 설정이 꺼져
있으면 요청이 필요한 쓰기는 409 `change_requests_disabled`로 응답하고 아무것도 바꾸지
않습니다. `policy_change_approval`을 낮추는 것도 요청이 필요하고 이 API를 거치므로,
`CHANGE_REQUESTS_ENABLED`와 `CHECK_POLICIES_WRITE_ENABLED`가 모두 켜져 있어야 합니다. 두 설정을
다시 켜고 포털을 다시 시작하십시오.

적용된 변경은 바로 적용했든 승인을 거쳤든 조직의 `policy_revision`을 1 올립니다. 바로
적용한 쓰기가 아무 값도 바꾸지 않았으면 올리지 않습니다.
요청은 계산 기준이 된 리비전을 기록하므로, 승인 전에 다른 변경이 바로 적용되면 승인은
409 `revision_conflict`로 응답합니다. 그룹을 다른 상위 그룹 아래로 옮겨도 리비전이
오릅니다. 그 그룹 프로젝트들이 정책을 정하는 경로가 바뀌기 때문입니다.

요청은 계산할 때 하위 그룹 상속(`GROUP_CASCADE_ENABLED`)이 켜져 있었는지도 기록합니다.
승인할 때 이 설정이 다르면 승인은 409 `apply_unavailable`로 응답하고 요청은 대기 상태로
남습니다. 한 그룹을 기준으로 검토한 변경이 아무도 검토하지 않은 하위 그룹에 적용되지
않게 하기 위해서입니다. 요청을 철회하고 다시 요청하십시오.

`CHECK_POLICIES_WRITE_ENABLED`가 꺼져 있는 동안 대기 중인 검사 정책 요청이나 설정 요청을
승인하면 409 `apply_unavailable`로 응답하고, 아무것도 바뀌지 않으며, 요청은 대기 상태로
남습니다. 설정을 다시 켜면 승인할 수 있고, 요청자가 철회하거나 만료될 수도 있습니다.

## 변경 설정 {#settings}

<!-- docs-uat: id=check-policy-settings-put kind=manual tier=manual -->
```http
PUT /v1/check-policies/organizations/{organization_id}/settings
Content-Type: application/json

{"policy_change_approval": "loosening_only"}
```

`policy_change_approval`은 `off`, `loosening_only`, `all` 중 하나입니다.
`gate_policy_floor`(불리언, 기본 꺼짐)는 이후 릴리스의 게이트 정책 하한을 위해
저장해 둡니다. `gate_reflects_exceptions`(불리언)를 켜면
[빌드 게이트](gate-result-checks.md#exceptions-in-gate)가 승인된 예외로 풀린 critical 결과를
세지 않습니다. 0.32.0부터 만든 조직은 켜져 있고, 그 전에 만든 조직은 꺼져 있습니다. 배포에
`GATE_FIELD_REFLECTS_EXCEPTIONS`를 지정하면 그 값을 모든 조직에 적용하므로 이 설정은 효과가
없습니다. `policy_change_approval`을 낮추거나, `gate_policy_floor`를 끄거나,
`gate_reflects_exceptions`를 켜는 것은
완화입니다. `loosening_only`나 `all`에서는 변경 요청이 되고, 다른 슈퍼 관리자가
결정합니다. 판단에는 쓰기 전의 설정 값을 씁니다.

### 빌드 게이트의 예외 반영 켜기 {#turn-on-gate-exceptions}

이 설정을 바꾸는 화면은 없습니다. 슈퍼 관리자가 API로 켭니다. 조직 UUID는
`GET /v1/admin/organizations`의 응답에서, 토큰은
[토큰과 ID 얻기](api-overview.md#get-a-token-and-ids)에서 얻습니다.

<!-- docs-uat: id=gate-reflects-exceptions-put kind=shell ctx=host tier=manual waiver=example-host-and-jwt-placeholder -->
```bash
curl -sS -X PUT "https://<your-host>/v1/check-policies/organizations/<organization-uuid>/settings" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" -H "Content-Type: application/json" \
  -d '{"gate_reflects_exceptions": true}'
```

`200`이면 바로 적용된 것이고, `202`이면 다른 슈퍼 관리자의 승인을 기다리는 변경 요청이
만들어진 것입니다. 두 응답 모두 조직의 프로젝트 수(`affected_project_count`)와, 그중 현재
스캔의 게이트가 `fail`에서 `pass`로 바뀔 프로젝트 수(`gate_passing_project_count`)를 알려
줍니다. 계산이 너무 오래 걸리거나 예외가 있는 프로젝트가 5,000개를 넘으면 뒤의 값은
null입니다. 이미 켜져 있으면 바뀌는 것이 없으므로 `affected_project_count`는 0이고
`gate_passing_project_count`는 응답에 없습니다. 변경 요청에는 요청한 시점의 수가 남습니다.
그 뒤에 `GATE_FIELD_REFLECTS_EXCEPTIONS`를 지정하거나 바꾸거나 없애면 요청을 승인할 때 409로
거절됩니다. 이때는 요청을 거절하고 다시 요청하십시오.

같은 경로에서 `/settings`를 빼고 `GET`을 보내면 저장된 값(`gate_reflects_exceptions`), 지금
게이트에 적용되는 값(`gate_reflects_exceptions_in_force`), 그 값을 정한 곳
(`gate_reflects_exceptions_decided_by`)을 볼 수 있습니다. 정한 곳은 `organization`이며,
`GATE_FIELD_REFLECTS_EXCEPTIONS`를 지정한 배포에서는 `deployment`입니다.

## 게이트 정책, 적용 제외 선언, 근거 업로드 키 {#other-writes}

`policy_change_approval`은 기존의 쓰기 세 가지에도 적용됩니다. `off`에서는 지금까지와
똑같이 응답합니다. `loosening_only`나 `all`에서는 위 표를 따르고, 검사 정책 쓰기와 같은
200 또는 202 본문으로 응답하며, 바로 적용되어 무언가를 바꾼 쓰기는 `policy_revision`을 1
올립니다(빌드 게이트 정책은 이름이 바뀌어도 올립니다).
202 응답에는 `ETag`가 없습니다. 행이 바뀌지 않았기 때문입니다.

- 빌드 게이트 정책(`PUT`·`DELETE /v1/gate-policies/teams/{team_id}`,
  `PUT /v1/gate-policies/org/{organization_id}`). 행이 미치는 그룹의 게이트가 약해지면
  완화입니다. `epss_threshold`가 높아지거나 지워지는 경우, `reachable_critical_only`가
  켜지는 경우, `malicious_blocks`가 꺼지는 경우, `approval_required_statuses`에서 상태가
  빠지는 경우가 해당합니다. 빌드 게이트는 `GROUP_CASCADE_ENABLED`와 관계없이 그룹 경로
  전체를 읽으므로, 그룹 행은 언제나 하위 그룹에도 미칩니다. `PUT`은 선택 항목
  `justification`을 받습니다. 이 값은 행이 아니라 변경 요청에 남습니다. `If-Match`와
  `If-None-Match`는 쓰기를 판단하기 전에 확인합니다.
- 프로젝트의 해당 검사 정책이 `block`일 때 검사를 적용 제외로 선언하는 쓰기(`PUT
  /v1/projects/{project_id}/security-checks/{check_type}/settings`). 선언을 거두거나
  사유만 바꾸는 쓰기는 완화가 아니고, 아무것도 바꾸지 않는 쓰기는 요청을 열지 않습니다.
- 프로젝트의 해당 검사 정책이 `block`일 때 근거 업로드 키를 지정하거나 교체하거나
  해제하는 쓰기(`.../security-checks/{check_type}/baseline-keys`). 세 가지 모두 막는
  게이트의 증거로 인정되는 업로드를 바꾸므로 완화입니다.

서비스의 노출과 환경도 같은 설정을 따릅니다. 방식은 [서비스 API](services-api.md#approval)에
적었습니다.

`loosening_only`나 `all`에서 게이트 정책 쓰기는 게이트가 바뀌는 모든 그룹의 관리 권한도
필요합니다(403 `not_group_admin`). 두 종류의 쓰기 모두 조직 잠금을 잡은 뒤 조회 권한과
역할을 다시 확인합니다. 승인하면 변경은 요청자 이름으로 적용됩니다. 선언, 지정, 해제의
작성자로 요청자가 기록됩니다. 요청 뒤에 키가 읽기 전용으로 좁혀진 경우처럼 변경을 더는
할 수 없으면 승인은 409 `apply_unavailable`로 응답합니다. `off`에서는 이 내용이 적용되지
않고 기존 확인만 합니다.

게이트가 관찰(observe)이나 경고(warn) 상태일 때 만든 선언이나 지정은 그때 아무것도
완화하지 않으므로 바로 적용됩니다. 이것이 나중의 차단을 승인 없이 무력화하지 못하도록,
`loosening_only`나 `all`에서 게이트를 차단(block)으로 만드는 검사 정책 쓰기(그룹이든
조직이든)는 변경 요청으로 승인받지 않은 그런 예외가 있는 프로젝트마다 완화로
판단합니다. 보관한 프로젝트도 복원하면 예외가 되살아나므로 함께 세고, 이때 항목에
`project_archived: true`가 붙습니다. 해당 프로젝트는 `loosened`에 `project_id`, `field` `enforcement_mode`,
`after` `block`으로 나옵니다. 선언과 지정은 자신을 승인한 요청을 기록합니다. 바로 만든
것과 이 규칙 이전에 만든 것은 승인되지 않은 것으로 보고, 선언을 거두면 승인 기록도
사라집니다. 그룹 이동 미리보기도 이런 프로젝트를 보여 줍니다. 이 규칙은 쓰기가 게이트를
차단으로 만들 때만 적용됩니다. 조직이 `off`에서 `loosening_only`로 바뀔 때 이미 차단하는
게이트 아래 있던 예외는 승인 제도보다 먼저 있던 것이므로 세지 않습니다.

API 키를 읽기 전용으로 좁히거나 폐기하는 것은 어느 모드에서든 언제나 바로 적용됩니다.
유출됐을 수 있는 키가 승인을 기다려서는 안 되기 때문입니다. 그 키의 지정은 더 이상
인정되지 않고, 게이트는 닫힌 쪽으로 실패합니다. 다른 키를 지정할 때까지 어떤 업로드도
그 게이트의 기준 증거가 되지 않으므로 열린 결과는 열린 채로 남습니다. 차단하는
게이트에서는 새 지정 자체가 완화 변경입니다.

그룹 이동과 삭제는 승인을 기다리지 않습니다. 이동이나 삭제의 감사 기록에는 게이트가
약해지는 프로젝트 수(`policy_loosened_project_count`, 보관한 프로젝트 포함)와 ID(`policy_loosened_project_ids`,
최대 100개)가 남습니다. 빌드 게이트 정책과 검사별 정책만 비교하며, 이동으로 달라지는
라이선스 정책은 세지 않습니다. 슈퍼 관리자는 실행 전에 같은 값을 볼 수 있습니다.

```
GET /v1/admin/teams/{group_id}/reparent-preview?new_parent_id={parent_id}
GET /v1/admin/teams/{team_id}/delete-preview
```

두 API는 `affected_project_count`, `loosened_project_count`, `loosened_project_ids`로
응답하고, 이동이나 삭제가 거부할 요청은 똑같이 거부합니다(404, 순환이면 409, 다른 조직이면
422). 조직이 승인을 요구하는 동안(`loosening_only`나 `all`)에는 이동 미리보기가
`service_tier_lowered_project_count`, `service_tier_lowered_services`, `refused`도 함께
응답합니다. `refused`는 이동이 서비스 등급을 낮춰 거절될 때 true입니다([서비스](services-api.md#link-approval)).
`off`에서는 위의 세 필드만 응답합니다. 조직 최상위로 옮기는 경우를 미리 보려면 `new_parent_id`를 빼면 됩니다. 그룹은 활성
프로젝트와 하위 그룹이 없어야 삭제할 수 있으므로, 지금은 삭제 미리보기가 언제나 비어
있습니다.

## 오류 {#errors}

응답은 다음 순서로 정해집니다. 먼저 그룹이나 조직을 볼 수 있는지, 다음으로 쓸 수
있는지, 마지막으로 상태를 봅니다.

| 상태 코드 | `reason` | 경우 |
|---|---|---|
| 404 | `not_found` | 그룹, 조직, 프로젝트가 없거나 볼 수 없습니다. |
| 403 | `not_group_admin` | 그룹은 보이지만 그 그룹의 관리자가 아니거나, 쓰기가 내가 관리하지 않는 다른 그룹의 값을 바꿉니다. |
| 403 | `not_super_admin` | 조직 행과 설정은 슈퍼 관리자만 씁니다. |
| 404 | `not_set` | 행이 없는 게이트를 `DELETE`했습니다. |
| 409 | `already_open` | 같은 행(또는 설정)에 대기 중인 변경 요청이 있습니다. |
| 409 | `change_requests_disabled` | 변경 요청이 필요한데 `CHANGE_REQUESTS_ENABLED`가 꺼져 있습니다. |
| 422 | | 알 수 없는 게이트, 필드, 값입니다. |
| 429 | | 짧은 시간에 변경이 너무 많습니다(`SECURITY_FINDING_MUTATION_RATE_LIMIT`). |
| 503 | `busy` | 다른 정책 변경이 조직을 잡고 있습니다. `Retry-After` 뒤에 다시 시도하십시오. |
