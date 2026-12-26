---
id: services-api
title: 서비스 API
description: 프로젝트를 서비스로 묶고, 서비스가 어디서 운영되는지 적고, 노출과 환경의 변경 이력을 읽습니다.
sidebar_label: 서비스 API
---

# 서비스 API

:::note 기본값은 꺼짐
이 엔드포인트는 `SERVICES_ENABLED`(Helm에서는 `env.services`)로 켭니다. 기본값은
꺼짐이며 0.31.0 전에는 지원하지 않습니다. 꺼져 있는 동안 아래의 모든 경로는 호출자에
관계없이, 인증보다 먼저, 없는 경로와 같은 본문으로 404를 돌려줍니다. 경로 끝에 슬래시를
붙여도 같으며(리디렉션하지 않습니다), OpenAPI 스키마에도 이 경로가 나오지 않습니다.
:::

<!-- docs-uat: id=services-off-404 kind=api url=/v1/services expect=status:404 tier=nightly -->
설정이 꺼져 있으면 `GET /v1/services`는 토큰이 없어도 404를 돌려줍니다.

서비스는 배포 단위입니다. 웹 상점이나 결제 백엔드처럼 실제로 운영하는 것을 가리킵니다.
서비스는 소유 그룹 하나에 속하고, 그 그룹 트리 안의 프로젝트를 묶습니다. 공용 라이브러리처럼
한 프로젝트가 여러 서비스에 속할 수 있습니다. 서비스에는 사람이 적는 속성이 세 가지 있고,
누가 정하기 전까지는 모두 `unknown`입니다.

| 속성 | 값 |
|---|---|
| `exposure` | `internet`, `internal`, `unknown` |
| `environment` | `production`, `non_production`, `unknown` |
| `data_classification` | `public`, `internal`, `confidential`, `restricted`, `unknown` |

결과 우선순위 모델은 노출과 환경을 읽습니다. `unknown`은 외부에 노출된 운영 서비스와
같이 취급하므로, 값을 모르는 채로 두어도 우선순위가 내려가지 않습니다.
결과 목록은 프로젝트가 속한 서비스 가운데 내가 볼 수 있는 서비스마다, 목록을 읽을 때
이 두 값으로 계산한 결과의 등급을 보여 줍니다(`service_priorities`.
[우선순위 정렬](./security-findings-api.md#priority) 참고).
서비스가 프로젝트의 어떤 스캔이나 릴리스를 돌리는지는 [배포 기록](./deployment-records-api.md)으로
따로 보고하며, 선언한 속성을 바꾸지 않습니다.

```
GET    /v1/services
POST   /v1/services
GET    /v1/services/{service_id}
PATCH  /v1/services/{service_id}
GET    /v1/services/{service_id}/history
GET    /v1/services/{service_id}/link-suggestions
POST   /v1/services/{service_id}/projects
DELETE /v1/services/{service_id}/projects/{project_id}
```

모든 엔드포인트는 로그인한 세션이 필요합니다. API 키는 받지 않으며 401을 돌려줍니다.
오류는 `application/problem+json`입니다.

## 누가 무엇을 보는가 {#visibility}

소유 그룹에 접근할 수 있으면 서비스를 볼 수 있습니다. 그룹의 프로젝트에 적용되는 규칙과
같습니다(`GROUP_CASCADE_ENABLED`가 켜져 있으면 상위 그룹의 멤버십이 하위 그룹까지
닿습니다). 볼 수 없는 서비스는 없는 서비스와 같이 404를 돌려줍니다.

서비스에 연결된 프로젝트는 읽을 때마다 다시 거릅니다. 연결된 프로젝트는 아래 조건을 지금
모두 만족할 때만 보이고 `linked_project_count`에도 셉니다.

- 호출자가 그 프로젝트를 읽을 수 있습니다.
- 프로젝트의 그룹이 소유 그룹이거나 그 아래에 있고, 조직이 같습니다.
- 프로젝트가 보관되지 않았습니다.

연결은 만들 때 검사합니다. 하지만 그룹을 다른 상위 그룹으로 옮기거나, 프로젝트를 다른
그룹으로 옮기거나, `GROUP_CASCADE_ENABLED`를 끄면 기존 연결이 소유 그룹 트리 밖을
가리킬 수 있습니다. 그런 연결은 프로젝트가 트리 안으로 돌아올 때까지 어디에도 보이지 않고
세지도 않으며, 연결을 해제하려 해도 없는 연결과 같이 404를 돌려줍니다. 서비스를 다른
소유 그룹으로 옮기면 그런 연결은 지워집니다(아래 참고). 프로젝트를 보관했다가 복원해도
연결은 남아 있습니다.

## 서비스 바꾸기 {#changes}

모든 변경에는 소유 그룹의 팀 관리자 또는 슈퍼 관리자 권한이 필요합니다. 서비스 생성,
이름 변경, 소유 팀 문구, 노출, 환경, 데이터 등급 설정, 프로젝트 연결과 해제가 모두
해당합니다. 서비스는 삭제하지 않습니다.

`POST /v1/services`는 `owner_group_id`, `name`(소유 그룹 안에서 고유), 그리고 선택
항목인 `owner_team`, `exposure`, `environment`, `data_classification`을 받습니다.
조직은 언제나 소유 그룹의 조직이며 본문으로 정할 수 없습니다.

`PATCH /v1/services/{service_id}`는 보낸 필드만 바꿉니다. `owner_team: null`은 문구를
지웁니다. `owner_group_id`를 보내면 서비스를 다른 그룹으로 옮기며, 지금 그룹과 새 그룹
양쪽의 팀 관리자 권한이 필요합니다. 이미 지금 소유 그룹의 트리나 조직 밖에 있는 연결은
이동하면서 지우고, 지운 연결마다 지금 소유 그룹의 감사 기록에 남깁니다. 아직 트리 안에 있는
연결이 새 그룹 트리 밖에 놓이게 되면 409로 거절합니다. 먼저 그 연결을 해제하십시오. 이동은
새 그룹의 감사 기록에도 남고, 이전 그룹에 남은 기록은 그대로 둡니다.

`POST /v1/services/{service_id}/projects`에 `{"project_id": "..."}`를 보내면 프로젝트를
연결하고, `DELETE /v1/services/{service_id}/projects/{project_id}`는 연결을 해제합니다.

응답은 정해진 순서를 따르므로, 거절 응답이 볼 수 없는 대상의 정보를 알려 주지 않습니다.

1. 서비스, 옮겨 갈 그룹, 연결할 프로젝트를 볼 수 없으면 404입니다. 볼 수 있는
   프로젝트라도 소유 그룹 트리나 조직 밖에 있으면 같은 404입니다.
2. 모두 볼 수 있지만 그룹의 팀 관리자가 아니면 403입니다. 연결 해제에서는 연결을
   찾기 전에 이 검사를 하므로, 403 응답으로는 어떤 연결이 있는지 알 수 없습니다.
3. 상태 때문에 거절하면 409입니다. 이미 쓰는 이름(`service-name-taken`), 보관된
   프로젝트(`service-project-archived`, 먼저 복원하십시오), 이미 연결된
   프로젝트(`service-project-already-linked`), 연결이 트리 밖에 남는
   이동(`service-owner-move-leaves-link`), 연결된 프로젝트의 서비스 등급을 낮추는
   이동(`service-owner-move-lowers-service-tier`, [아래](#approval) 참고), 변경 승인 때문에 막힌 다른 조직으로의
   이동(`service-organization-move-refused`, [아래](#approval) 참고)이 해당합니다.

같은 서비스나 연결하려는 프로젝트에 아직 끝나지 않은 다른 변경이 있으면, 변경은 그것이
끝날 때까지 기다렸다가 그 결과를 기준으로 다시 검사합니다. 그사이 접근할 수 없는 그룹으로
옮겨진 서비스는 404, 그사이 보관된 프로젝트는 409를 돌려줍니다.

### 변경 승인을 켠 조직의 노출과 환경 {#approval}

노출이나 환경을 낮추면 서비스에 속한 프로젝트의 모든 결과 우선순위가 낮아지므로, 조직
설정 `policy_change_approval`([검사 정책 API](check-policies-api.md) 참고)이 노출과
환경에도 적용됩니다. 기본값 `off`에서는 `PATCH`가 위에 적은 대로 응답합니다. 다른 값에서는
다음과 같습니다.

- `loosening_only`: 노출이나 환경을 낮추는 변경(`internet`이나 `unknown`에서 `internal`로,
  `production`이나 `unknown`에서 `non_production`으로)은 아무것도 바꾸지 않고 종류가
  `service_attribute`인 [변경 요청](change-requests-api.md)을 엽니다. 응답은 202이고
  본문은 검사 정책 쓰기와 같습니다. `outcome`은 `requested`이고 `change_request_id`가
  있으며, 낮아지는 필드는 `loosened`에 들어 있습니다. 올리는 변경과 `internet`과
  `unknown`(또는 `production`과 `unknown`) 사이의 변경은 바로 적용하고 200을 돌려줍니다.
- `all`: 노출이나 환경을 바꾸는 모든 변경이 요청을 엽니다(아무것도 낮추지 않으면
  `classification`이 `other`). 다른 필드의 변경은 바로 적용합니다.

요청을 여는 변경은 따로 보내야 합니다. 같은 `PATCH`에서 이름, 데이터 등급, 소유 팀을
바꾸거나 서비스를 옮기면 422(`reason` `attribute_change_alone`)로 거절하고 아무것도 바꾸지
않습니다. 본문에는 선택 항목 `justification`을 넣을 수 있으며, 서비스가 아니라 요청에
기록됩니다. 대기 중인 요청이 있는 서비스에 두 번째 요청을 보내면 409(`already_open`)이고,
`CHANGE_REQUESTS_ENABLED`가 꺼져 있으면 요청이 필요한 변경은 적용하지 않고
409(`change_requests_disabled`)로 거절합니다.

소유 그룹의 다른 팀 관리자나 슈퍼 관리자가 요청을 승인합니다. 승인하면 직접 바꿀 때와
같은 감사 행과 이력 항목을 남기며 변경을 적용하고, 다음 조회부터 서비스의 등급에 새 값이
반영됩니다. 요청 이후 정책이 바뀌었으면 승인은 409(`revision_conflict`)입니다. 노출이나
환경을 적용하는 모든 변경은 직접이든 승인이든 조직의 `policy_revision`을 올립니다.
요청자가 더는 소유 그룹의 팀 관리자가 아니면 409(`requester_not_authorized`)이고 요청은
대기 상태로 남습니다. 서비스가 사라졌거나, 요청이 `previous`에 기록한 값을 더는 갖고 있지
않거나, 다른 조직에 있거나, 서비스 기능이 꺼져 있으면 409(`apply_unavailable`)입니다.
요청 이후 서비스에 연결된 프로젝트가 바뀌어도 `apply_unavailable`입니다. 요청은 연결된
프로젝트를 ID가 아니라 개수와, 정렬한 프로젝트 ID의 SHA-256으로 `linked_projects`에
기록합니다. 그래서 그 뒤에 연결하거나 해제한 프로젝트가 있으면, 등급을 올리는 연결이라도
결정자가 승인한 범위가 넓어지거나 좁아지지 않습니다.
요청자와 결정자의 권한은 결정을 위해 서비스를 잠근 시점의 역할과 그때의 소유 그룹으로
판단합니다.

요청의 `affected_project_count`는 요청자가 볼 수 없는 프로젝트를 포함해 서비스에 연결된
모든 프로젝트를 셉니다. 숫자만 기록합니다.

같은 조직의 다른 그룹으로 옮긴 서비스는 대기 중인 요청도 같은 변경에서 함께 옮겨 갑니다.
그 뒤로는 새 그룹의 관리자가 요청을 읽고 결정하며, 이전 그룹의 구성원은 더는 볼 수
없습니다. 조직이 승인을 요구하는 동안(`loosening_only`나 `all`)과, `off`라도 서비스에
대기 중인 요청이 있는 동안에는 서비스를 다른 조직으로 옮기는 것을
409(`service-organization-move-refused`)로 거절합니다. 배포에는 보통 조직이 하나뿐이라
드물게 생기는 경우입니다.

#### 변경 승인을 켠 조직의 연결과 해제 {#link-approval}

`loosening_only`나 `all`에서는 프로젝트를 연결하거나 해제하는 것도 우선순위를 낮출 수
있습니다. 프로젝트의 실효 서비스 등급은 결과 목록이 그 프로젝트에 보여 주는 가장 긴급한
등급입니다. 연결한 서비스마다 하나씩 보여 주고, 연결한 서비스가 없으면 저장된 등급(노출된
것으로 계산한 값)을 보여 줍니다. 이 등급을 낮추는 연결이나 해제는 아무것도 바꾸지 않고
종류가 `service_link`인 변경 요청을 엽니다. 응답은 202이고 본문은 같습니다. `loosened`에는
프로젝트와, 바뀌기 전후의 서비스 맥락이 `exposure/environment` 형식으로 들어 있습니다.
예를 들어 내부용·비운영 서비스에도 연결된 프로젝트를 하나뿐인 외부 노출 서비스에서
해제하는 경우, 서비스가 없는 프로젝트를 그런 서비스에 연결하는 경우가 이에 해당합니다.
아무것도 낮추지 않는 연결과 해제는 `all`에서도 바로 적용하고, 서비스를 만드는 것은 어느
프로젝트도 바꾸지 않습니다. `off`에서는 연결과 해제가 위에 적은 대로 응답합니다. 여기서
연결을 세는 기준은 결과 목록과 같습니다. 프로젝트가 소유 그룹 트리 안에 있어야 하며,
`GROUP_CASCADE_ENABLED=false`이면 소유 그룹 자체에 있어야 합니다.

`POST .../projects`는 선택 항목 `justification`을, `DELETE .../projects/{project_id}`는
선택 쿼리 매개변수 `justification`을 받습니다. 쿼리 매개변수는 URL의 일부라서 접근 로그와
중간 프록시에 기록되므로, 연결 해제 사유에는 민감한 내용을 넣지 마세요. 서비스와 프로젝트 쌍마다 요청 하나만 대기할
수 있습니다. `service_attribute` 요청의 규칙이 그대로 적용됩니다. 소유 그룹의 다른 팀
관리자나 슈퍼 관리자가 승인하고, 요청자는 결정하지 않으며, revision을 확인하고, 적용할 때
연결을 다시 확인합니다. 프로젝트의 서비스가 `previous`에 기록한 것과 다르거나, 프로젝트가
보관되었거나 소유 그룹 트리 밖으로 옮겨졌거나, 연결이 사라졌으면 409(`apply_unavailable`)입니다.

그룹 이동도 등급을 낮출 수 있습니다. 그룹을 옮기면 프로젝트의 연결이 서비스 소유 그룹 트리
밖으로 나가 결과 목록이 그 연결을 더는 세지 않거나, 반대로 세지 않던 연결이 다시 트리 안으로
들어올 수 있습니다. `loosening_only`나 `all`에서는 이런 이동을
409(`group-move-lowers-service-tier`)로 거절합니다. 응답의 `reason`은
`service_tier_lowered`이고, `lowered_services`에 서비스 이름이, `lowered_project_count`에
프로젝트 수(보관한 프로젝트 포함)가 들어 있습니다. `lowered_projects`에는 그중 100개까지
`project_id`와 보관 여부(`archived`)가 들어 있습니다. 먼저 요청을 거쳐 연결을 해제하세요. 보관한
프로젝트의 연결도 해제할 수 있습니다. 이동 미리보기도 옮기기 전에
같은 내용을 알려 줍니다([그룹 이동](../admin-guide/users-and-teams.md#moving-a-group)).

서비스의 소유 그룹을 옮기는 것도 마찬가지입니다. `GROUP_CASCADE_ENABLED=false`이면 서비스를
상위 그룹으로 옮기는 것은 트리상 허용되지만, 결과 목록은 이전 소유 그룹 프로젝트로 가는 연결을
더는 세지 않습니다. `loosening_only`나 `all`에서는 연결된 프로젝트의 등급을 낮추는 소유 그룹
이동을 409(`service-owner-move-lowers-service-tier`)로 거절하며, 응답에는 같은 `reason`,
`lowered_services`, `lowered_project_count`가 들어 있습니다. `lowered_projects`에는 조회할 수 있는
프로젝트만 나옵니다.

`GROUP_CASCADE_ENABLED`를 바꾸는 것 자체가 어떤 연결을 셀지 바꾸므로, 요청이나 감사 기록 없이
실효 서비스 등급을 한꺼번에 올리거나 낮출 수 있습니다. 신중하게 바꾸고, 바꾼 뒤에는 서비스
등급을 검토하세요.

#### `off`에서 달라지는 점 {#approval-off}

노출이나 환경을 바꾸거나 소유 그룹을 지정하는 `PATCH`와 모든 연결·해제는 모든 모드에서 조직
잠금을 먼저 잡고 그 잠금 아래에서 설정을 읽습니다. 그래서 다른 정책 변경과 겹치면 503(`reason` `busy`)을 돌려줄 수 있으며, 다시
시도하면 됩니다. 바로 적용하는 노출이나 환경 변경은 모두 `policy_revision`을 올리고, 그러면
조직에서 대기 중인 모든 요청이 무엇에 관한 것이든 승인할 때 `revision_conflict`가 됩니다.

## 노출과 환경의 이력 {#history}

`GET /v1/services/{service_id}/history`는 서비스가 처음 가진 값과 그 뒤 노출이나 환경의
모든 변경을 최신순으로 감사 기록에서 읽어 보여 줍니다. 서비스를 볼 수 있으면 누구나 읽을
수 있습니다. 각 항목에는 새 값과 바뀐 속성의 이전 값이 들어 있습니다. 변경한 사람을
나타내는 `actor_user_id`는 소유 그룹의 팀 관리자와 슈퍼 관리자에게만 채워지고, 그 밖의
호출자에게는 `null`입니다.

항목은 변경할 당시 서비스를 소유한 그룹에 묶여 남습니다. 소유 그룹을 옮긴 뒤에는 이전 소유
그룹 시절의 항목을 그 그룹에 접근할 수 있는 호출자에게만 보여 주고 `total`에도 그때만
셉니다.

현재 우선순위 모델에서 결과의 우선순위를 낮출 수 있는 변경에는 `lowered`가 붙습니다.
`internet`이나 `unknown`에서 `internal`로, `production`이나 `unknown`에서
`non_production`으로 바꾸는 경우입니다. `unknown`은 노출된 것으로 보므로 `unknown`으로
바꾸는 변경은 낮추는 변경이 아닙니다. 어느 속성 때문인지는 `exposure_lowered`와
`environment_lowered`가 알려 줍니다. 서비스의 감사 기록에도 같은 필드(`previous_exposure`,
`exposure_lowered`, `lowered`와 환경 쪽 필드)가 들어갑니다.

두 목록 모두 `page`와 `page_size`(기본값 50, 최대 200)를 받고 `items`, `total`, `page`,
`page_size`를 돌려줍니다. `GET /v1/services`는 한 그룹의 서비스만 보려면
`owner_group_id`도 받습니다.

## 연결 제안 {#link-suggestions}

`GET /v1/services/{service_id}/link-suggestions`는 보안 검사 업로드에서 CI가 이 서비스를
보고했고([보고된 서비스와 환경](sarif-upload-api.md#reported-service)) 아직 이 서비스에
연결되지 않은 프로젝트를 보여 줍니다. `SERVICES_ENABLED`와 함께
`SECURITY_CHECK_REPORTED_SERVICE_ENABLED`도 켜야 합니다. 둘 중 하나라도 꺼져 있으면 없는
경로와 똑같이 404로 응답하고 OpenAPI 스키마에서도 빠집니다.

응답 순서는 연결과 같습니다. 서비스를 볼 수 없으면 404, 소유 그룹의 팀 관리자(또는
슈퍼 관리자)이 아니면 403입니다. 다음을 모두 만족하는 프로젝트가 목록에 나옵니다.

- 내가 연결할 수 있는 프로젝트입니다. 읽을 수 있고, 지금 소유 그룹의 조직과 트리 안에
  있고, 보관되지 않았습니다.
- 프로젝트의 업로드 가운데 서비스를 보고한 가장 최근 업로드가 이 서비스 이름을 댑니다.
  양쪽 모두 같은 유니코드 정규화(NFKC)와 대소문자 접기를 거쳐 비교하므로 `ＰＡＹ`는
  이름이 `pay`인 서비스와 같습니다. 더 최근 보고가 다른 서비스를 대면 이전 보고는 쓰지
  않습니다.
- 같은 조직에 이 서비스와 같은 이름으로 비교되는 다른 서비스가 없거나, 있더라도 그 소유
  그룹의 트리에 이 프로젝트가 들어 있지 않습니다. 이런 보고는 어느 서비스를 가리키는지 알 수 없으므로
  두 서비스 모두에 제안하지 않습니다. 다른 서비스가 내가 볼 수 없는 서비스여도 같습니다.

항목마다 `project_id`, `project_name`, `project_slug`, `group_id`, `reported_service`,
`reported_environment`(같은 업로드의 값, 없으면 `null`), 서버가 그 업로드를 받은 시각인
`reported_at`이 있습니다. 출처도 함께 싣습니다. 보고를 담은 실행 `run_id`, 그 실행을 올린
키의 접두어 `api_key_prefix`(로그인한 사용자가 올렸거나 키가 지워졌으면 `null`),
`uploaded_by_user_id`입니다. 출처는 그 키를 가진 쪽이 보낸 그대로이며 서버가 확인한 값이
아닙니다. 같은 `run_key`로 다시 보내도 첫 업로드의 값이 남으므로 `run_id`는 첫 실행입니다.
가장 최근 보고가 먼저 오고, `page`와 `page_size`는 위와 같습니다.

이 값은 업로드 키를 가진 쪽이 보고한 값입니다. 목록은 아무것도 연결하지 않습니다. 연결은
사람이 보내는 `POST /v1/services/{service_id}/projects` 요청입니다. 보고는 서비스의 노출과
환경을 바꾸지 않으며, `reported_environment`는 서비스에 정한 환경 대신이 아니라 그 옆에
보여 주는 값입니다.

## 함께 보기

- [환경 변수](env-variables.md): `SERVICES_ENABLED`, `SECURITY_CHECK_REPORTED_SERVICE_ENABLED`
- [API 개요](api-overview.md)
- [서비스](../user-guide/services.md): 화면 안내
