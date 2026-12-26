---
id: deployment-records-api
title: 배포 기록 API
description: 어떤 서비스가 운영에서 프로젝트의 어떤 스캔이나 릴리스를 돌리는지 사람이나 CI 파이프라인이 보고하고, 보고된 내용을 읽는 방법입니다.
sidebar_label: 배포 기록 API
---

# 배포 기록 API

:::note 기본값은 꺼짐
이 경로는 `DEPLOYMENT_RECORDS_ENABLED`(Helm: `env.deploymentRecords`)와
`SERVICES_ENABLED`를 함께 켜야 쓸 수 있습니다. 둘 다 기본값은 꺼짐입니다. 하나라도
꺼져 있으면 아래 경로는 모두 인증 전에, 없는 경로와 같은 본문으로 404를 응답하고
OpenAPI 스키마에서도 빠집니다.
:::

<!-- docs-uat: id=deployments-off-404 kind=api url=/v1/services/00000000-0000-0000-0000-000000000000/deployments expect=status:404 tier=nightly -->
설정이 꺼져 있으면 `GET /v1/services/{service_id}/deployments`는 토큰이 없어도
404를 응답합니다.

배포 기록은 "이 [서비스](./services-api.md)가 이 환경에서 이 프로젝트의 이 스캔(또는
이 릴리스)을 돌린다"는 내용입니다. 사람이나 CI 파이프라인이 보고합니다. 포털은 보고된
내용과 보고한 사람, 보고 시각을 남기고 보고된 그대로 보여 줍니다. 그 스캔이 실제로
도는지는 확인하지 않습니다.

서비스, 프로젝트, 환경이 같은 기록 가운데 가장 새 기록이 현재 기록이고, 나머지는
이력입니다. `PRIORITY_STORAGE_ENABLED`도 켜져 있으면 현재 `production` 기록의
스캔에 있는 결과가 근거 코드 `deployed_production`을 받고 등급이 한 단계
올라갑니다(우선순위 모델 `p2`, [보고된 배포](../user-guide/devsecops-findings.md#priority-deployments)
참고). `non_production` 기록은 화면에 보이기만 하고 아무것도 바꾸지 않습니다.

## 배포 보고 {#report}

`POST /v1/projects/{project_id}/deployments`

| 필드 | 필수 | 뜻 |
|---|---|---|
| `service_id` | 둘 중 정확히 하나 | 서비스입니다. `service_id`와 `service`를 함께 보내면 422입니다. |
| `service` | 둘 중 정확히 하나 | 서비스 이름입니다. 프로젝트에 연결된 서비스 가운데 호출자가 볼 수 있는 서비스에서 찾습니다. |
| `environment` | 예 | `production` 또는 `non_production`입니다. |
| `scan_id` | 둘 중 하나 이상 | 돌고 있는 프로젝트의 스캔입니다. |
| `release_label` | 둘 중 하나 이상 | 돌고 있는 릴리스입니다. 이 `metadata.release` 라벨을 가진, 대체되지 않은 성공 스캔을 가리킵니다. |

보고할 수 있는 사람은 프로젝트에서 `developer` 이상 역할을 가진 사람, 또는 범위가
프로젝트를 포함하고 발급자가 그 역할을 가진 읽기·쓰기 API 키입니다([SARIF 업로드](./sarif-upload-api.md)와
같은 규칙). 세션으로 보고한 기록은 출처 `human`과 사용자로, API 키로 보고한 기록은
출처 `ci`와 키로 저장합니다. 프로젝트가 서비스에 연결되어 있어야 하고, 호출자가 그
서비스를 볼 수 있어야 합니다.

응답은 이 순서로 정합니다.

| 상태 | 경우 |
|---|---|
| 401 | 자격 증명이 없거나 유효하지 않습니다. |
| 403 | 읽기 전용 API 키입니다. 프로젝트를 찾기 전에 판단합니다. |
| 404 | 프로젝트가 없거나, 호출자가 읽을 수 없거나, 키의 범위가 프로젝트를 포함하지 않습니다. |
| 403 | 프로젝트에서 역할이 `developer`보다 낮습니다. |
| 429 | 보고가 너무 많습니다. 키 또는 사용자당 분당 60회이며 설정으로 바꿀 수 없는 고정값이고, SARIF 업로드와 따로 셉니다. `Retry-After`가 다시 시도할 시점을 알려 줍니다. |
| 413 | 본문이 16 KiB보다 큽니다. |
| 422 | 본문이 올바르지 않습니다(`errors`에 필드가 나옵니다). 예를 들어 `service_id`와 `service`를 둘 다 보내거나 둘 다 빠뜨린 경우입니다. |
| 404 | 서비스가 없거나 호출자가 볼 수 없거나, 그 이름의 서비스가 프로젝트에 연결되어 있지 않습니다. |
| 409 | 프로젝트가 보관되었거나, 프로젝트가 서비스에 연결되어 있지 않거나(연결이 지금은 소유 그룹의 하위 트리 밖인 경우 포함), 연결된 서비스 두 개가 같은 이름을 씁니다. |
| 422 | `scan_id`가 이 프로젝트의 스캔이 아닙니다. |
| 201 | 아래 형식의 기록입니다. |

본문은 프로젝트의 404와 403, 요청 한도를 통과한 뒤에만 읽습니다. 그래서 프로젝트에
쓸 수 없는 호출자는 본문에서 아무것도 알아낼 수 없습니다. 본문을 다 받은 뒤에는 SARIF
업로드처럼 자격 증명과 역할을 다시 판단합니다. 본문을 받는 동안 키가 폐기되거나 읽기
전용으로 바뀌거나 발급자를 잃으면 401 또는 403, 역할을 잃으면 403이며 아무것도
저장하지 않습니다.

## 서비스의 기록 읽기 {#read}

`GET /v1/services/{service_id}/deployments`

`viewer` 이상 역할의 세션이 쓸 수 있습니다. 호출자가 볼 수 있는 연결 프로젝트의
기록을 최신순으로 돌려줍니다. 기본값은 프로젝트와 환경마다 현재 기록 하나이고,
`current_only=false`이면 이력도 나옵니다. `environment`와 `project_id`로 좁힐 수
있습니다. 호출자가 볼 수 없는 서비스는 404입니다. 목록은 `page`와 `page_size`로 나뉩니다(기본 50, 최대 200).

기록마다 다음 필드가 있습니다.

| 필드 | 뜻 |
|---|---|
| `service_id`, `service_name` | 서비스입니다. |
| `project_id`, `project_name` | 프로젝트입니다. |
| `environment` | 보고된 값입니다. |
| `scan_id`, `release_label` | 보고된 값입니다. |
| `resolved_scan_ids` | 지금 이 기록이 가리키는 프로젝트의 스캔으로, 최신순입니다. 보고된 스캔이 남아 있으면 그 스캔, 보고된 라벨을 가진 대체되지 않은 성공 스캔이 들어갑니다. 스캔이 지워졌거나 릴리스를 아직 스캔하지 않았으면 비어 있습니다. |
| `source` | `human` 또는 `ci`입니다. |
| `reported_by_user_id` | 보고한 사람입니다. CI가 보고했거나 사용자가 삭제되었으면 null입니다. |
| `reported_by_api_key_prefix` | 보고한 API 키의 접두어입니다. 사람이 보고했거나 키가 삭제되었으면 null입니다. |
| `reported_at` | 포털이 보고를 받은 시각입니다. |
| `current` | 서비스, 프로젝트, 환경이 같은 기록 가운데 가장 새 기록인지 여부입니다. |

서비스 화면의 "보고된 배포" 영역이 현재 기록을 보여 주고, 보고된 값이며 확인하지
않았다는 안내를 함께 표시합니다.

## CI 파이프라인에서 보고하기 {#ci}

배포 단계가 끝난 뒤, 파이프라인이 SARIF 업로드에 쓰는 읽기·쓰기 API 키로 보고합니다. 키는 표준 입력으로 curl에 넘겨 프로세스 목록에 보이지 않게 합니다.
릴리스 라벨이 더 안정적인 참조입니다. 라벨이 붙은 스캔은 그 릴리스의 유일한
스냅샷이라 보존 정책이 지우지 않지만, 라벨 없는 스캔은 나중에 보존 정책에 따라 지워질
수 있습니다.

<!-- docs-uat: id=deployments-ci-report kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
  curl -q -K - -sS --fail-with-body -X POST \
  -H "Content-Type: application/json" \
  "$TRUSTEDOSS_URL/v1/projects/$TRUSTEDOSS_PROJECT_ID/deployments" \
  -d "{\"service\": \"web-shop\", \"environment\": \"production\", \"release_label\": \"$RELEASE\"}"
```

보고 한 번이 요청 하나입니다. 같은 배포를 두 번 보고하면 기록이 두 개 남고 새 기록이
현재 기록이 됩니다. 보고가 실패해도 배포까지 실패시킬 필요는 없습니다. 포털에서 이
기록을 쓰는 곳은 우선순위와 서비스 화면뿐입니다.

## 기록이 하지 않는 일 {#limits}

- 우선순위를 내리지 않습니다. 새 운영 스캔을 보고하면 그 스캔에 없는 결과는 올라간
  한 단계를 잃고 모델 `p1`이 두었을 자리로 돌아가며, 그보다 내려가지 않습니다(보고된 값은
  사람이 선언한 값보다 우선순위를 낮출 수 없습니다).
- 서비스가 선언한 노출이나 환경을 바꾸지 않고, 빌드 게이트 조건도 아닙니다.
- 기록을 철회하는 방법은 없습니다. 지금 도는 버전을 다시 보고합니다.
- 결과 자체에 저장되는 등급은 그 프로젝트가 아직 연결된 서비스의 현재 운영 기록을
  모두 셉니다. 읽는 사람이 볼 수 없는 서비스의 기록도 포함되지만, 근거 코드에는 서비스
  이름이 나오지 않습니다. 연결이 사라진 기록은 이력에 남고 등급을 올리지 않습니다.

## 보존 {#retention}

매일 도는 작업(`trustedoss.deployment_record_retention`, 04:25 UTC)이 서비스, 프로젝트,
환경이 같은 새 기록으로 대체되었고 `AUDIT_LOG_RETENTION_DAYS`보다 오래된 기록을 지우고,
지운 기록마다 감사 로그 행을 남깁니다. `0`이면 모두 남깁니다. 현재 기록은 대체되거나
서비스나 프로젝트가 삭제될 때까지 남습니다. 모든 보고는 감사 로그에도 남습니다.
