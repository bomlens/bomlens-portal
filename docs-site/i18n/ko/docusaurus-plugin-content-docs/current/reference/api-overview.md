---
id: api-overview
title: API 개요
description: REST API 표면 — 인증, 경로, 오류, 페이지네이션, 라이브 OpenAPI / Swagger UI 포인터.
sidebar_label: API 개요
---

# API 개요

포털은 `/v1`을 루트로 한 REST API를 노출합니다. OpenAPI 3.1 스키마는 FastAPI가 생성합니다. 운영 설치는 대화형 문서(`/docs`, `/redoc`, `/openapi.json`)를 외부 주소로 제공하지 않습니다. 스키마는 이 문서 사이트에 [OpenAPI 다운로드](#openapi-schema)로 게시하며, Swagger UI는 개발 환경의 `http://localhost:8000/docs`에서만 열립니다. 이 페이지는 상위 수준 오리엔테이션입니다.

:::note 대상 독자
포털과 통합하는 엔지니어 — CI 러너·파트너 도구·커스텀 대시보드. HTTP, JSON, OAuth 스타일 bearer 토큰에 익숙해야 합니다.
:::

:::tip 전체 레퍼런스
이 페이지는 오리엔테이션입니다. 요청 본문·응답 스키마·검증 규칙까지 엔드포인트별로 탐색 가능한 전체 레퍼런스는 <strong>[API 레퍼런스 (Redoc)](pathname:///reference/api)</strong>를 참고하세요. 기본 설치의 OpenAPI 스키마에서 렌더되며 문서 사이트와 함께 배포됩니다(백엔드 구동 불필요). 기본값이 꺼진 기능(서비스, 게이트 판정, 배포 기록 등)의 엔드포인트는 그 스키마에 들어 있지 않습니다. 이들은 각자의 페이지에 설명되어 있고, Redoc 레퍼런스, [Postman 컬렉션](./postman-collection.md), [Python SDK](./python-sdk.md)에는 없습니다.
:::

:::info 경로 매핑
경로는 `/v1`, `/auth`, `/ws`, `/health`로 시작하며 앞에 접두사가 붙지 않습니다. Traefik은 이 네 가지만 백엔드로 그대로 전달합니다. 그 밖의 경로는 웹 애플리케이션이 응답하므로, `/api/...`로 요청하면 API 응답이 아니라 애플리케이션의 HTML 페이지가 돌아옵니다.
:::

## Base URL

```
https://<your-portal>/v1
```

경로는 끝 슬래시 없이 호출하세요. 끝 슬래시를 붙이면 슬래시 없는 경로로 `307` 리디렉션이 오며, 일부 HTTP 클라이언트는 `POST`에서 이를 따라가지 않습니다.

## 인증

두 자격 증명 모두 `Bearer` 방식을 쓰며 별도의 `ApiKey` 방식은 없습니다. 보호된
모든 주소는 사용자의 액세스 토큰을 받습니다. API 키는 [아래에 적은
주소](#api-key-endpoints)에서만 받고, 그 밖의 주소에서는 `401`입니다.

### Bearer JWT (대화형 세션)

<!-- docs-uat: id=api-overview-bearer-header kind=manual tier=manual waiver=header-format-illustration -->
```http
Authorization: Bearer <access_token>
```

`POST /auth/login`이 발급합니다. 기본 30분 수명. 로그인 시 반환되는 회전 쿠키로 refresh.

다중 인증(MFA)을 켠 계정은 두 단계로 로그인합니다. `POST /auth/login`이 토큰 없이 `202`와 다음 본문으로 답합니다.

```json
{ "mfa_required": true, "mfa_token": "<대기용 토큰>", "expires_in": 300 }
```

`mfa_token`과 인증 앱의 코드를 `POST /auth/mfa/verify`로 보내면, 일반 로그인과 같이 액세스 토큰과 refresh 쿠키로 답합니다. 첫 호출에서 `200`과 `access_token`을 기대하는 클라이언트는 이 단계에서 멈춥니다. OpenAPI 스키마에는 이 `202`가 선언되어 있지 않습니다.

### API 키 (머신 클라이언트)
<span id="api-key-머신-클라이언트"></span>


<!-- docs-uat: id=api-overview-api-key-header kind=manual tier=manual waiver=header-format-illustration -->
```http
Authorization: Bearer tos_<prefix>_<secret>
```

포털이 `tos_` 접두사를 인식해 bearer를 API 키 검증기로 라우팅합니다. [API keys](../admin-guide/api-keys.md) 참고.

### API 키를 받는 주소 {#api-key-endpoints}

| 메서드 | 경로 | 하는 일 |
|---|---|---|
| `POST` | `/v1/projects/{project_id}/scans` | 스캔 시작 |
| `GET` | `/v1/scans/{scan_id}` | 스캔 상태 |
| `GET` | `/v1/scans/{scan_id}/provenance` | 스캔 생성 정보 |
| `POST` | `/v1/scans/{scan_id}/post-pr-comment` | 풀 리퀘스트 댓글 게시 |
| `POST` | `/v1/projects/{project_id}/sbom-ingest` | SBOM 업로드 |
| `GET` | `/v1/projects/{project_id}/scans/{scan_id}/conformance` | 업로드한 SBOM의 적합성 |
| `POST` | `/v1/projects/{project_id}/security-checks/sarif` | SARIF 업로드 |
| `GET` | `/v1/security-check-runs/{run_id}` | 업로드 처리 결과 |
| `GET` | `/v1/projects/{project_id}/gate-result` | 게이트 결과 |
| `GET` | `/v1/projects/{project_id}/gate-result/sarif` | SARIF 형식의 게이트 결과 |
| `POST` | `/v1/projects/{project_id}/gate-verdicts` | 판정 저장과 커밋 상태 게시 |
| `POST` | `/v1/projects/{project_id}/deployments` | 배포 기록 |

읽기 전용 키는 무언가를 바꾸는 요청을 모두 거절당하므로(`403`) `GET` 행만 쓸 수
있습니다. 프로젝트 키는 자기 프로젝트에만 닿습니다. 키로 부른
`GET /v1/security-check-runs/{run_id}`는 그 키가 업로드한 실행만 보여 주며,
다른 실행은 `404`입니다. 일부 주소는 기능 설정을 켜야
동작합니다. SBOM, VEX, NOTICE, 보고서 내려받기를 포함해 나머지는 모두 액세스
토큰을 받습니다.

### 익명 엔드포인트

다음은 JWT를 **요구하지 않습니다**.

- `GET /health` (백엔드 liveness)
- `GET /health/ready` (readiness)
- `GET /healthz` (프론트엔드 컨테이너 liveness; v1 표면 아님)
- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/refresh`
- `POST /auth/logout`
- `POST /auth/mfa/verify` (다중 인증을 쓰는 로그인의 두 번째 단계)
- `POST /auth/forgot-password`
- `POST /auth/reset-password`
- `GET  /auth/oauth/providers`
- `GET  /auth/oauth/{provider}/authorize`
- `GET  /auth/oauth/{provider}/callback`
- `POST /v1/client-errors` (브라우저 오류 보고)
- `POST /v1/webhooks/github` (HMAC 인증)
- `POST /v1/webhooks/gitlab` (token 인증)
- `POST /v1/webhooks/github-app`과 `POST /v1/webhooks/gitlab/projects/{project_id}/pipeline` (서명이나 토큰으로 확인하며, 기능을 켠 경우에만 있음)
- `GET /metrics` (지표가 꺼져 있거나, 설정한 지표 토큰이 없거나 틀리면 `404`)

방화벽이나 프록시 규칙을 이 목록만으로 만들지 말고, 스키마에서 해당 엔드포인트를 확인하세요.

## 토큰과 ID 얻기 {#get-a-token-and-ids}

이 가이드의 예시는 `ACCESS_TOKEN`, `TEAM_ID`, `PROJECT_ID`, `SCAN_ID` 변수와 `<your-host>` 주소를 씁니다. `<your-host>`를 포털의 주소로 바꾸십시오. 명령에는 `curl`과 `jq`가 필요하며, 변수가 유지되도록 한 셸 세션에서 실행하십시오.

1. 로그인합니다. 비밀번호는 화면에 표시되지 않고 입력됩니다. 토큰은 30분 동안 유효하며([Bearer JWT](#인증) 참고), 호출이 `401`을 돌려주면 이 명령을 다시 실행하십시오. 로그인은 IP 주소당 분당 5회로 제한됩니다(`429`). 다중 인증을 켠 계정은 토큰 없이 `202`로 응답합니다. 이때는 응답의 `mfa_token`과 인증 코드를 `mfa_token`, `code` 필드를 가진 JSON 본문으로 `POST /auth/mfa/verify`에 보내십시오.

   먼저 이 줄만 따로 실행하고 비밀번호를 입력하십시오(화면에 표시되지 않습니다). 블록을 나눈 이유는 붙여넣은 다음 줄을 셸이 비밀번호로 읽기 때문입니다.

   <!-- docs-uat: id=api-overview-get-token-password kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   read -r -s -p "Password: " PASSWORD; echo; export PASSWORD
   ```

   그다음 이 블록을 실행합니다. 비밀번호는 표준 입력으로 `curl`에 넘어가므로 프로세스 목록에 보이지 않습니다. 다중 인증 계정은 토큰 없이 `202`로 응답하고 `curl -f`는 이를 오류로 보지 않으므로, 마지막 줄이 토큰이 비었음을 알립니다.

   <!-- docs-uat: id=api-overview-get-token kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   export EMAIL=you@example.com
   ACCESS_TOKEN=$(jq -n '{email: env.EMAIL, password: env.PASSWORD}' \
     | curl -fsS -X POST "https://<your-host>/auth/login" \
         -H "Content-Type: application/json" -d @- \
     | jq -r '.access_token // empty')
   unset PASSWORD
   [ -n "$ACCESS_TOKEN" ] || echo "토큰 없음: 비밀번호가 틀렸거나 다중 인증 계정입니다(위 설명 참고)."
   ```

   다중 인증 계정은 위의 비밀번호 블록을 실행한 뒤, 두 번째 블록 대신 다음 세 블록을 실행합니다. 첫 블록은 5분 동안 유효한 대기 토큰을 받습니다.

   <!-- docs-uat: id=api-overview-mfa-pending kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   export EMAIL=you@example.com
   MFA_TOKEN=$(jq -n '{email: env.EMAIL, password: env.PASSWORD}' \
     | curl -fsS -X POST "https://<your-host>/auth/login" \
         -H "Content-Type: application/json" -d @- \
     | jq -r '.mfa_token // empty')
   unset PASSWORD
   export MFA_TOKEN
   [ -n "$MFA_TOKEN" ] || echo "mfa_token 없음: 비밀번호가 틀렸거나 2단계 인증이 없는 계정입니다."
   ```

   인증 앱의 코드를 입력합니다. 이 줄만 따로 실행하십시오.

   <!-- docs-uat: id=api-overview-mfa-code kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   read -r -s -p "Code: " CODE; echo; export CODE
   ```

   둘을 액세스 토큰으로 바꿉니다. 비밀번호와 코드는 명령줄에 남지 않습니다.

   <!-- docs-uat: id=api-overview-mfa-token kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   ACCESS_TOKEN=$(jq -n '{mfa_token: env.MFA_TOKEN, code: env.CODE}' \
     | curl -fsS -X POST "https://<your-host>/auth/mfa/verify" \
         -H "Content-Type: application/json" -d @- \
     | jq -r '.access_token // empty')
   unset CODE MFA_TOKEN
   [ -n "$ACCESS_TOKEN" ] || echo "토큰 없음: 코드가 틀렸거나 만료됐습니다."
   ```

2. 팀을 확인합니다. `memberships`에 소속된 모든 팀과 그 팀에서의 역할이 나옵니다. 프로젝트를 소유한 팀의 `team_id`를 쓰십시오.

   <!-- docs-uat: id=api-overview-get-team kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
     curl -q -K - -fsS "https://<your-host>/auth/me" | jq '.memberships'
   TEAM_ID="<목록의 team_id>"
   ```

3. 프로젝트를 찾습니다. `q`는 이름으로 검색합니다. 프로젝트의 UUID는 포털에서 그 프로젝트 페이지의 주소(`/projects/<PROJECT_ID>`)에도 있습니다.

   <!-- docs-uat: id=api-overview-get-project kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
     curl -q -K - -fsS -G "https://<your-host>/v1/projects" \
     --data-urlencode "q=checkout-service" | jq '.items[] | {id, name}'
   PROJECT_ID="<목록의 id>"
   ```

4. 스캔을 찾습니다. `POST /v1/projects/${PROJECT_ID}/scans`는 스캔을 응답으로 돌려주며 그 `id`가 스캔 번호입니다. 스캔을 시작하는 예시에서 이 값을 보관하는 방법을 보여 줍니다. 이전 스캔은 프로젝트의 스캔 목록에서 찾습니다.

   <!-- docs-uat: id=api-overview-get-scan kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
     curl -q -K - -fsS "https://<your-host>/v1/projects/${PROJECT_ID}/scans" \
     | jq '.items[] | {id, status}'
   SCAN_ID="<목록의 id>"
   ```

[API 키](../admin-guide/api-keys.md)가 `ACCESS_TOKEN`을 대신하는 곳은 [API 키를 받는 엔드포인트](#api-key-endpoints)뿐입니다.

## 오류 — RFC 7807

모든 4xx · 5xx 응답은 `Content-Type: application/problem+json`으로 다음 형태를 가집니다.

```json
{
  "type":     "about:blank",
  "title":    "this API key is read-only; issue a read-write key to change anything",
  "status":   403,
  "detail":   "this API key is read-only; issue a read-write key to change anything",
  "instance": "/v1/projects/<프로젝트 UUID>/scans"
}
```

이 예처럼 많은 오류의 `type`은 `about:blank`입니다. 이런 오류는 `type`이 아니라 상태 코드, `title`, 확장 필드로 구분하세요. 고유한 종류가 있는 오류는 세 접두사 중 하나로 `type`을 가집니다. `https://docs.trustedoss.io/errors/`, `https://trustedoss.dev/problems/`, `urn:trustedoss:problem:`입니다. `type`으로 분기하는 클라이언트는 `about:blank`를 흔한 경우로 처리해야 합니다.

`title`과 `detail`은 호출자의 `Accept-Language`나 로그인한 사용자의 UI 언어 설정과 무관하게 항상 영어입니다. 백엔드에는 i18n 프레임워크가 없습니다(gettext·babel도 없고, 요청 경로 어디에서도 `Accept-Language`를 읽지 않습니다). 번역 대상은 `apps/frontend`의 UI 문자열뿐입니다. [서버가 생성하는 산출물은 영어 전용](../contributor-guide/coding-standards.md#서버가-생성하는-산출물은-영어-전용) 참고.

도메인 확장은 `snake_case`이며 OpenAPI 스키마에 모델링됩니다. 잘 알려진 예시 두 가지:

| Type | Status | title과 확장 필드 | 발생 조건 |
|---|---|---|---|
| `about:blank` | 422 | `Last Super Admin Protected`, `last_super_admin_protected: true` | 마지막 슈퍼 관리자 강등 또는 비활성화 시도. |
| `about:blank` | 503 | `Workspace Disk Full` | 디스크가 hard limit를 넘어 새 스캔 거부. |

## 페이지네이션

형태가 하나가 아닙니다. 목록 엔드포인트가 하나의 규약으로 모이지 않았으므로, 호출하려는
엔드포인트가 어느 형태인지 [OpenAPI 스키마](#openapi-schema)나 아래 표에서 확인하고
쓰세요. 마지막 열은 이 릴리스의 공개 [OpenAPI 스키마](#openapi-schema)에서 형태별
엔드포인트 수를 센 값입니다.

| 형태 | 쿼리 파라미터 | 응답 필드 | 엔드포인트 수 |
|---|---|---| --- |
| 오프셋 | `limit`, `offset` | `items`, `total`, `limit`, `offset` | 9 |
| 번호 (`page_size`) | `page`, `page_size` | `items`, `total`, `page`, `page_size` | 21 |
| 번호 (`size`) | `page`, `size` | `items`, `total`, `page`, `size` | 6 |
| 커서 | `limit`, `cursor` | `items`, `next_cursor` | 9 |
| 한도만 | `limit` | `items` | 3 |

커서 형태는 보안 결과, 예외, 보안 검사 실행, 보류 항목, 소스 매칭, 배경 작업 실행, 알림 발송 이력, 내려받기 기록 목록이 씁니다. 한 응답의
`next_cursor`를 다음 요청의 `cursor`로 보내고, 그 값이 `null`이면 멈춥니다.
소스 매칭의 파일 목록은 `limit`와 `offset`을 받지만 `files`와 `total`로 답합니다.

같은 형태 안에서도 기본값과 최대값이 갈리므로 값을 코드에 박지 마세요.

| 형태 | 페이지 크기 기본값 | 최대값 |
|---|---|---|
| 오프셋 | `50`, 소스 매칭의 파일 목록만 `100` | 인벤토리 엔드포인트는 `200`, 프로젝트별 엔드포인트는 `500` |
| 번호 (`page_size`) | `50`, `/v1/notifications`만 `20` | `200` |
| 번호 (`size`) | `20`, 검색은 `25`, 소스 트리는 `100` | `100`, 소스 트리만 `500` |
| 커서 | `50` | `100`, 보류 항목과 소스 매칭은 `200` |

`page`는 1부터 시작하며 상한이 있고, `offset`은 0부터 세는 행 오프셋이며 상한이 없습니다.
`page`가 상한을 넘기면 조용히 잘리지 않고 거부됩니다.

`sort`는 페이지네이션과 별개이며 컴포넌트, 라이선스, 의무사항, 취약점, 컴플라이언스,
인벤토리 목록과 각각의 CSV 내보내기가 받습니다. 필드 이름 하나를 받고 방향은
`order`(`asc` 또는 `desc`)로 정합니다. 예: `?sort=severity&order=desc`. 허용되는 필드는
엔드포인트마다 다르며, 그 밖의 값은 `422`입니다. 보안 결과 목록도 `sort`를 받지만 값마다
방향이 정해져 있고 `order`는 없습니다.

오프셋 형태의 응답 envelope입니다.

```json
{
  "items": [ … ],
  "total": 1273,
  "limit": 50,
  "offset": 0
}
```

번호 형태입니다. 응답 필드는 `page`/`page_size` 엔드포인트에서는 `page_size`이고,
`page`/`size` 엔드포인트(예: `GET /v1/projects`, `GET /v1/scans`)에서는 `size`입니다.

```json
{
  "items": [ … ],
  "total": 1273,
  "page": 1,
  "page_size": 50
}
```

### 왜 여럿이고 앞으로 어떻게 되는지 {#pagination-convergence}

설계가 아니라 누적입니다. 새 엔드포인트가 기존 형태를 따르도록 강제하는 장치가 없었고,
각각은 작성 시점에 나름 합리적이었습니다. 그래도 이것은 결함입니다. 클라이언트
라이브러리나 내보내기 스크립트가 형태마다 분기를 두어야 하고, 이 절은 그 비용을
드러내기 위한 것이지 정당화하려는 것이 아닙니다.

새 엔드포인트는 공용 스키마 하나를 쓰므로 형태가 더 늘지 않습니다. 기존 엔드포인트는
의도적으로 두었습니다. BomLens Portal은 1.0 이전이고
[`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md)가 마이너
릴리스에서 HTTP API가 바뀔 수 있다고 밝히고 있습니다. 형태를 통일하는 것은 파괴적
변경이므로, 여러 마이너에 걸쳐 작은 놀라움을 반복하기보다 호출자가 파괴적 변경을
예상하는 1.0.0에서 한 번에 하는 편이 맞습니다. 두 표기를 모두 받는 호환 계층도
검토했지만 채택하지 않았습니다. 지금 이 프로젝트가 제공하는 것보다 강한 안정성을
시사하게 되고, 그동안 올바르게 유지해야 할 코드 경로가 두 벌이 됩니다. 통일 작업은
[로드맵](https://github.com/bomlens/bomlens-portal/blob/main/ROADMAP.md)에 있습니다.

## 배치 엔드포인트

조직을 온보딩한다는 것은 저장소마다 프로젝트를 만든다는 뜻입니다. 그것이 HTTP 호출
300번이 되지 않도록 목록을 받는 엔드포인트가 둘 있습니다.

| 엔드포인트 | 본문 | 생성 대상 |
|---|---|---|
| `POST /v1/projects:batch` | `{"projects": [ … ]}`, 각 항목은 `POST /v1/projects`가 받는 본문 | 프로젝트 |
| `POST /v1/scans:batch` | `{"project_ids": [ … ], "ref": "main"}` | 프로젝트당 스캔 1건 |

한 요청에 최대 200행입니다. 행은 순서대로, 서로 독립적으로 처리됩니다. 실패한 행이
앞선 행을 되돌리지 않고 뒤 행도 그대로 실행됩니다. 의도한 동작이며, 재실행을 안전하게
만드는 것이 이 성질입니다.

### 결과 읽는 법

```json
{
  "all_succeeded": false,
  "total": 200,
  "created": 187,
  "already_existed": 8,
  "failed": 5,
  "failed_by_status": { "forbidden": 4, "rate_limited": 1 },
  "rows": [ { "index": 0, "status": "created", "project_id": "…" } ]
}
```

행을 순회하지 말고 상태 코드나 `all_succeeded`를 보세요. 모든 행이 성공하면 `201`,
하나라도 실패하면 `207 Multi-Status`를 반환하므로 스크립트가 상태 줄만으로 분기할 수
있습니다. 부분 실패에 `200`을 쓰지 않은 것은 의도적입니다. 클라이언트 라이브러리가
200을 성공으로 처리하므로, 절반이 실패한 배치가 성공한 것으로 기록됩니다.

각 행은 다섯 상태 중 하나를 답니다.

| 상태 | 집계 | 뜻 | 할 일 |
|---|---|---|---|
| `created` | 성공 | 프로젝트나 스캔이 생성되었습니다. | 없습니다. |
| `already_exists` | 성공 | 이미 있었습니다. 스캔은 이미 대기 중이거나 실행 중입니다. | 없습니다. 재실행의 정상 결과입니다. |
| `forbidden` | 실패 | 호출자가 대상 팀의 구성원이 아닙니다. | 권한을 받은 뒤 그 행을 다시 보내세요. |
| `invalid` | 실패 | 다른 이유로 거부되었습니다. `detail`에 이유가 있습니다. | 행을 고치세요. |
| `rate_limited` | 실패 | 팀의 동시 스캔 상한에 도달했습니다. `retry_after_seconds`가 대기 시간을 추정합니다. | 남은 행을 나중에 다시 보내세요. |

`already_exists`를 성공으로 세는 것은 의도적입니다. 중단된 온보딩을 마치는 방법이
배치 재실행이고, 두 번째 실행에서는 대부분의 행이 이미 존재합니다. 그것을 실패로 세면
모든 재실행이 실패로 보고됩니다. 아무것도 바뀌지 않은 재실행은 `created: 0`과 `total`과
같은 `already_existed`를 반환하며, 호출자는 그것으로 앞선 실행이 끝났음을 압니다. 기존
행도 `project_id`를 담으므로 첫 응답을 잃은 호출자가 id를 회수할 수 있습니다.

### 스캔과 동시 실행 상한

`POST /v1/scans:batch`는 팀별 동시 스캔 상한을 우회하지 않으며 그럴 의도도 없습니다.
상한은 공용 워커 풀을 보호하기 위한 것입니다. 상한은 행마다 팀의 실시간 활성 스캔 수를
다시 세어 적용하므로, 배치는 상한만큼 스캔을 시작하고 나머지를 `rate_limited`로
보고합니다. 상한을 넘겨 대기열에 넣으면 부하가 사라지는 것이 아니라 시점만 미뤄지므로
나머지는 보류하지 않고 거절합니다. 앞선 스캔이 끝난 뒤 다시 보내세요.

## 표면 맵

포털 주소에서 호출하는 백엔드 경로의 일부입니다. 전체 목록은 Redoc에 있습니다.

```
POST   /auth/register                        익명
POST   /auth/login                           익명, bearer 발급
POST   /auth/refresh                         익명, 회전
POST   /auth/logout
POST   /auth/forgot-password                 익명
POST   /auth/reset-password                  익명
GET    /auth/oauth/{provider}/authorize      익명
GET    /auth/oauth/{provider}/callback       익명

GET    /auth/me                              현재 사용자 정보 (auth 라우터)
GET    /v1/users/me/notification-prefs
PUT    /v1/users/me/notification-prefs
GET    /v1/users/me/oauth-identities
DELETE /v1/users/me/oauth-identities/{identity_id}   # last-OAuth + has-password 게이팅
                                                     # 409 → urn:trustedoss:problem:oauth_unlink_blocks_login

GET    /v1/projects                          목록 (팀 범위). ?gate=blocked, ?kev_due=1, ?stale=1 은
                                             액션 큐 항목 하나로 거름(페이지 나누기 전)
GET    /v1/projects/export.csv               목록과 동일한 행, 페이지 없이 전량 (D9)
POST   /v1/projects
GET    /v1/projects/{id}
PATCH  /v1/projects/{id}
DELETE /v1/projects/{id}
GET    /v1/projects/{id}/sbom?format=…
GET    /v1/projects/{id}/vex?format=…       openvex | cyclonedx; 결과 분류 기반 VEX (?release=, ?scan_id=)
POST   /v1/projects/{id}/vex/import         VEX 문서 소비(group_admin); multipart 업로드
GET    /v1/projects/{id}/notice
GET    /v1/projects/{id}/components
GET    /v1/projects/{id}/scans
POST   /v1/projects/{id}/scans               202 Accepted; Celery 태스크 큐잉
GET    /v1/projects/{id}/vulnerabilities
GET    /v1/projects/{id}/licenses
GET    /v1/projects/{id}/licenses/export.csv  목록과 동일한 행, 페이지 없이 전량 (D9)
GET    /v1/projects/{id}/obligations
GET    /v1/projects/{id}/obligations/{obligation_id}
PUT    /v1/projects/{id}/obligations/{obligation_id}/fulfilment   # If-Match optional
DELETE /v1/projects/{id}/obligations/{obligation_id}/fulfilment
GET    /v1/projects/{id}/obligation-fulfilments
GET    /v1/projects/{id}/gate-result          GATE_CHECKS_ENABLED이면 ?commit_sha=와 checks[]
POST   /v1/projects/{id}/gate-verdicts        GATE_VERDICTS_ENABLED이면 판정 저장과 커밋 상태 게시
GET    /v1/projects/{id}/gate-verdicts        GATE_VERDICTS_ENABLED이면 저장한 판정 목록(최신순)
GET    /v1/projects/{id}/gate-verdicts/{vid}  저장한 판정 하나
POST   /v1/projects/{id}/gate-verdicts/{vid}/clear-refs  커밋의 ref 목록을 비우고 다시 판정

GET    /v1/gate-policies/teams/{team_id}     ETag 반환
PUT    /v1/gate-policies/teams/{team_id}     # If-Match / If-None-Match 선택, 불일치 시 409
DELETE /v1/gate-policies/teams/{team_id}
PUT    /v1/gate-policies/org/{organization_id}   super_admin 전용, 같은 전제 조건
GET    /v1/gate-policies/effective/{project_id}

GET    /v1/scans                             목록
GET    /v1/scans/{id}
POST   /v1/scans/{id}/post-pr-comment
POST   /v1/scans/{id}/cancel                 그 스캔을 가진 팀의 developer 이상

GET    /v1/components/{component_id}         선택: ?project_id=, ?scan_id=

GET    /v1/license_findings/{finding_id}

GET    /v1/vulnerability_findings/{finding_id}
PATCH  /v1/vulnerability_findings/{finding_id}/status   # VEX 상태, 본문의 `if_match` 선택

GET    /v1/approvals
GET    /v1/approvals/{id}
POST   /v1/approvals
PATCH  /v1/approvals/{id}/transition         # If-Match 필수
DELETE /v1/approvals/{id}

GET    /metrics                                       기본 꺼짐; 꺼져 있거나 토큰이 틀리면 404
GET    /v1/notification-rules/org/{organization_id}   누가 더 알림을 받는지, 배포 전체
POST   /v1/notification-rules/org/{organization_id}   super_admin 전용
GET    /v1/notification-rules/teams/{team_id}         조직 규칙도 함께 보임
POST   /v1/notification-rules/teams/{team_id}         group_admin
DELETE /v1/notification-rules/{rule_id}
GET    /v1/notifications
GET    /v1/notifications/unread-count
PATCH  /v1/notifications/read-all
PATCH  /v1/notifications/{id}/read

GET    /v1/api-keys
POST   /v1/api-keys
DELETE /v1/api-keys/{id}                     폐기

POST   /v1/webhooks/github                   익명, HMAC
POST   /v1/webhooks/gitlab                   익명, token

# /v1/admin/** — super_admin 전용 (비-admin에는 404 existence-hide)
GET    /v1/admin/users
GET    /v1/admin/users/{id}
PATCH  /v1/admin/users/{id}/role
PATCH  /v1/admin/users/{id}/deactivate
PATCH  /v1/admin/users/{id}/activate
POST   /v1/admin/users/{id}/password-reset
POST   /v1/admin/users/{id}/clear-mfa
GET    /v1/admin/users/{id}/sessions         만료되지 않은 로그인
POST   /v1/admin/users/{id}/sessions/revoke  모든 세션 로그아웃
GET    /v1/admin/teams
POST   /v1/admin/teams
GET    /v1/admin/teams/{id}
PATCH  /v1/admin/teams/{id}
DELETE /v1/admin/teams/{id}
POST   /v1/admin/teams/{id}/members
DELETE /v1/admin/teams/{id}/members/{user_id}
GET    /v1/admin/scans                       전역 큐
POST   /v1/admin/scans/{scan_id}/cancel      모든 팀의 스캔 취소
GET    /v1/admin/audit                       감사 로그 쿼리
GET    /v1/admin/audit/export.csv            스트리밍 CSV
GET    /v1/admin/health                      컴포넌트 liveness
GET    /v1/admin/database                    연결, 오래 열린 트랜잭션, 잠금 대기, 테이블
GET    /v1/admin/disk
GET    /v1/admin/diagnostics                 진단 자료(JSON 첨부 파일)
GET    /v1/admin/sign-in-failures            기간, 주소, 계정별 로그인 실패
GET    /v1/admin/backup                      백업 목록
POST   /v1/admin/backup                      수동 백업 트리거
GET    /v1/admin/backup/{name}/download
POST   /v1/admin/backup/restore              업로드 + 복원 (타이핑 게이트)
DELETE /v1/admin/backup/{name}
```

전체 스키마(요청 본문, 응답 형태, 검증 룰)는 [API 레퍼런스](pathname:///reference/api)에 있습니다.

이 레퍼런스의 역할 이름은 포털 화면을 따릅니다. 팀 관리자는 API 요청과 응답에서 역할 값 `group_admin`이고, 슈퍼 관리자는 `super_admin`입니다.

### Optimistic concurrency

상태 워크플로가 있는 두 엔드포인트는 동시 수정을 막습니다. 방식은 서로 다릅니다.

- `PATCH /v1/approvals/{id}/transition`은 행의 현재 `version` 정수를 담은 `If-Match` 요청 헤더가 필수입니다. 헤더가 없거나 읽을 수 없으면 `400`입니다. 값이 맞지 않으면 Problem Details 본문과 함께 `412 Precondition Failed`를 반환하며, 현재 버전은 `detail` 문장 안에만 있습니다.
- `PATCH /v1/vulnerability_findings/{finding_id}/status`는 `If-Match` 헤더를 읽지 않습니다. JSON 본문의 선택 필드 `if_match`를 받으며, 값은 마지막으로 읽은 결과의 `updated_at` 시각입니다. 저장된 `updated_at`과 다르면 `409 Conflict`를 반환합니다. 필드를 생략하면 검사 없이 저장되어 동시에 바뀐 내용을 덮어쓰므로, 여러 사람이 같은 결과를 분류할 수 있다면 항상 보내세요. 헤더만 보내면 보호되지 않습니다.

빌드 게이트 정책은 이와 달리 선택적인 전제 조건을 씁니다. 다음 절에서 설명합니다.

### 빌드 게이트 정책 {#gate-policies}

팀 자체의 빌드 게이트 정책은 `/v1/gate-policies/teams/{team_id}`에, 조직 기본값은 `/v1/gate-policies/org/{organization_id}`에 있습니다. PUT은 행 전체를 바꿉니다. 빠뜨린 필드는 `null`로 저장되고, 팀이 그 필드를 더 이상 직접 정하지 않는다는 뜻이 됩니다. 필드 하나만 바꾸려면 행을 읽고 그 필드만 고친 다음 `name`을 포함한 모든 필드를 다시 보냅니다.

`GET /v1/gate-policies/teams/{team_id}`와 성공한 모든 PUT은 `ETag` 헤더를 돌려줍니다. 다음 PUT에서 이 값을 `If-Match`로 보내면 그사이 다른 사람이 저장한 내용을 덮어쓰지 않습니다. 읽은 결과가 "아직 행 없음"이었다면 대신 `If-None-Match: *`를 보냅니다. 그사이 아무도 행을 만들지 않았을 때만 새로 만듭니다. 두 헤더 모두 선택 사항입니다. 둘 다 없는 PUT은 이 헤더를 지원하기 전과 같이 조건 없이 행을 바꿉니다.

조직이 정책 변경을 승인 대상으로 두면(`policy_change_approval`), 게이트를 약하게 만드는 PUT이나 DELETE는 행을 바꾸지 않고 변경 요청과 함께 `202`로 응답합니다. [게이트 정책, 적용 제외 선언, 근거 업로드 키](check-policies-api.md#other-writes)를 참고하십시오.

| 요청 | 응답 | Problem `type` |
|---|---|---|
| PUT, 전제 조건 헤더 없음 | `200`, 행 교체 | |
| PUT, 현재 `ETag`와 같은 `If-Match` | `200`, 행 교체, 새 `ETag` | |
| PUT, 더 이상 맞지 않는 `If-Match`(다른 저장, 행 삭제, 잘못된 형식) | `409` | `https://docs.trustedoss.io/errors/gate-policy-conflict` |
| PUT, 행이 이미 있는데 `If-None-Match: *` | `409` | `https://docs.trustedoss.io/errors/gate-policy-conflict` |
| GET, 볼 수 있는 팀인데 자체 행이 없음 | `404` | `https://docs.trustedoss.io/errors/gate-policy-not-set` |
| DELETE, 관리하는 팀인데 자체 행이 없음 | `404` | `https://docs.trustedoss.io/errors/gate-policy-not-set` |
| GET, PUT 또는 DELETE, 존재하지 않는 팀 | `404` | `about:blank` |
| GET, 볼 수 없는 팀 | `404` | `about:blank` |
| PUT 또는 DELETE, 존재하지만 관리 권한이 없는 팀 | `403` | `about:blank` |

팀이 조직 설정을 따른다는 뜻은 `gate-policy-not-set` 404뿐입니다. 다른 404는 빈 정책이 아니라 틀렸거나 접근할 수 없는 팀 ID로 처리합니다. `403`과 `404`는 항상 `409`보다 먼저 판정하므로, 편집 권한이 없는 호출자는 낡은 태그로 팀에 대해 아무것도 알아낼 수 없습니다. `409`를 받으면 정책을 다시 읽고 변경을 다시 적용한 뒤 새 `ETag`로 저장합니다. 포털의 정책 편집 화면은 이 과정을 대신합니다. 다른 사람이 먼저 저장했다는 메시지와 다시 불러오기 버튼을 보여 줍니다.

## WebSocket

포털은 한 개의 WebSocket 엔드포인트를 노출합니다.

```
WSS  /ws/scans/{scan_id}
```

전체 주소는 `wss://<your-portal>/ws/scans/{scan_id}`입니다.

인증은 쿼리 문자열이나 헤더가 아닌 클라이언트가 보내는 **첫 메시지**로 처리됩니다.

```json
{ "type": "auth", "token": "<JWT access token>" }
```

브라우저가 아닌 클라이언트(명령줄 도구나 서버 프로그램)도 `CORS_ALLOWED_ORIGINS`에 있는 값을 `Origin` 헤더로 보내야 합니다. 개발 환경이 아니면 `Origin`이 없는 핸드셰이크는 HTTP `403`으로 거부되며, 목록에 없는 `Origin`도 같은 응답을 받습니다.

게이트웨이는 첫 프레임이 `WEBSOCKET_AUTH_TIMEOUT_SECONDS`(기본 1.0초) 안에 도착하지 않으면 코드 `1008` / 사유 `auth_timeout`으로 연결을 닫습니다.

재연결은 지수 백오프로 합니다. 재연결마다 현재 스캔 행에서 만든 초기 동기화 프레임을 한 번 받고 그다음 실시간 이벤트가 흐릅니다.

### 서버 프레임

이 하나의 소켓으로 두 종류의 프레임이 내려오며, `type`으로 구분합니다.

진행(progress) 프레임은 파이프라인이 어디까지 왔는지 알립니다.

```json
{ "type": "progress", "percent": 70, "step": "scancode", "ts": "2026-05-10T12:34:56Z" }
```

`type`이 아예 없는 프레임도 진행 프레임입니다. 이 구분자는 봉투 형식이 나온 뒤에 추가되었으므로, `{percent, step, ts}`만 보고 작성한 클라이언트도 그대로 동작합니다.

로그(log) 프레임은 스캔 도구 출력 한 줄을 담습니다.

```json
{ "type": "log", "stage": "scancode", "stream": "stderr", "line": "ERROR: no license detected in LICENSE.txt", "ts": "2026-05-10T12:34:56Z" }
```

`stage`는 그 줄을 낸 파이프라인 단계이며, 진행 프레임의 `step`과 같은 어휘를 씁니다(`cdxgen`, `scancode`, `scanoss`, `trivy` 등). `stream`은 `stdout` 아니면 `stderr` 둘 뿐입니다. 발행 측에서 다른 값은 `stdout`으로 정규화합니다. 클라이언트는 이 값으로 도구의 오류 출력을 본문 파싱 없이 색으로 구분하거나 걸러낼 수 있습니다.

도착하는 내용에는 두 가지 상한이 걸립니다. `SCAN_LOG_LINE_MAX_LEN`(기본 2000)보다 긴 줄은 잘리고, 한 스캔이 `SCAN_LOG_MAX_LINES_PER_SCAN`(기본 20000, 모든 단계가 함께 쓰는 몫)만큼 발행하고 나면 로그 프레임은 더 오지 않습니다. 따라서 로그 스트림이 끊긴 것을 스캔이 끝난 것으로 읽으면 안 됩니다. 진행 프레임은 그와 무관하게 계속 옵니다.

모르는 `type`은 프로토콜 오류가 아니라 건너뛸 프레임으로 다루세요. 포털 자체 클라이언트도 위 두 형태로 읽히지 않는 프레임은 버리고 소켓은 그대로 둡니다. 새 프레임 종류가 추가되어도 옛 클라이언트가 깨지지 않는 것이 이 규약 덕분입니다.

### 종료 코드

서버가 보내는 종료 코드 전부와 그 뜻입니다. 출처는 이 엔드포인트가 연결을 닫는 유일한 파일인 `apps/backend/api/v1/ws.py`입니다.

| 코드 | 사유 | 원인 |
|---|---|---|
| 1001 | `newer_connection` | 사용자별 연결 수 상한(`WEBSOCKET_MAX_CONNECTIONS_PER_USER`, 기본 8)을 넘어 가장 오래된 소켓이 밀려났습니다. 이 수는 모든 백엔드 프로세스가 공유하는 Redis 기반 레지스트리로 세므로, 워커나 파드 수와 무관하게 정확합니다. W4 이전에는 프로세스마다 따로 셌고 그래서 소켓이 어느 워커에 붙느냐에 따라 결과가 갈렸는데, 그 성질은 사라졌습니다. 스캔 화면 하나가 연결 두 개를 쓰므로, 탭 둘이 만드는 연결 네 개가 상한을 넘기면 여전히 먼저 연 탭이 밀려날 수 있습니다. 다만 이제는 그 여부가 운이 아니라 상한 값 하나로 결정됩니다. |
| 1008 | `auth_timeout` | `WEBSOCKET_AUTH_TIMEOUT_SECONDS` 안에 첫 프레임이 오지 않았습니다. |
| 1008 | `auth_invalid` | 토큰을 해독하지 못했거나, access 토큰이 아니거나, subject가 사용자 아이디가 아닙니다. |
| 1008 | `auth_inactive` | 계정이 비활성이거나 없습니다. 또는 계정의 세션을 종료하기 전에 발급한 토큰입니다. |
| 1008 | `session_ended` | 연결이 열려 있는 동안 로그인이 종료되었습니다. 계정을 비활성화했거나, 모든 세션을 로그아웃했거나, 비밀번호가 바뀌었거나, 관리자가 2단계 인증을 해제한 경우입니다. 서버는 메시지가 계속 오가는 중에도 30초마다 확인합니다. access 토큰이 만료되기만 한 경우에는 연결을 닫지 않습니다. |
| 1008 | `origin_rejected` | `Origin` 헤더가 `CORS_ALLOWED_ORIGINS`에 없습니다. 아래 단서를 보세요. 클라이언트는 이 코드를 보지 못합니다. |
| 1011 | `internal` | 이벤트 전달 루프에서 오류가 났습니다. 클라이언트가 ping에 응답하지 않으면 ASGI 서버도 사유 `keepalive ping timeout`으로 같은 코드를 보내므로, 이 코드는 발신자가 둘입니다. |
| 4400 | `bad_message` | 첫 프레임이 올바른 `auth` 메시지가 아닙니다. |
| 4403 | `forbidden` | 호출자가 그 스캔을 가진 팀에 속해 있지 않습니다. 연결할 때와 그 뒤 30초마다 확인하므로, 팀에서 빠진 사람의 열린 연결도 닫습니다. |
| 4404 | `scan_not_found` | URL의 아이디가 UUID가 아니거나, 그런 스캔이 없습니다. 둘 다 같은 코드로 닫힙니다. 연결이 열려 있는 동안 스캔을 삭제하면 30초 안에 닫습니다. |
| 4429 | `capacity_at_limit` | 전역 연결 상한(`WEBSOCKET_MAX_CONNECTIONS_GLOBAL`, 기본 500)에 닿았습니다. 새 연결을 그대로 거부할 뿐, 이 사용자든 다른 사용자든 기존 연결을 밀어내 자리를 만들지 않습니다. 일부러 1008을 쓰지 않았습니다. 클라이언트는 1008을 세션 만료로 보고 갱신하지 못하면 로그아웃시키는데, 용량 거부에는 맞지 않기 때문입니다. |

1008을 받은 클라이언트는 세션을 한 번 갱신한 뒤 새 토큰으로 다시 연결할 수 있습니다. 갱신이 거부되면 다시 로그인해야 합니다.

이 표만으로는 알 수 없는 것이 둘 있습니다.

- `origin_rejected`는 1008로 클라이언트에 도달하지 않습니다. 핸드셰이크를 수락하기 전에 보내므로 ASGI 서버가 업그레이드 요청에 대한 HTTP 403으로 바꿉니다. 브라우저는 사유 없는 `1006`으로 보고하며, 네트워크 장애와 구분되지 않습니다.
- `1006`이 표에 없는 이유는 서버가 보내지 않기 때문입니다. 종료 프레임이 오지 않으면 브라우저가 스스로 만들어 냅니다. 연결이 끊겼거나, 기기가 잠들었거나, 프록시가 유휴 시간으로 끊었거나, 위의 origin 거부입니다. 1006에 대한 클라이언트 문구는 서버의 판단이 아니라 실패한 연결을 설명해야 합니다.

이 엔드포인트는 `1000`을 보내지 않습니다. 클라이언트가 1000을 봤다면 스스로 닫은 것입니다.

## OpenAPI 다운로드 {#openapi-schema}

<!-- docs-uat: id=api-overview-openapi-download kind=shell ctx=host tier=manual waiver=downloads-the-published-schema -->
```bash
curl -sS https://bomlens.github.io/bomlens-portal/openapi.json > openapi.json
```

스키마는 시작 시점에 다시 만듭니다. 0.31.1부터 `info.version`은 이미지를 빌드할 때 넣은 버전입니다(`TRUSTEDOSS_VERSION`, 개발용 빌드에서는 `unknown`). 내려받은 파일에는 최신 릴리스 버전이 적혀 있습니다. 클라이언트를 생성한다면(`openapi-generator-cli`, `openapi-typescript`) 릴리스 태그에 핀하세요.

## 레이트 리밋

- 로그인(`/auth/login`) — IP 키 5/분. 429 + `Retry-After: 60`.
- 비밀번호 재설정(`/auth/forgot-password`): IP 키 5/분(`PASSWORD_RESET_RATE_LIMIT`로 변경 가능). 받아들인 모든 요청에 처리하기 전에 같은 `204`로 답하고, 주소별 간격을 `Retry-After`로 알립니다.
- 관리자의 비밀번호 재설정(`/v1/admin/users/{id}/password-reset`), 0.31.1부터: 주소별 간격이 같고, 간격 안이면 `Retry-After`와 함께 `429`로 답합니다. 그 밖에 `409`(비활성 계정, 또는 비밀번호 없이 외부 계정으로 로그인하는 계정)와 `503`(메일 설정 없음, 또는 큐에 연결할 수 없음)이 있습니다. `204`는 발송 작업을 등록했다는 뜻입니다. 어느 경우인지는 `reason` 필드에 있습니다.

통합 클라이언트가 가장 먼저 만나는 한도는 다음과 같습니다. 따로 적지 않은 것은 키나 사용자 단위로 적용되며, "고정값"이라고 적은 줄을 빼면 각 한도는 표의 환경변수에서 읽습니다.

| 한도 | 기본값 | 변수 |
|---|---|---|
| 스캔 시작 | `20/minute` | `SCAN_TRIGGER_RATE_LIMIT` |
| 팀당 동시 스캔(`429`, 유형 `urn:trustedoss:problem:concurrent_scan_limit`) | `10` | `SCAN_CONCURRENCY_CAP_PER_TEAM` |
| 폴링하는 엔드포인트의 읽기, `gate`, `kev_due`, `stale`로 거른 `GET /v1/projects` | `60/minute` | `API_READ_RATE_LIMIT` |
| 검색 | `20/minute` | `SEARCH_RATE_LIMIT` |
| CSV 내보내기 | `5/minute` | `CSV_EXPORT_RATE_LIMIT` |
| Webhook 수신, 출처 IP 단위 | `120/minute` | `WEBHOOK_RATE_LIMIT` |
| 보안 결과 변경 | `30/minute` | `SECURITY_FINDING_MUTATION_RATE_LIMIT` |
| 게이트 판정 | `60/minute` | `GATE_VERDICT_RATE_LIMIT` |
| SARIF 업로드와 배포 기록 보고 | 각각 따로 `60/minute` | 고정값 |

거부된 요청은 `429`와 `Retry-After`로 답합니다.

:::note
`Idempotency-Key` 요청 처리와 `X-RateLimit-*` 응답 헤더는 로드맵 항목이며 현재 릴리스에서는 구현되어 있지 않습니다.
:::

## 스캔 취소

`developer` 이상의 사용자는 자기 팀의 대기 중이거나 실행 중인 스캔을 `POST /v1/scans/{scan_id}/cancel`로 취소합니다. 다른 팀의 스캔은 `404`입니다. 슈퍼 관리자는 `POST /v1/admin/scans/{scan_id}/cancel`로 모든 팀의 스캔을 취소합니다.

## 관측성

아웃바운드 호출에 `X-Request-ID`를 설정하세요. 포털은 응답에 echo하고 그 요청의 모든 라인에 로그합니다. 값은 출력 가능한 ASCII 1~64자여야 하며, 맞지 않으면 새 값으로 바뀝니다. 헤더가 없으면 포털이 UUID를 생성해 반환합니다.

## 버전 관리

경로에 `/v1`을 포함합니다. 1.0.0부터 breaking 변경은 `/v2`로 이동합니다. 그전에는 [`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md)가 밝히듯 마이너 릴리스에서 HTTP API가 바뀔 수 있습니다. `/v1` 안에서:

- 응답에 새 옵셔널 필드 추가는 breaking이 아님.
- 요청에 새 필수 필드 추가는 새 엔드포인트 또는 feature 헤더 뒤에 게이팅.

## 함께 보기

- [SARIF 업로드 API](./sarif-upload-api.md)
- **[API 레퍼런스 (Redoc)](pathname:///reference/api)** — 엔드포인트별 전체 스키마, 문서와 함께 호스팅.
- [아키텍처](./architecture.md)
- [API keys](../admin-guide/api-keys.md)
- [Webhooks](../ci-integration/webhooks.md)
