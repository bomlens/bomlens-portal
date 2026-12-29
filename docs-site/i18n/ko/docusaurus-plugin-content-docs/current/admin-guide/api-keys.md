---
id: api-keys
title: API 키
description: 서비스 계정과 CI 통합을 위한 API 키 발급·scope·회전.
sidebar_label: API 키
---

# API 키
<span id="api-key"></span>


API 키는 CI 러너, Webhook, 스크립트, GitHub Action 같은 비대화형 클라이언트를 위한 자격증명입니다. 사용자의 JWT 세션을 소비하지 않고 머신 간 트래픽을 인증합니다.

:::note 대상 독자
소속 팀의 프로젝트에 대해 프로젝트 범위 Key를 발급하는 `developer`, 여기에 팀 범위 Key가 더해지는 `group_admin`, 조직 범위 Key까지 발급하는 `super_admin`.
:::

## /integrations UI로 관리하기

대부분의 사용자는 [통합 페이지](../user-guide/integrations.md)에서 본인의 Key를 직접 발급·폐기합니다. `/integrations` UI는 다음을 제공합니다.

- 로그인한 사용자가 관리할 권한이 있는 모든 Key 나열.
- **키 생성** 시 1회 노출 모달과 클립보드 복사 버튼, 전체 Key가 단 한 번만 표시된다는 강한 경고.
- 행별 **폐기**와 확인 다이얼로그 — 폐기한 Key는 다음 요청부터 거절됩니다.

![/integrations — admin이 Key를 발급·폐기하는 API keys 섹션](/img/screenshots/user-integrations-keys.png)

생성 다이얼로그는 모든 역할이 동일한 화면을 사용합니다. scope 드롭다운에는 로그인한 사용자가 발급할 수 있는 scope만 나열되므로 developer에게는 `project` 하나만, 슈퍼 관리자에게는 셋 모두 보입니다.

![/integrations — Label과 scope 입력이 있는 API key 생성 다이얼로그](/img/screenshots/user-integrations-key-create.png)

이 페이지는 **서버 측 동작** — Key 형태, 해싱, scope 동작, 감사 로그, 회전 전략을 다룹니다. CI에 Key를 연결하기만 하면 되는 사용자는 [통합 사용자 가이드](../user-guide/integrations.md)에서 멈춰도 됩니다.

## Key 형태

```
tos_<8-char-prefix>_<32-char-secret>
```

예시: `tos_a1b2c3d4_eaff8b91d36c5e0a2f1c4d7e8a9b0c2d`.

- **`tos_`** — 고정 prefix.
- **`<8-char-prefix>`** — 랜덤이며 **공개**. 조회와 표시 라벨에 사용. 감사 로그에 노출.
- **`<32-char-secret>`** — 랜덤이며 비공개. 서버에는 서버 비밀값 `API_KEY_HMAC_SECRET`으로 계산한 HMAC-SHA256 값으로만 저장하고, 전체 Key는 운영자에게 생성 시 한 번만 표시된 뒤 다시 보이지 않습니다.

조회는 prefix 전반에서 상수 시간이며, 해시 비교도 타이밍 공격을 막기 위해 상수 시간입니다. `API_KEY_HMAC_SECRET`을 바꾸면 기존 Key가 모두 무효가 되므로 `SECRET_KEY`처럼 다루세요([환경 변수](../reference/env-variables.md) 참고).

## 서비스 계정 {#service-accounts}

서비스 계정은 키를 소유하는 사람이 아닌 신원입니다. 만든 사람이 떠나도 파이프라인이 계속 동작합니다. 그 팀의 직접 팀 관리자(또는 슈퍼 관리자)가 만들고 키를 발급합니다. 절차는 [연동: 서비스 계정](../user-guide/integrations.md#service-accounts)을 보세요.

## Scope 모델 {#scope-model}

각 Key는 권한 경계를 결정하는 단일 **리소스 scope**를 가집니다.

- **`org`**: 조직 전체에서 동작하며, 발급한 사용자의 권한이 닿는 곳이면 어디든 사용할 수 있습니다.
- **`team`** — 특정 팀을 대신해 행위. 권한 상속이 켜져 있으면(기본값, [중첩 그룹](./users-and-teams.md#nested-groups) 참고) 그 팀 아래 중첩된 모든 하위 그룹까지 도달하며, 도달 범위는 직접 소속됐을 때와 같습니다. 이 범위 밖의 호출은 거절합니다.
- **`project`**: 특정 프로젝트에 묶입니다. 그 프로젝트 밖의 호출은 거절합니다.

스캔 실행, SBOM 업로드, 스캔 조회는 `403`으로 거절합니다. [키를 받는 나머지 엔드포인트](../reference/api-overview.md#api-key-endpoints)는 없는 프로젝트와 똑같이 `404`로 답합니다.

각 scope 발급 권한:

| Scope    | 발급 가능 주체            |
|----------|---------------------------|
| `org`    | 슈퍼 관리자만            |
| `team`   | 슈퍼 관리자, 팀 관리자   |
| `project`| 슈퍼 관리자, 팀 관리자, developer (소속 팀의 프로젝트 한정) |

Key는 요청 시점에 발급한 사용자의 역할을 상속하되, 자신의 **권한 범위**(아래)로 그 역할을 좁힙니다.

슈퍼 관리자가 발급한 `team`, `project` Key에는 슈퍼 관리자 권한이 없습니다. 자기 범위(그 팀과 하위 그룹, 또는 그 프로젝트) 안에서 읽기·쓰기 Key는 팀 관리자로, 읽기 전용 Key는 viewer로 동작하며, 슈퍼 관리자가 그 팀의 구성원인지는 상관없습니다. 범위 밖에서는 아무것도 할 수 없습니다. 여러 팀에 걸친 파이프라인에는 팀이나 프로젝트마다 Key를 발급하거나 `org` Key를 쓰세요.

발급자의 권한은 요청 시점을 기준으로 판단합니다. 발급자가 나중에 슈퍼 관리자가 되면, 그 전에 발급한 `team`, `project` Key도 자기 범위 안에서 팀 관리자(읽기 전용 Key는 viewer)로 동작합니다.

[배포 기록](../reference/deployment-records-api.md)은 서비스를 지정해 보고하며, Key는 그 팀의 구성원이 볼 수 있는 서비스만 봅니다. 상위 그룹이 소유한 서비스에는 그 그룹의 `team` Key나 `org` Key를 쓰세요. 하위 그룹이나 그 프로젝트의 Key로 보고하면 **404**를 받습니다.

이번 릴리스에는 이보다 더 세분화된 "effective role"이나 개별 동작 단위 허용 목록은 없습니다. 권한 검사는 JWT로 인증된 요청과 동일한 RBAC 코드 경로를 따릅니다.

### 권한 범위

각 Key는 읽기 전용(기본값)이거나 읽기·쓰기 중 하나입니다. 읽기 전용 Key는 스캔 실행을 포함해 무언가를 바꾸는 모든 요청을 거부당하므로, 결과를 조회하기만 하는 파이프라인은 이 값으로 충분하지만 스캔을 실행하는 파이프라인은 그럴 수 없습니다. 권한 범위는 생애 주기 동안 좁아지는 방향으로만 바뀝니다. 읽기·쓰기 Key를 읽기 전용으로 낮출 수는 있어도 그 반대는 안 되므로, 넓혀야 한다면 새 Key를 발급하세요. 호출자가 실제로 쓰기를 해야 할 때만 읽기·쓰기를 고르세요. 대부분의 CI 스캔 트리거는 필요하지만, 이전 스캔의 게이트 결과만 읽는 파이프라인은 필요하지 않습니다.

Key는 선택적 만료(TTL)를 지원합니다. 발급 시 `expires_in_days`(1-1825)를 지정하면 그만큼의 일수가 지난 뒤 인증이 거부되므로, 유출된 CI 키(파이프라인 로그, 포크 PR 러너)가 수동 폐기 없이 스스로 만료됩니다. 생략하면 만료 없는 Key(기존 기본값)가 됩니다. CI 키는 TTL을 설정하고 회전하는 것을 권장합니다. 위 읽기 전용/읽기·쓰기 구분보다 더 세분화된 `allowed_actions` taxonomy(`scan:trigger`, `scan:read`, `report:download` 등)는 여전히 로드맵입니다.

`<your-host>`를 포털의 주소로 바꾸십시오. `ACCESS_TOKEN`과 예시의 ID(`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`)는 [토큰과 ID 얻기](../reference/api-overview.md#get-a-token-and-ids)에서 얻습니다.

<!-- docs-uat: id=apikeys-create-ttl kind=shell ctx=host tier=manual waiver=example-host-and-jwt-placeholder -->
```bash
curl -sS -X POST "https://<your-host>/v1/api-keys" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" -H "Content-Type: application/json" \
  -d '{"name": "ci-key", "scope": "project", "project_id": "<uuid>", "permission_breadth": "read_write", "expires_in_days": 90}'
```

## Key 발급

### 통합 페이지에서

1. **/integrations**(로그인한 모든 사용자가 쓸 수 있는 최상위 사이드바 항목)을 엽니다.
2. **API 키** 섹션으로 스크롤합니다.
3. **API 키 생성** 클릭. 이 버튼이 없는 경우는 어느 팀에도 속하지 않아 발급 가능한 scope가 하나도 없을 때뿐입니다.
4. 채우기:
   - **이름**(예: `github-action-checkout-service`)
   - **범위** — `project`(기본). 팀 관리자라면 `team`도 함께 표시됩니다
   - **프로젝트**: scope가 `project`일 때 필수이며 목록에서 이름으로 고릅니다(입력하면 검색). scope가 `team`이면 **팀**
   - **이 키가 할 수 있는 일** — 읽기 전용(기본값, 권장) 또는 읽기·쓰기. 스캔을 실행할 Key라면 읽기·쓰기를 고릅니다
   - **만료 기간** — **만료 없음** 또는 30 / 90 / 180 / 365일 프리셋. `expires_in_days`로 전송됩니다
5. **키 생성**.

전체 Key는 모달에서 **단 한 번** 표시됩니다. 복사해 CI 시크릿 저장소(GitHub secrets, GitLab CI variables, Jenkins credentials)에 보관하세요. 모달을 닫으면 UI에서는 prefix만 보이고 전체 Key는 복구 불가입니다.

### Super-admin으로

같은 **/integrations** 흐름이지만, 팀 경계를 넘는 Key는 scope를 `org`로 설정할 수 있습니다(드묾 — 대부분의 CI 통합은 `team` 또는 `project` scope에 머물러야 함).

## API 키 사용
<span id="api-key-사용"></span>


`Authorization` 헤더에 Bearer 토큰으로 Key를 전달합니다. [API 키를 받는
주소](../reference/api-overview.md#api-key-endpoints)에서만 받고, 나머지는
`401`이며 사용자의 액세스 토큰이 필요합니다.

<!-- docs-uat: id=apikeys-use-curl kind=shell ctx=host tier=nightly waiver=example-host-and-placeholder-bearer-token -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -sS \
  https://<your-host>/v1/projects/<project-id>/gate-result
```

추적하려면 Key의 마지막 사용 시각을 확인하세요.

## 회전

### 회전 사유

- **침해** — Key가 공개 레포에 커밋되었거나 CI 러너가 침해됨. **즉시 폐기.**
- **인사 변경** — Key를 발급한 team admin이 떠나는 경우. 새 Key 발급 후 CI 시크릿 교체, 옛 Key 폐기.
- **정책** — 분기별 회전을 심층 방어 조치로 진행.

### 무중단 회전 방법

1. 같은 scope로 **새 Key 발급**.
2. CI 시크릿을 **새 Key로 갱신**.
3. 한 번의 CI 사이클을 **기다려** 새 Key 동작 확인.
4. 옛 Key를 **폐기**.

폐기 후 다음 요청부터 옛 Key가 거절됩니다. 결과를 캐시하지 않습니다.

## 폐기

1. **/integrations → API keys** → Key 행 → **폐기**.
2. 확인.

폐기는 즉시이며 되돌릴 수 없습니다. Key를 되살리려면 새로 발급하세요.

## Key 목록 {#listing-keys}

UI는 라벨, prefix, scope(`org` / `team` / `project`), 권한 범위(읽기 전용 / 읽기·쓰기), 발급자, 생성 시각, 마지막 사용 시각, 만료(`expires_at`, 만료 없으면 null), 폐기 상태를 표시합니다. 기존 Key의 secret을 복구할 방법은 없습니다. 의도된 설계입니다. 마지막 사용 IP 컬럼과 위에서 말한 더 세분화된 `allowed_actions` taxonomy는 로드맵입니다.

마지막 사용 시각은 `API_KEY_LAST_USED_AT_UPDATE_INTERVAL_SECONDS`(기본 15분) 단위로 반올림됩니다. 인증할 때마다 정확한 순간을 기록하지 않습니다 — "그 구간 안에서 사용됨"을 뜻하지, "바로 이 초에 사용됨"을 뜻하지 않습니다. 하나의 CI 실행이 20분 동안 같은 Key로 수십 번 폴링해도 시각 갱신은 한두 번만 일어납니다. 이 정도 해상도면 "이 Key가 아직 쓰이고 있는가"라는, 이 컬럼이 실제로 답하는 질문에는 충분합니다. 요청 단위 감사 기록이 필요하면 구조화된 백엔드 로그(`api_key.auth_failed`, 그리고 그 Key의 요청이 남기는 도메인 감사 행)를 참고하세요.

## 오래 쓰지 않은 Key 찾기 {#unused-keys}

<!-- docs-uat: id=apikeys-unused-api kind=api auth=admin url=/v1/api-keys?unused_days=90 expect=status:200 tier=nightly -->
**/integrations**의 **최근 사용** 필터는 30일, 90일, 180일 이상 사용하지 않은 Key를 보여줍니다. API에서는 `GET /v1/api-keys?unused_days=90`이며 `unused_days`는 1에서 3650까지 받습니다.

마지막 사용이 기준보다 오래된 Key와, 한 번도 사용하지 않았고 발급한 지 기준보다 오래된 Key가 나옵니다. 폐기되거나 만료된 Key는 더 쓸 수 없으므로 빠지며, `include_revoked=true`를 함께 보내도 마찬가지입니다. 발급자가 비활성화된 Key도 동작하지 않지만 목록에는 나옵니다. 이 Key로 온 요청은 거절되면서도 마지막 사용 시각을 갱신하므로, 그 뒤에는 목록에서 빠집니다. 볼 수 있는 Key의 범위는 필터가 없을 때와 같습니다. 마지막 사용 시각은 위에서 설명한 대로 일정 간격으로 기록되는데, 일 단위 판정에는 영향이 없습니다.

고른 기간보다 드물게 쓰는 Key도 나옵니다. 폐기하기 전에 **발급자**에게 확인하세요. 자동으로 폐기되는 Key는 없습니다.

## 감사 로그

Key 라이프사이클 이벤트가 로그됩니다.

- `target_table=api_keys&action=create` — Key 행이 insert될 때 ORM 리스너가 발신(actor, target prefix, scope).
- `api_key.revoked` — 명시적 폐기 시 API 키 서비스가 발신하는 **structlog 이벤트 전용**(actor, target prefix). v0.10.0 에서는 `audit_logs` 행을 **생성하지 않습니다**. 단, ORM 리스너가 `revoked_at` 변경에 대한 `api_keys.update` 행을 여전히 기록하므로 폐기 자체는 감사 테이블에 캡처됩니다 — 다만 structlog 이벤트 이름이 아닌 `target_table=api_keys&action=update`로 기록됩니다.

현재 릴리스에서는 API 키 인증의 요청별 감사 행이 발행되지 않습니다(`api_key.use` 이벤트는 로드맵). API 키 요청으로 생성되는 감사 행은 도메인 액션(예: `target_table=scans&action=create`)을 그대로 기록하며, Key의 prefix는 요청에 대한 구조화된 로그에 캡처되지만 감사 행의 `actor_user_id`는 발급한 사용자입니다(Key 자체가 아님).

## Webhook 시크릿 vs API 키
<span id="webhook-시크릿-vs-api-key"></span>


이 둘은 호환되지 않습니다. 포털은 다음을 구분합니다.

- **API 키** — CI 클라이언트에서 포털 API로 향하는 아웃바운드.
- **Webhook 시크릿** — Webhook의 인바운드 HMAC 서명 검증에 사용(GitHub `X-Hub-Signature-256`, GitLab `X-Gitlab-Token`).

Webhook 흐름은 [Webhooks](../ci-integration/webhooks.md) 참고.

## 정상 동작 확인

Key 발급 후:

<!-- docs-uat: id=apikeys-verify-curl kind=manual tier=manual -->
1. `printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" | curl -q -K - -sS .../v1/projects/<project-id>/gate-result`가 200과 게이트 결과를 반환.
<!-- docs-uat: id=apikeys-verify-audit-row kind=manual tier=manual -->
2. 감사 로그가 prefix와 함께 `target_table=api_keys&action=create` 행을 기록합니다. `/admin/audit`에서 필터로 찾거나([감사 로그 → 필터](./audit-log.md#filters) 참고) SQL로 확인합니다.

   ```sql
   SELECT * FROM audit_logs
    WHERE target_table = 'api_keys'
      AND action = 'create'
      AND created_at > now() - interval '1 hour'
    ORDER BY created_at DESC;
   ```

<!-- docs-uat: id=apikeys-verify-ci-build kind=manual tier=manual -->
3. Key를 소비하는 CI 빌드가 첫 실행에 성공.

## 트러블슈팅

### 방금 만든 Key로 401

가장 흔한 두 가지 원인:

- Key 값이 잘못됨. Bearer 값 앞뒤 공백은 인증 전에 제거되므로 우발적인 앞뒤 공백은 허용됩니다 — 다만 Key *내부*의 공백은 인증을 깨뜨립니다. 원본 모달에서 다시 붙여넣으십시오. Key는 정확히 `tos_` + 8 + `_` + 32자입니다.
- 포털은 두 실패 모드를 구분합니다:
  - **401** = 자격증명 문제(헤더 없음, 잘못된 Bearer 형식, 알 수 없는
    prefix, 서명 불일치, 폐기됨, 만료됨)와 API 키를 받지 않는 주소를 호출한 경우.
  - **403** = 자격증명은 유효하지만 Key가 읽기 전용이거나, scope가 그
    리소스를 포함하지 않거나, 발급자의 역할이 낮습니다. 일부
    엔드포인트는 scope 밖의 리소스에 **404**로 답합니다.

### "Key prefix exists but secret does not match"

누군가 secret을 brute-force 시도했거나 잘못된 형식의 Key가 전송됐습니다. 포털은 모든 미스를 `api_key.auth_failed` 이벤트(secret이 아니라 Key `key_prefix` 포함)로 구조화된 백엔드 로그에 기록합니다. brute-force 감지(단일 Key가 분당 N회 미스를 넘으면 Slack 알림)는 로드맵입니다 — 그때까지는 백엔드 로그에서 반복되는 `api_key.auth_failed` 라인을 주기적으로 grep하세요:

<!-- docs-uat: id=apikeys-secret-mismatch-grep kind=shell ctx=host tier=nightly waiver=production-compose-log-grep-diagnostic -->
```bash
docker-compose -f docker-compose.yml logs --tail=2000 backend \
  | grep api_key.auth_failed | sort | uniq -c | sort -rn | head
```

단일 prefix가 반복되면 즉시 폐기 후 회전.

### 로컬에선 동작하는데 CI에선 안 됨

확인 사항:

- CI 시크릿이 적절한 환경 / 브랜치에 설정되어 있는지.
- 러너의 아웃바운드 IP가 포털 방화벽에 차단되지 않았는지(일부 설치는 사무실 IP만 화이트리스트).
- CI 트래픽이 통과하는 reverse proxy에서 `Authorization` 헤더가 보존되는지.

## Roadmap

다음 기능들은 초기 문서에서 언급되지만 현재 릴리스에서는 **출시되지 않았습니다**.

- 키별 역할 오버라이드(`effective_role`)와 세분화된 `allowed_actions` taxonomy(`scan:trigger`, `scan:read`, `report:download`, `webhook:receive`, `*`). 현재 역할은 [scope 모델](#scope-model)에서 설명한 대로 발급자를 따릅니다.
- **API 키 생성** 폼의 자유 입력 만료 값. 폼은 Never와 30 / 90 / 180 / 365일 프리셋을 제공하므로, API가 허용하는 1~1825일 가운데 그 밖의 값은 `expires_in_days`로 직접 발급해야 합니다.
- `actor_kind = api_key`인 요청별 `api_key.use` 감사 이벤트. 현재 Key 라이프사이클(ORM 리스너의 insert와 명시적 `api_key.revoked` 액션)은 감사되지만 요청별 사용은 구조화된 로그에만 캡처됨.
- 목록의 `last_used_ip` 컬럼.
- brute-force secret-mismatch 알림(단일 Key가 60초 내 5회 미스 시 Slack 알림).

## 함께 보기

- [GitHub Actions](../ci-integration/github-actions.md)
- [GitLab CI](../ci-integration/gitlab-ci.md)
- [Webhooks](../ci-integration/webhooks.md)
- [감사 로그](./audit-log.md)
- [하드닝](./hardening.md) - API 키 발급이 더 넓은 프로덕션 체크리스트의 어디에 들어가는지.
