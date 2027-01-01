---
id: webhooks
title: 웹훅
description: GitHub과 GitLab Webhook을 구성해 push와 PR/MR 이벤트로 BomLens Portal 스캔을 트리거합니다 — HMAC 서명 검증 포함.
sidebar_label: 웹훅
---

# 웹훅

Webhook은 Git 호스트가 포털로 이벤트를 푸시하게 합니다 — 보통 `push`와 `pull_request`(GitHub) / `merge_request`(GitLab) — 그리고 포털이 자동으로 스캔을 시작합니다. CI에서 스캔을 돌리는 방식의 대안이며, 많은 팀이 둘 다 사용합니다.

:::note 대상 독자
프로젝트별 Webhook을 구성하는 팀 관리자와 Git 호스트 측을 연결하는 엔지니어. Git 호스트가 포털의 Webhook 주소에 닿을 수 있어야 하며, 이는 설치 방식에 따라 공개 주소일 수도 있고 Git 호스트가 같은 네트워크 안에 있을 때는 내부 주소일 수도 있습니다.
:::

## 엔드포인트

`<your-host>`를 포털의 주소로 바꾸십시오.

| 출처 | URL | 인증 |
|---|---|---|
| GitHub | `POST https://<your-host>/v1/webhooks/github` | `X-Hub-Signature-256`의 HMAC-SHA256 서명. |
| GitLab | `POST https://<your-host>/v1/webhooks/gitlab` | `X-Gitlab-Token`의 토큰. |

두 엔드포인트 모두 공개(JWT 없음)이지만 프로젝트의 webhook secret을 요구합니다. 시크릿은 프로젝트별이며 Webhook 활성화 시 생성됩니다.

### Webhook 시크릿 발급

포털에 요청해서 받습니다. 시크릿은 암호화해서 저장하므로 SQL로 직접 쓸 수 없고,
발급 경로는 이것 하나입니다. 운영 설치에서는 `GITHUB_APP_ENCRYPTION_KEY`를 설정하기 전까지 저장을 거부합니다.

<!-- docs-uat: id=webhooks-secret-issue kind=manual tier=manual -->
```http
POST /v1/projects/{project_id}/webhook-secret
Authorization: Bearer <token>
Content-Type: application/json

{"provider": "github"}
```

`provider`는 `github` 또는 `gitlab`이고 필수입니다. 게이트웨이는 프로젝트를 git URL,
시크릿, provider 셋으로 찾습니다. 한 provider의 시크릿을 다른 쪽에 재사용하지 못하게
하려는 것입니다. 이 요청에는 둘 중 하나만 설정되는 형태가 없습니다.

응답이 시크릿을 한 번 담아 줍니다.

```json
{
  "project_id": "...",
  "provider": "github",
  "issued_at": "2026-09-05T09:00:00Z",
  "replaced_existing": false,
  "secret": "..."
}
```

이 자리에서 받아 두세요. 암호문으로 저장되고 다시 돌려주는 엔드포인트는 없습니다.
`GET /v1/projects/{project_id}/webhook`은 설정 여부와 provider 만 알려 주고 값은
알려 주지 않습니다. 잃어버리면 새로 발급하는 수밖에 없습니다.

GitHub/GitLab → Settings → Webhooks → "Secret"에 붙여 넣습니다.

이미 시크릿이 있는 프로젝트에 다시 호출하면 교체됩니다. 그때는 `replaced_existing`이
`true`로 옵니다. 이전 값은 즉시 거부되므로 새 값이 SCM에 들어갈 때까지 전송이
실패합니다. 이것이 교체 경로이고 따로 있지 않습니다.

프로젝트를 소유한 팀의 팀 관리자 권한이 필요합니다.

#### 한 저장소를 등록한 프로젝트가 여럿일 때 {#shared-repository}

같은 팀이나 서로 다른 팀의 프로젝트가 같은 저장소를 등록할 수 있습니다. 시크릿은
프로젝트마다 따로이고, 전송은 서명에 쓰인 시크릿의 프로젝트가 받습니다. 그래서 한
프로젝트의 시크릿으로는 다른 프로젝트의 스캔이 시작되지 않습니다. 저장소를 여러
프로젝트에서 스캔하려면 Git 호스트에 프로젝트마다 Webhook을 하나씩 추가하고 각
프로젝트의 시크릿을 넣으세요.

GitHub은 이벤트가 겹치는 Webhook마다
[설정(config)이 서로 달라야 한다](https://docs.github.com/en/rest/repos/webhooks#create-a-repository-webhook)고
안내하며, 시크릿만 달라도 되는지는 밝히지 않습니다. Webhook마다 **Payload URL**에
서로 다른 쿼리 문자열을 붙여 구분하세요. 예를 들면
`/v1/webhooks/github?project=web`과 `/v1/webhooks/github?project=api`입니다. 이 값은
구분용 이름일 뿐입니다. 포털은 두 엔드포인트 모두에서 이 값을 무시하고 시크릿으로
프로젝트를 고릅니다. 여기에 시크릿을 넣지 마세요.

## 셋업 — GitHub

### 1. 포털에서 Webhook 활성화

위에서 설명한 대로 `POST /v1/projects/{project_id}/webhook-secret`으로 시크릿을 발급합니다. 프로젝트 설정 탭에는 아직 Webhook 컨트롤이 없으므로 이 호출이 활성화 방법이며, Webhook URL은 **통합** 화면의 **웹훅 URL** 영역에 표시됩니다.

### 2. GitHub에서 구성

1. 레포 → **Settings → Webhooks → Add webhook**.
2. **Payload URL** — 전송 URL.
3. **Content type** — `application/json`.
4. **Secret** — 포털에서 복사한 시크릿.
5. **Which events** — 선택
   - **Push** events.
   - **Pull requests** events.
6. **Active** — yes.
7. **Add webhook**.

GitHub은 즉시 `ping` 이벤트를 전송합니다. green ("Last delivery was successful") 표시를 확인하세요 — 그렇지 않다면 [트러블슈팅](#트러블슈팅) 참고.

### 3. 검증

커밋을 푸시합니다. 포털의 **스캔** 화면에 ~30초 안에 그 프로젝트의 새 스캔이 표시되어야 합니다.

## 셋업 — GitLab

### 1. 포털에서 Webhook 활성화

위에서 설명한 대로 `POST /v1/projects/{project_id}/webhook-secret`으로 시크릿을 발급합니다. 프로젝트 설정 탭에는 아직 Webhook 컨트롤이 없으므로 이 호출이 활성화 방법이며, Webhook URL은 **통합** 화면의 **웹훅 URL** 영역에 표시됩니다.

### 2. GitLab에서 구성

1. 프로젝트 → **Settings → Webhooks → Add new webhook**.
2. **URL** — 전송 URL.
3. **Secret token** — 포털에서 복사한 토큰.
4. **Trigger** — 체크
   - Push events
   - Merge request events
5. **SSL verification** — enabled.
6. **Add webhook**.

**Test → Push event** 버튼으로 연결을 검증합니다. 포털은 전송을 기록하고 결과를 담은 JSON 본문과 함께 200으로 응답합니다.

### 3. 검증

커밋을 푸시. 포털 스캔 큐가 ~30초 내 픽업합니다.

## 서명 검증

### GitHub — HMAC-SHA256

GitHub은 다음을 계산:

```
X-Hub-Signature-256: sha256=<hex(hmac_sha256(secret, body))>
```

포털은 raw body에 대해 동일 HMAC을 재계산해 상수 시간 비교합니다. 불일치 시 401을 반환합니다. 이 전송은 기록에 남지 않고 백엔드 로그에만 남습니다.

### GitLab — token equality

GitLab은 토큰을 그대로 보냅니다:

```
X-Gitlab-Token: <token>
```

포털은 프로젝트의 저장된 토큰과 상수 시간 비교합니다. 불일치 시 401.

GitLab은 기본으로 HMAC을 지원하지 않습니다. 보안 정책상 HMAC이 필요하면 앞단에 reverse proxy를 두어 추가하고 포털 레이어에서 proxy를 검증하세요.

## 요청 한도

두 수신 엔드포인트는 공개입니다. 서명이 본문 전체를 덮기 때문에 본문을 읽고 저장소를 찾은 뒤에야 호출자가 누구인지 판단할 수 있습니다. 그 앞에 놓인 작업량을 두 가지 한도로 제한합니다.

| 설정 | 기본값 | 거부 코드 |
|---|---|---|
| `WEBHOOK_MAX_BODY_BYTES` | 2 MiB | `413` |
| `WEBHOOK_RATE_LIMIT` | 출발 IP당 `120/minute` | `429` |

실제 전송은 두 한도보다 훨씬 작습니다. GitHub은 푸시 페이로드의 커밋 목록을 잘라 보내고 25 MB를 넘으면 아예 전송하지 않으며, 한 주소에서 분당 120건은 바쁜 조직이 보내는 양보다 많습니다.

`skipped_*` 상태와 달리 이 둘은 오류입니다. 전송이 기록되지 않고 스캔도 일어나지 않습니다. 두 Git 호스트 모두 4xx를 스스로 재시도하지 않으므로, 여기서 거부된 전송은 한도를 올린 뒤 호스트에서 수동으로 재전송해야 합니다. 규모가 큰 설치에서 한도에 걸린다면 이벤트를 잃기보다 `WEBHOOK_RATE_LIMIT`을 올리세요. 서명을 확인하기 전에 알 수 있는 신원은 IP뿐이라 IP를 기준으로 삼았고, Git 호스트는 모든 저장소의 이벤트를 같은 주소 대역에서 보냅니다.

## 멱등성

같은 전송이 포털에 두 번 이상 도착할 수 있습니다. 예를 들어 Git 호스트에서 전송을 다시 보낼 때입니다. 포털은 `delivery_id` 디듀플리케이션으로 반복을 처리합니다.

- GitHub은 `X-GitHub-Delivery`(이벤트별 UUID)를 제공합니다. 같은 이벤트를 재전송하면 UUID도 같습니다.
- GitLab은 `Idempotency-Key`를 제공하며, GitLab이 전송을 재시도하거나 다시 보내도 값이 같습니다. 이 헤더가 없으면 포털은 `X-Gitlab-Webhook-UUID`를 씁니다. 이 값은 GitLab이 요청마다 새로 만들므로 다시 보낸 전송도 새 전송으로 처리됩니다. 둘 다 보내지 않는 구버전에서는 포털이 페이로드에서 대체 식별자를 만들어 쓰는데, 이쪽이 더 성깁니다. [트러블슈팅](#같은-머지-리퀘스트에-두-번째-푸시가-스캔되지-않음)을 보세요.

포털은 unique 인덱스가 걸린 `webhook_deliveries`에 `(provider, project, delivery_id)`를 저장합니다. 중복은 프로젝트마다 따로 확인합니다. GitHub은 한 이벤트를 저장소의 모든 Webhook에 같은 `X-GitHub-Delivery`로 보내기 때문입니다. 그래서 [한 저장소를 등록한 프로젝트가 여럿](#shared-repository)이면 프로젝트마다 한 번씩 스캔합니다. 중복 전송은 두 번째 스캔을 트리거하는 대신 200과 `{"status": "duplicate"}`로 응답합니다. 같은 전송이 다시 도착해도 시스템이 멱등합니다.

## 스캔을 트리거하는 이벤트

| 이벤트 | 동작 |
|---|---|
| GitHub `push` — 모든 브랜치·태그 | 그 ref를 키로 `source` 스캔을 트리거합니다. |
| GitHub `pull_request` — `opened`, `synchronize`, `reopened` | 풀 리퀘스트의 브랜치를 키로 `source` 스캔을 트리거합니다. 포크에서 온 것은 `pr-<번호>`가 키입니다. |
| GitLab `Push Hook` — 모든 브랜치 | 그 ref를 키로 `source` 스캔을 트리거합니다. 태그 푸시는 `Tag Push Hook`으로 오며 스캔하지 않습니다. |
| GitLab `Merge Request Hook` — `open`, `reopen`, `update` | 소스 브랜치를 키로 `source` 스캔을 트리거합니다. 소스 브랜치가 다른 프로젝트에 있으면 `mr-<iid>`가 키입니다. |

다른 이벤트는 수락되지만(200) 스캔을 트리거하지 않습니다. 위 목록 밖의 풀 리퀘스트 action도 마찬가지입니다. `closed`, `labeled`, `assigned` 같은 것들은 의존성 구성을 바꿀 수 없기 때문입니다. 0.31.1부터는 브랜치나 태그를 지우는 푸시도 스캔하지 않습니다. 수락된 전송은 모두 `webhook_deliveries`에 기록되고, 감사 리스너가 이를 `action=create`, `target_table=webhook_deliveries`로 남깁니다.

바쁜 저장소에 적용하기 전에 알아 둘 것이 둘 있습니다.

브랜치 필터가 없습니다. 어느 브랜치나 태그로 푸시해도 스캔이 큐에 들어가므로, 여러 브랜치를 한꺼번에 푸시하면 ref마다 하나씩 쌓입니다. 이 양이 부담되면 Git 호스트 쪽에서 원하는 이벤트만 선택하세요.

스캔은 자신을 트리거한 ref를 체크아웃합니다. 푸시된 브랜치이거나 풀 리퀘스트의 브랜치입니다. 그래서 의존성을 추가한 풀 리퀘스트는 그 이벤트가 만든 스캔에 그대로 보입니다.

워커가 처리할 시점에 그 ref가 사라졌다면(스캔이 큐에서 대기하는 동안 풀 리퀘스트가 머지되거나 force-push된 경우) 스캔은 원격의 기본 브랜치로 넘어가고, 원하던 ref와 fetch 실패 사유를 `metadata.ref_fallback`에 기록합니다. 이렇게 넘어간 스캔의 판정은 요청한 것과 다른 코드를 설명하므로, 그 스캔을 풀 리퀘스트에 대한 판단으로 읽기 전에 이 필드를 확인하세요.

BomLens 엔진에 [Maven·Gradle 로그인 정보](../admin-guide/scan-engine.md#engine-registry-files-refs)를 설정했다면, 포크에서 온 풀 리퀘스트나 머지 리퀘스트는 로그인 정보 없이 스캔합니다. 기본 브랜치로 넘어간 스캔도 마찬가지입니다. 이런 스캔에는 의존성이 불완전할 수 있다고 표시됩니다.

[커밋 고정 스캔](../reference/commit-pinned-scans.md#webhooks)을 켜면 스캔은 대신 이벤트가 가리키는 커밋을 고정합니다. 풀 리퀘스트에서는 헤드 커밋(`pull_request.head.sha`)이므로, 커밋을 고정한 풀 리퀘스트 스캔은 요청의 헤드 커밋을 다루며 대상 브랜치에 머지한 결과를 다루지 않습니다. 고정 스캔은 기본 브랜치로 넘어가지 않고, 같은 ref의 다른 커밋을 스캔하는 동안 들어온 push는 더 새 커밋의 [후속 스캔](../reference/commit-pinned-scans.md#followup)을 남깁니다.

## 응답 status가 뜻하는 것

| `status` | 뜻 |
|---|---|
| `enqueued` | 스캔이 만들어졌습니다. `scan_id`가 그 스캔입니다. |
| `duplicate` | 이 프로젝트에 이미 기록된 전송 id입니다. 같은 전송이 다시 온 것(예: Git 호스트에서 다시 보낸 경우)이며, 아무것도 하지 않은 것이 맞습니다. |
| `ignored` | 스캔 대상 이벤트가 아닙니다. 목록 밖의 종류이거나, 의존성을 바꿀 수 없는 풀 리퀘스트 action이거나, (0.31.1부터) 브랜치나 태그를 지운 푸시입니다. |
| `skipped_active_scan` | 새 전송이고 스캔 대상이었지만, 그 ref에 이미 대기 중이거나 실행 중인 스캔이 있어 두 번째를 만들지 않았습니다. |
| `skipped_team_at_capacity` | 소유 팀이 동시 스캔 상한(`SCAN_CONCURRENCY_CAP_PER_TEAM`)에 도달했습니다. |
| `skipped_disk_full` | 작업 볼륨이 `DISK_HARD_LIMIT_PCT`를 넘었습니다. 운영자 조치가 필요합니다. |

전송에 기록되는 결과에는 응답에 나오지 않는 값이 세 가지 더 있습니다.

| 기록된 결과 | 뜻 |
|---|---|
| `capacity_retry_exhausted` | 팀 한도나 디스크 때문에 막힌 상태가 계속되어 자동 재시도가 끝났습니다. 다시 보내면 다시 처리합니다. |
| `skipped_project_archived` | 자동 재시도를 기다리는 동안 프로젝트가 보관되어 스캔을 시작하지 않았습니다. 프로젝트가 보관된 동안에는 다시 보내도 `401`로 거절됩니다. |
| (비어 있음) | 결과가 기록되지 않았습니다. 아직 처리 중이거나, 처리 또는 기록에 실패했거나, 결과를 기록하기 전에 만들어진 행입니다. |

`skipped_`로 시작하는 값은 모두 어떤 커밋이 스캔되지 않았다는 뜻이므로 눈여겨보세요.

`skipped_active_scan`은 흔한 쪽입니다. 포털은 `(project, ref)` 하나당 진행 중인 스캔을 하나만 허용하는데, 이미 돌고 있던 스캔은 더 이전 커밋에서 시작된 것이기 때문입니다. 활발한 브랜치라면 다음 전송이 정상적으로 스캔하므로 저절로 따라잡히지만, 오래 걸리는 스캔의 끝자락에 도착한 푸시는 그 자체로는 스캔되지 않습니다. 이 전송은 다시 보내도 `duplicate`로 응답할 뿐 달라지지 않습니다(GitHub와 GitLab 17.4 이상은 전송 ID를 유지합니다). [진행 중인 스캔 때문에 건너뛴 전송 다시 보내기](#redeliver-skipped-active-scan)를 참고하세요.

나머지 둘은 용량 신호이고, 다른 조치에 앞서 운영자가 먼저 손을 써야 합니다. `skipped_team_at_capacity`는 팀이 이미 `SCAN_CONCURRENCY_CAP_PER_TEAM`만큼 스캔을 돌리고 있다는 뜻이니 상한을 올리거나 실행 중인 스캔이 끝나기를 기다리세요. `skipped_disk_full`은 작업 볼륨이 `DISK_HARD_LIMIT_PCT`를 넘어 공간을 확보하기 전까지 아무것도 스캔되지 않는다는 뜻입니다.

이 둘은 손으로 재전송하지 않아도 됩니다. `WEBHOOK_CAPACITY_RETRY_ENABLED`가 켜져 있으면(기본값) 용량 스킵이 일어나는 그 순간 재시도가 예약되고, 이후로도 간격을 점점 늘려 가며(대략 1분, 2분, 4분 이렇게 늘다가 최대 30분 간격까지) 최대 6회 더 시도합니다. 전체로는 최대 약 1시간이며, 시도가 큐에서 기다리는 시간은 여기에 들어가지 않습니다. 재시도 중 용량이 비는 것을 찾으면 그 자리에서 스캔을 큐에 넣고 전송을 `enqueued`로 기록합니다. 즉, 처음부터 성공한 것과 같은 결과입니다. 모든 시도에서 계속 같은 상황이면 전송은 `capacity_retry_exhausted`로 기록되고, Slack이나 Teams가 설정돼 있다면 어느 전송·어느 프로젝트인지 알려주는 알림이 갑니다.

이 타임라인 어느 시점에서든 Git 호스트에서 재전송하는 방법은 그대로 씁니다. 다음 예약된 시도를 기다리지 않고 바로 반영됩니다. 전송은 사유와 함께 기록되고, 재전송은 그 행을 덮어쓰며 중복으로 읽히지 않습니다. 식별자는 한 번 쓰면 없어지는 번호가 아니라 그 전송의 현재 상태를 가리킵니다. 자체 재전송 도구를 운영 중이라 둘이 겹치는 것을 원하지 않는다면 `WEBHOOK_CAPACITY_RETRY_ENABLED=false`로 끄세요. 어느 쪽이든 수동 재전송에는 영향이 없습니다.

재시도를 기다리는 동안 프로젝트를 보관하면 스캔하지 않습니다. 재시도는 끝나고 전송에는 `skipped_project_archived`가 기록됩니다. 그 프로젝트에서 대기하던 [후속 스캔](../reference/commit-pinned-scans.md#followup)도 버리지만, 해당 전송의 기록은 `skipped_active_scan`으로 남습니다.

이제 중복 검사가 먼저 돕니다. 이미 스캔된 전송을 다시 보내면 용량 상황과 무관하게 `duplicate`로 답하고, 그 전송에 기록된 결과는 계속 `enqueued`로 남습니다. 다시 실행되는 것은 용량 때문에 건너뛴 전송과, 용량 재시도가 스캔 없이 끝난 전송뿐입니다. `ignored`나 `skipped_active_scan`으로 기록된 전송은 `duplicate`로 답합니다.

이들을 오류가 아니라 `200`으로 답하는 것은 의도된 것입니다. 오류 상태를 주면 Git 호스트에서 그 전송이 실패로 표시되고, GitLab은 실패가 이어지는 Webhook을 비활성화하므로 이후 전송도 모두 멈추게 됩니다.

### 보관한 프로젝트 {#archived-projects}

보관한 프로젝트로 오는 전송은 모두 `401`로 거부되고 기록되지 않습니다. 프로젝트를 [복원](../user-guide/projects.md#restore)한 뒤, 아직 스캔이 필요한 전송은 Git 호스트에서 재전송하세요. 보관 중에 거부된 전송과 `skipped_project_archived`로 기록된 전송은 스캔됩니다. `enqueued`나 `skipped_active_scan`으로 기록된 전송에는 `duplicate`로 응답하므로 스캔을 새로 시작하세요.

GitLab은 계속 실패하는 웹훅을 비활성화합니다. 오래 보관했다면 복원한 뒤 GitLab에서 웹훅 상태를 확인하고, 테스트 요청을 보내 다시 활성화하세요.

### 진행 중인 스캔 때문에 건너뛴 전송 다시 보내기 {#redeliver-skipped-active-scan}

[커밋 고정 스캔](../reference/commit-pinned-scans.md#followup)이 켜져 있으면(`COMMIT_PINNED_SCANS_ENABLED`) `skipped_active_scan`으로 응답한 푸시는 후속 스캔을 남기고, ref가 비면 새 커밋을 스캔합니다. 실행 중인 스캔이 이미 같은 커밋을 고정했으면 남기지 않습니다. 설정이 꺼져 있고 그 커밋을 꼭 스캔해야 한다면, 실행 중인 스캔이 끝난 뒤 다시 푸시하세요. 프로젝트의 기본 브랜치라면 포털에서 스캔을 시작해도 됩니다.

17.4 미만 GitLab은 재전송 키를 보내지 않으므로, 다시 보낸 것은 `duplicate` 응답이 아니라 새 전송으로 기록되어 다시 처리됩니다.

## 정상 동작 확인

Webhook 구성 후:

<!-- docs-uat: id=webhooks-ping-delivery kind=manual tier=manual -->
1. Git 호스트의 Webhook 페이지가 **ping / test** 전송 성공을 표시.
<!-- docs-uat: id=webhooks-push-creates-scan kind=manual tier=manual -->
2. 커밋 푸시 시 포털에 30초 내 새 스캔이 생성됨.
<!-- docs-uat: id=webhooks-audit-deliver kind=manual tier=manual -->
3. 감사 로그에 `webhook_deliveries`에 대한 `create`가 전송 id와 이벤트 종류를 담고 남습니다.

## 트러블슈팅

### "Could not deliver: 401 Unauthorized"

서명이 일치하지 않거나, 그 저장소가 이 포털에 설정되어 있지 않습니다. 두 경우 모두 같은 본문의 401로 답하는데, 이는 의도된 것입니다. 그렇지 않으면 인증 없는 호출자가 상태 코드만 보고 이 포털이 어떤 저장소를 보고 있는지 알아낼 수 있습니다. 원인은 이렇습니다.

- 그 저장소에 해당하는 프로젝트가 없거나, 프로젝트에 `webhook_secret`이 설정되지 않았습니다([Webhook 시크릿 발급](#webhook-시크릿-발급) 참고).
- 포털에서 시크릿을 교체했지만 Git 호스트에 갱신하지 않았습니다.
- 포털 앞단의 proxy가 body를 수정합니다(압축, JSON 재직렬화). 서명은 raw 바이트 기준이라 1바이트만 달라져도 무효가 됩니다.

서버 로그에는 이 둘이 구분되어 남습니다. `webhook.unknown_repository`는 매칭에 실패한 URL을, `webhook.github.signature_invalid`는 그 저장소에서 시크릿을 대조한 프로젝트의 수와 앞의 다섯 개 id를 함께 기록합니다. URL 오타인지 오래된 시크릿인지는 백엔드 로그에서 확인하세요.

재동기화: 포털에서 시크릿을 교체하고, 새 값을 Git 호스트에 붙여넣은 뒤 redelivery를 트리거하세요.

### "Could not deliver: 404 Not Found"

보통은 전송 URL 자체가 틀린 경우입니다. `/v1/` 누락, 백엔드 대신 프런트엔드 적중(`/webhooks/github`이 아니라 `/v1/webhooks/github`)이 흔합니다. 포털도 페이로드에 알아볼 수 있는 저장소 URL이 아예 없으면 404로 답하는데, 이 경우는 본문이 잘못됐거나 손으로 만든 요청이라는 뜻입니다. 설정되지 않은 저장소는 404가 아니라 401로 답합니다.

### Webhook은 발사되지만 스캔이 나타나지 않음 {#webhook-fires-but-no-scan-appears}

super admin은 **관리 → 수신 웹훅**(`/admin/webhooks`)에서 전송을 찾을 수 있습니다. 행마다 받은 시각, 제공자, 이벤트, 프로젝트, 결과, 시작한 스캔이 보이고, 행을 열면 전송 ID, 결과의 뜻, 다시 보내면 처리되는지를 알 수 있습니다. 제공자, 결과(기록 없음 포함), 이벤트, 전송 ID, 시각으로 거를 수 있고, 행을 열어 해당 프로젝트만 볼 수도 있습니다. 요청 본문을 저장하지 않으므로 이 화면에서는 다시 보낼 수 없습니다. Git 호스트에서 다시 보내세요.

<!-- docs-uat: id=webhooks-delivery-history kind=manual tier=manual -->
행이 없는 전송은 대개 거절됐거나 도착하지 않은 것입니다. 서명이나 토큰 불일치와 시크릿 없는 프로젝트(401), 헤더 누락이나 JSON이 아닌 본문(400), 저장소 URL 없음(404), 본문 크기 초과(413), 요청 과다(429)가 여기에 해당합니다. 같은 프로젝트에 이미 기록된 ID로 다시 온 전송도 행을 추가하지 않습니다. 거절이 아닌 예외가 두 가지 있습니다. 파이프라인 번호도 재전송 키도 없는 파이프라인 훅은 200으로 응답하고 기록하지 않습니다. 처리 중 오류(500)는 전송을 기록하기 전에 났으면 행이 없고, 기록한 뒤에 났으면 결과가 빈 행이 남습니다. Git 호스트의 전송 기록과 백엔드 로그를 확인하세요. 행은 [보관 기간](../admin-guide/data-retention.md)이 지나면 삭제됩니다.

전송은 수락되었지만 트리거되지 않은 경우입니다. 가능한 이유는 이렇습니다.

- 같은 ref의 스캔이 이미 대기 중이거나 실행 중입니다. 전송은 받아들이되 두 번째 스캔을 만들지 않으며, 응답은 `{"status": "skipped_active_scan"}`입니다.
- 이벤트 종류가 스캔 화이트리스트 밖입니다(GitHub은 `push`와 `pull_request`, GitLab은 `Push Hook`과 `Merge Request Hook`이며 GitLab의 `Tag Push Hook`은 스캔하지 않습니다). `ping`은 수락되고 기록되지만 스캔하지 않습니다.
- 페이로드의 저장소 URL이 어느 프로젝트의 `git_url`과도 맞지 않거나, 그 프로젝트에 Webhook 시크릿이 없습니다. 어느 쪽이든 200이 아니라 401로 답합니다. 위 항목을 참고하세요.
- 팀이 동시 스캔 상한에 도달했거나 작업 볼륨이 가득 찼습니다(`skipped_team_at_capacity` / `skipped_disk_full`). 용량 때문에 건너뛴 전송은 다시 보낼 수 있으므로, 운영자가 상황을 해결한 뒤 재전송하면 정상적으로 스캔됩니다.

### 같은 머지 리퀘스트에 두 번째 푸시가 스캔되지 않음

`X-Gitlab-Webhook-UUID`를 보내지 않는 GitLab 버전에서는 포털이 머지 리퀘스트의 id와 head 커밋 SHA를 합쳐 전송 식별자를 만듭니다. 브랜치가 움직이면 식별자도 함께 바뀝니다. 같은 머지 리퀘스트에 같은 커밋으로 전송이 두 번 오면(새 푸시가 아닌 재알림) 두 번째는 `duplicate`가 되며, 이는 의도된 동작입니다.

### 포털 장애 후 옛 전송이 replay됨

포털이 멈춰 있는 동안 온 이벤트는 자동으로 재생되지 않습니다. GitHub은 실패한 전송을 스스로 다시 보내지 않고, GitLab은 실패가 이어지는 Webhook을 비활성화하므로 장애 중에 한 푸시는 스캔되지 않은 채 남습니다. 포털이 복구된 뒤 Git 호스트의 전송 목록에서 놓친 이벤트를 다시 보내거나(GitHub은 **Settings → Webhooks → Recent Deliveries**) 스캔을 다시 시작하세요. 이미 처리한 이벤트를 다시 보내도 위 멱등성이 중복 스캔을 막아 주며, GitLab에서는 Webhook이 아직 켜져 있는지 확인하세요.

### GitLab에서 HMAC을 원함

GitLab Webhook을 작은 proxy(예: Lua 스니펫이 들어간 nginx, 또는 작은 Cloudflare Worker)를 통해 보내 HMAC 헤더를 추가하세요. 포털 측에서 커스텀 미들웨어로 강제하도록 구성. 기본이 아니며 번들 배포의 범위를 벗어납니다.

## 함께 보기

- [GitHub Actions](./github-actions.md)
- [GitLab CI](./gitlab-ci.md)
- [API keys](../admin-guide/api-keys.md)
- [감사 로그](../admin-guide/audit-log.md)
