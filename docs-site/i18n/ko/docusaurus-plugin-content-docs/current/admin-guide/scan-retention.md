---
id: scan-retention
title: 스캔 보존(retention)
description: 포털이 브랜치·PR별 최신 스캔을 live로 유지하고, 대체된 스냅샷을 유예 기간이 지난 뒤 회수하며, release 라벨 스캔을 영구 보존하는 방식과 스캔을 수동 삭제하는 법.
sidebar_label: 스캔 보존
---

# 스캔 보존(retention)

CI·웹훅 자동화는 push·pull request·merge request 마다 스캔을 트리거합니다. 제한이 없으면 프로젝트당 거의 동일한 스냅샷이 수천 개 쌓입니다. 포털은 이력을 유용하게, 디스크를 유한하게 유지하기 위해 **보존 모델**을 둡니다 — 타겟별 최신 성공 스캔만 *live*로 남고, 더 오래된 스냅샷은 *대체됨*으로 표시되어 유예 기간 후 회수되며, release로 명시한 스캔은 영구 보존됩니다.

:::note 대상 독자
자동 스캔을 수신하는 포털을 운영하는 `super_admin` 및 `group_admin`. `.env` 편집과 `docker-compose up -d`에 익숙해야 합니다. 스캔 단위 라이프사이클(queued → running → succeeded)은 [스캔](../user-guide/scans.md)을 참고하십시오.
:::

## 보존 모델 {#the-retention-model}

모든 스캔은 자신의 프로젝트와 실행 대상 브랜치·PR의 **정규화된 ref**에서 파생된 **보존 타겟**을 가집니다. 동일한 타겟에 더 새로운 성공 스캔이 도착하면 이전 스캔은 **대체됨**으로 표시됩니다. 예외가 하나 있습니다. ref의 오래된 커밋을 고정한 [커밋 고정 스캔](../reference/commit-pinned-scans.md#current-result)은 ref의 현재 코드를 스캔하지 않았으므로 아무것도 대체하지 않습니다. 이런 스캔은 대체되지도 않으므로, 최근 N개 보존과 최대 보관 기간 정리가 ref가 없는 스캔처럼 지웁니다.

```
target = (project_id, normalized_ref)

scan #1 on main  ──► live
scan #2 on main  ──► live, scan #1 대체됨 ──► 유예 기간 뒤 회수
scan #3 on main  ──► live, scan #2 대체됨 ──► 유예 기간 뒤 회수
```

- **Live** — 타겟의 가장 최근 성공 스캔. 항상 조회 가능하며 나이만으로는 회수되지 않습니다.
- **대체됨(superseded)** — 동일 타겟의 더 새로운 성공 스캔으로 대체된, 이전에 live였던 스캔. diff·롤백을 위해 유예 기간(`SCAN_RETENTION_SUPERSEDED_GRACE_DAYS`, 기본 7일) 동안 보존된 뒤 정리 작업이 회수합니다.
- **Release** — `metadata.release` 라벨이 설정된 스캔. **영구**입니다 — 나이나 대체 여부와 무관하게 정리 작업이 절대 삭제하지 않습니다. 같은 라벨을 주장하는 다른 스캔만이 이를 Releases 목록에서 밀어낼 수 있고, 그 경우에도 행 자체는 남습니다. [스캔을 영구 보존하는 법](#keep-a-scan-forever-release-label)을 참고하십시오.
- **Ref-less / 실패** — ref 타겟이 없는 스캔(ad-hoc UI 스캔)과 실패 스캔은 대체 체인에 속하지 않습니다. 프로젝트당 하한(`SCAN_RETENTION_KEEP_LAST`, 기본 30)과 age 상한(`SCAN_RETENTION_MAX_AGE_DAYS`, 기본 180)으로 보호됩니다.

### ref 정규화 {#ref-normalization}

보존 타겟은 ref의 **정규화된** 형태를 사용하므로, CI가 어떻게 표기하든 동일한 논리적 브랜치·PR이 함께 묶입니다. 포털은 `metadata.ref`로 수신한 ref를 다음과 같이 정규화합니다.

| 수신 ref | 정규화 | 비고 |
|---|---|---|
| `refs/heads/main` | `main` | 브랜치 ref는 `refs/heads/` prefix를 제거합니다. |
| `refs/pull/12/merge` | `pr-12` | GitHub PR merge ref는 `pr-<number>`가 됩니다. |
| `refs/merge-requests/7/head` | `mr-7` | GitLab MR ref는 `mr-<iid>`가 됩니다. |
| `main`, `release/2.0` | `main`, `release/2.0` | bare 브랜치명은 그대로 유지합니다. |

[GitHub Action](../ci-integration/github-actions.md#how-the-ref-becomes-a-retention-key)은 `github.ref`(또는 PR 번호)를, [GitLab CI 템플릿](../ci-integration/gitlab-ci.md#how-the-ref-becomes-a-retention-key)은 `CI_COMMIT_REF_NAME` / MR IID를 전달하므로 설정 없이 올바르게 그룹화됩니다. [Jenkinsfile 스니펫](../ci-integration/jenkins.md#quick-start)도 동일하게 `BRANCH_NAME`을 전달합니다.

## 보존 정책 변수 {#retention-policy-variables}

세 키는 모두 런타임에 `os.getenv`로 읽힙니다. `.env`를 편집한 뒤 컨테이너를 다시 만들면 적용됩니다. `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`를 차례로 실행하십시오(`docker-compose restart`는 이전 값을 그대로 씁니다. [`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes) 참고). 정리 작업은 `beat`가 큐에 넣고 `worker-default`가 실행하므로 이 둘이 새 값을 읽어야 합니다. 서비스명은 스택마다 다릅니다. **프로덕션** compose(`docker-compose.yml`)에서는 `worker-scan`·`worker-default`·`beat`이고, **dev** compose(`docker-compose.dev.yml`)에서는 `celery-worker`·`celery-beat`입니다. 정식 레퍼런스는 [환경변수 → 스캔 보존](../reference/env-variables.md#scan-retention)을 참고하십시오.

<!-- docs-uat: id=scan-retention-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# 포털의 .env
SCAN_RETENTION_SUPERSEDED_GRACE_DAYS=7    # 대체된 스냅샷을 회수하기 전에 보존하는 일수
SCAN_RETENTION_KEEP_LAST=30               # ref-less / 실패 스캔의 프로젝트당 하한
SCAN_RETENTION_MAX_AGE_DAYS=180           # ref-less / 실패 스캔의 age 상한
```

| 키 | 기본값 | 효과 |
|---|---|---|
| `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` | `7` | 대체된 스냅샷이 정리 작업에 회수되기 전 생존하는 일수. 브랜치별 롤백 이력을 더 길게 유지하려면 높이십시오. |
| `SCAN_RETENTION_KEEP_LAST` | `30` | 나이와 무관하게 **프로젝트당** 보존되는 ref-less·실패 스캔의 최소 개수. 정리 작업은 이 하한 아래로 트림하지 않습니다. |
| `SCAN_RETENTION_MAX_AGE_DAYS` | `180` | **ref 없는 성공 스캔과 실패/취소 스캔** 중 이보다 오래된 것(그리고 keep-last 하한을 넘은 것)이 회수됩니다. **ref의 live 스냅샷**과 **release 라벨 스캔**은 예외입니다 — 이들은 나이가 아니라 대체 처리가 관리합니다. |

:::caution 값을 낮추면 더 일찍 회수됩니다
`SCAN_RETENTION_SUPERSEDED_GRACE_DAYS`나 `SCAN_RETENTION_MAX_AGE_DAYS`를 낮추면 다음 정리 작업이 더 많은 스냅샷을 회수합니다. 정리 작업은 되돌릴 수 없습니다 — 회수된 스캔과 그 결과는 사라집니다. 먼저 올려서 디스크를 관찰한 뒤 낮추십시오.
:::

## 보존 정리 작업 {#the-retention-sweep}

회수는 스캔 완료 시 동기적으로가 아니라 **6시간 주기 Celery beat 태스크**로 실행됩니다. 대체됨 표시는 더 새로운 성공이 도착하는 즉시 일어나며, 디스크·DB 행은 유예 기간이 지난 스냅샷을 다음 정리 작업이 발견할 때 회수됩니다.

각 정리 작업은:

1. `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS`보다 오래된 **대체됨** 스냅샷을 회수합니다.
2. **ref 없는 성공 스캔과 모든 실패/취소 스캔** 중 프로젝트당 최신 `SCAN_RETENTION_KEEP_LAST`개를 보존하고, 나머지 중 `SCAN_RETENTION_MAX_AGE_DAYS`보다 오래된 것을 회수합니다.
3. **ref의 live 스냅샷**(정리 작업이 아니라 대체 처리가 관리)과 `metadata.release` 라벨이 붙은 스캔은 절대 건드리지 않습니다.

스캔 회수는 DB 행(컴포넌트·라이선스·결과)을 삭제합니다. `scan-sources/`의 보관한 소스 묶음과 다른 작업 공간 폴더는 별도의 정리 작업이 각자의 주기로 지웁니다([디스크와 상태](./disk-and-health.md#디스크가-가득-찼을-때-할-일) 참고). 감사 로그는 회수된 스캔마다 사유 — `superseded`(1단계) 또는 `aged`(2단계) — 와 함께 `scans` `delete` 이벤트를 기록합니다. 이 이벤트에는 스캔의 `status`, `kind`, `created_at`, `started_at`, `completed_at`도 남으며, 사람이 삭제한 스캔의 이벤트도 같습니다. [스캔 사용량](./usage.md)은 이 값으로 삭제된 스캔을 셉니다.

## 스캔을 영구 보존하는 법 (release 라벨) {#keep-a-scan-forever-release-label}

보존이 절대 회수하지 않도록 스캔을 고정하려면 — 예를 들어 태그 릴리스를 뒷받침하는 스캔 — 트리거 시 `metadata.release` 라벨을 설정하십시오. release 라벨 스캔은 **불변**입니다 — 유예 기간·age 상한·keep-last 트림에서 모두 면제됩니다.

**라벨은 스캔을 시작할 때 붙이십시오.** 이미 있는 스캔에는 나중에 붙일 수 없습니다.
라벨 없이 스캔한 버전을 이미 출고했다면 다음과 같이 하십시오.

- 보관 정책이 그 스캔을 지우기 전에, [SBOM 내보내기](../user-guide/sbom.md#api에서-다운로드)에
  `?scan_id=<SCAN_ID>`를 붙여 그 스캔의 SBOM을 내려받습니다.
- SBOM에 서명한다면 [서명 묶음](../ci-integration/sbom-signature-verification.md)도 보관합니다.
  묶음은 `scan_id`를 받지 않고 프로젝트의 서명된 스캔 하나에 대한 것이므로,
  `X-Signed-Scan-Id`가 그 스캔을 가리키는 동안 내려받으십시오.
- 같은 버전을 다시 스캔하면 라벨을 붙일 수 있지만 결과가 같다고 보장되지 않습니다. 스캐너,
  취약점 데이터, 해석한 의존성이 달라졌을 수 있습니다.

**화면의 스캔 버튼은** Git 저장소의 **기본 브랜치만 스캔합니다.** 그래서 거기에 적은
**버전**은 기본 브랜치의 코드에 붙습니다. 태그를 스캔해 라벨을 붙이려면 API에서
`metadata.ref`와 `metadata.release`를 함께 보내십시오. 작업자가 그 ref를 가져오지 못하면
라벨은 그대로 둔 채 기본 브랜치를 스캔하고 `metadata.ref_fallback`을 남기므로, 릴리스
스캔에서는 이 필드를 확인하십시오.

`<your-host>`를 포털의 주소로 바꾸십시오. `ACCESS_TOKEN`과 예시의 ID(`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`)는 [토큰과 ID 얻기](../reference/api-overview.md#get-a-token-and-ids)에서 얻습니다.

<!-- docs-uat: id=scan-retention-release-label kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -sS -X POST \
  "https://<your-host>/v1/projects/${PROJECT_ID}/scans" \
  -H "Content-Type: application/json" \
  -d '{"kind": "source", "metadata": {"ref": "refs/tags/v2.0.0", "release": "v2.0.0"}}' | jq .
```

`release` 값은 버전 문자열 같은 라벨입니다. 영문자, 숫자, `.`, `_`, `/`, `-`로 100자까지 쓸 수 있습니다. `v1.0.0+build.2` 같은 태그는 `422`로 거절됩니다.

### CI에서 태그를 푸시할 때 {#release-label-from-ci}

라벨은 태그 push에서만 도는 잡에서 붙이십시오. 그래야 평소의 브랜치·PR 스캔은 회수할 수 있는 상태로 남습니다. [GitHub Action](../ci-integration/github-actions.md)과 [GitLab 템플릿](../ci-integration/gitlab-ci.md)에는 라벨 입력이 없으므로, 아래 예시는 API로 별도의 스캔을 시작합니다. 잡은 스캔을 시작하기만 하니, 성공했는지는 포털에서 확인하거나, [이 반복문](../user-guide/scans.md#start-from-the-api)으로 잡이 끝까지 기다리게 하십시오.

포털은 `refs/tags/v1.0.0`과 `v1.0.0`을 같은 ref로 보고, 한 ref의 스캔은 한 번에 하나만 실행합니다. 같은 태그에서 Action이나 템플릿을 함께 실행하지 마십시오. 나중에 시작한 쪽이 `409`를 받고, 그것이 이 호출이면 라벨이 붙은 스캔이 남지 않습니다.

GitHub Actions, `.github/workflows/release-scan.yml`:

```yaml
name: Release scan
on:
  push:
    tags: ["v*"]
jobs:
  release-scan:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - name: 태그를 라벨로 붙여 스캔 시작
        env:
          TRUSTEDOSS_API_URL: https://<your-host>
          TRUSTEDOSS_API_KEY: ${{ secrets.TRUSTEDOSS_API_KEY }}
          TRUSTEDOSS_PROJECT_ID: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
        run: |
          jq -nc --arg ref "$GITHUB_REF" --arg release "$GITHUB_REF_NAME" \
            '{kind: "source", metadata: {ref: $ref, release: $release}}' > body.json
          printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
            curl -q -K - --fail-with-body -sS -X POST \
              -H "Content-Type: application/json" -d @body.json \
              "$TRUSTEDOSS_API_URL/v1/projects/$TRUSTEDOSS_PROJECT_ID/scans"
```

GitLab CI, `.gitlab-ci.yml`. [템플릿](../ci-integration/gitlab-ci.md)이 쓰는 변수를 그대로 씁니다.

```yaml
release-scan:
  stage: test
  image: alpine:3.20
  rules:
    - if: $CI_COMMIT_TAG
  # TRUSTEDOSS_API_KEY의 범위를 이 환경으로 제한했다면 필요합니다.
  environment:
    name: trusca-upload
    action: access
  script:
    - apk add --no-cache curl jq
    - >
      jq -nc --arg ref "refs/tags/$CI_COMMIT_TAG" --arg release "$CI_COMMIT_TAG"
      '{kind: "source", metadata: {ref: $ref, release: $release}}' > body.json
    - >
      printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
      curl -q -K - --fail-with-body -sS -X POST
      -H "Content-Type: application/json" -d @body.json
      "$TRUSTEDOSS_API_URL/v1/projects/$TRUSTEDOSS_PROJECT_ID/scans"
```

:::note 브랜치 트래픽은 릴리스를 밀어내지 않습니다
라벨이 **서로 다른** 두 릴리스는 같은 브랜치에 있어도 나란히 live로 남고, 그 브랜치에 push가 들어와도 둘 다 물러나지 않습니다. 라벨을 두는 이유가 이것입니다. 브랜치 포인터는 계속 움직이지만, 출시한 버전은 그 브랜치의 무관한 트래픽 때문에 물러나서는 안 됩니다.
:::

### 이미 라벨을 붙인 버전을 다시 스캔하면

앞선 스캔이 이미 쓰고 있는 라벨을 두 번째 스캔에 붙일 수 있고, 이때는 새 스캔이 이깁니다. 앞선 스캔에 `superseded_at`이 찍히고 Releases 목록에서 빠집니다. 출시한 버전을 다시 스캔하는 일은 흔합니다. 첫 시도가 실패했거나, 스캐너가 개선되었거나, 라벨에 오타가 있었을 수 있습니다. 그래서 포털은 스캔을 거부해 빠져나갈 길을 막는 대신 라벨을 옮깁니다.

여기서 대체는 삭제를 뜻하지 않습니다. 회수 작업은 모든 경로에서 라벨이 붙은 스캔을 건너뛰므로, 밀려난 스냅샷은 컴포넌트·결과·SBOM을 그대로 유지하고 `GET /v1/scans/{id}`와 `?scan_id=` 앵커로 계속 읽을 수 있습니다. 옮겨 가는 것은 라벨에 대한 소유권뿐입니다. 이전 스냅샷을 Releases 목록에 되돌리려면 그 라벨로 다시 스캔하거나, 애초에 라벨을 다르게 붙여(`4.0`과 `4.0-rescan`) 둘을 갈라 두십시오.

라벨은 앞뒤 공백을 제거하고 비교하므로 `4.0`과 `" 4.0"`은 같은 버전이며 둘 다 live일 수 없습니다.

## 스캔 수동 삭제 {#delete-a-scan-by-hand}

정리 작업을 기다리지 않고 단일 스캔을 즉시 회수하려면 `DELETE /v1/scans/{scan_id}`를 사용하십시오 — 예를 들어 잘못된 프로젝트에 트리거한 스캔이나, 이력에 두고 싶지 않은 노이즈 스냅샷.

여기서는 API 키를 받지 않습니다. `POST /auth/login`이 돌려주는 액세스
토큰(유효 시간 30분)을 보냅니다.

<!-- docs-uat: id=scan-retention-delete kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -X DELETE \
  "https://<your-host>/v1/scans/${SCAN_ID}" \
  | jq .
```

`metadata.release` 라벨이 붙은 스캔을 삭제하려면 `?force=true`를 추가하십시오.

<!-- docs-uat: id=scan-retention-delete-force kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -X DELETE \
  "https://<your-host>/v1/scans/${SCAN_ID}?force=true" \
  | jq .
```

### 권한 및 응답 {#authorization-and-responses}

| 조건 | 요구 / 응답 |
|---|---|
| 호출자 역할 | **소유** 팀의 `developer` 이상. `force=true`는 `group_admin` 이상 필요. |
| 타 팀의 스캔 | `404 Not Found` — 타 팀 스캔은 존재 은닉됩니다. `404`가 스캔 존재를 확인해 주지 않습니다. |
| 스캔이 `queued`·`running` | `409 Conflict` — RFC 7807 본문에 `scan_active: true`가 담깁니다. 활성 스캔은 삭제할 수 없으니 [먼저 취소](../user-guide/scans.md#스캔-취소)한 뒤 삭제하십시오. |
| `release` 라벨 보유, `force` 없음 | `409 Conflict` — RFC 7807 본문에 `scan_release_protected: true`가 담깁니다. `group_admin`으로 `?force=true`를 붙여 재요청하십시오. |
| 비-`group_admin`의 `force=true` | `403 Forbidden` — release 보호 스캔의 강제 삭제는 `group_admin`이 필요합니다. |
| 삭제됨 | `204 No Content`. 아티팩트·행이 사라지며 감사 로그가 `scans` `delete` 이벤트를 기록합니다. |

## 정상 동작 확인 {#verify-it-worked}

<!-- docs-uat: id=scan-retention-verify-live kind=manual tier=manual -->
1. 같은 브랜치에 소스 스캔 두 번을 트리거합니다. 더 오래된 스캔을 `GET /v1/scans/{id}`로 조회하면 `superseded_at`이 설정돼 있습니다. 프로젝트 **릴리스** 목록(`GET /v1/projects/{id}/releases`)에는 더 새로운 스냅샷만 보이고, 대체된 것은 거기서 숨겨집니다.
<!-- docs-uat: id=scan-retention-verify-release kind=manual tier=manual -->
2. `release` 라벨을 단 스캔과 같은 브랜치의 라벨 없는 두 번째 스캔을 트리거합니다. release 스캔의 `superseded_at`은 `null`로 남고 Releases 목록에 그대로 유지됩니다 — 브랜치 트래픽은 이를 밀어내지 않습니다.
<!-- docs-uat: id=scan-retention-verify-release-relabel kind=manual tier=manual -->
3. **같은** `release` 라벨을 단 두 번째 스캔을 트리거합니다. 이제 첫 번째 스캔에 `superseded_at`이 찍히고 Releases 목록에는 새 스냅샷만 남습니다. 그래도 `GET /v1/scans/{first_id}`는 여전히 응답하고, 어떤 정리 작업도 이를 삭제하지 않습니다.
<!-- docs-uat: id=scan-retention-verify-sweep kind=manual tier=manual -->
4. 라벨 **없는** 대체된 스캔이 유예 기간이 지난 뒤, 다음 6시간 주기 정리 작업이 그것을 제거합니다. 감사 로그로 확인하십시오 — 사유 `superseded`의 `scans` `delete` 이벤트.
<!-- docs-uat: id=scan-retention-verify-delete kind=manual tier=manual -->
5. release가 아닌 terminal 스캔에 대한 `DELETE /v1/scans/{scan_id}`는 `204`를 반환하고 스캔이 이력에서 사라집니다.

## 트러블슈팅 {#troubleshooting}

:::info 먼저 확인할 로그
- `docker-compose logs --tail=200 worker-default worker-scan | grep scan_retention_done` — 마지막 정리 작업의 판정과 사유별 카운트(`reclaimed_superseded` / `reclaimed_aged`). 각 정리 작업 시작 시 적용된 정책은 `scan_retention_policy`로 로그에 남습니다. 정리 작업은 `beat`가 아니라 작업자가 실행하며 `beat`는 큐에 넣기만 합니다. dev compose에서는 작업자가 `celery-worker`입니다.
- `scans` `delete`로 필터링한 감사 로그 — 무엇이 왜 회수되었는지.
:::

### 같은 브랜치의 두 스캔이 모두 live로 남음 {#two-scans-same-branch-live}

같은 정규화 타겟에 있지 않거나, 둘 중 하나에 `release` 라벨이 붙어 있는 것입니다. 먼저 둘 다 **동일한** `metadata.ref`를 전달했는지 확인하십시오. bare 브랜치명(`main`)과 fully-qualified ref(`refs/heads/main`)는 같은 타겟으로 정규화되지만, PR merge ref(`refs/pull/12/merge` → `pr-12`)는 base 브랜치와 별개 타겟입니다 — 이는 의도된 동작입니다. 그다음 양쪽의 `metadata.release`를 확인하십시오. 라벨이 붙은 스캔은 같은 라벨을 주장하는 다른 스캔에만 밀려나며, 브랜치 트래픽으로는 밀려나지 않습니다.

### 회수될 것이라 기대한 스캔이 그대로 있음 {#expected-reclaim-still-here}

순서대로 확인하십시오.

- 타겟의 **live** 스냅샷입니다 — ref의 live 스냅샷이나 프로젝트의 최신 스캔은 `SCAN_RETENTION_MAX_AGE_DAYS`와 상관없이 나이로 회수되지 않습니다. live 스냅샷은 더 새로운 성공으로 대체되고 유예 기간이 끝나야 회수됩니다.
- `metadata.release` 라벨이 붙어 있습니다 — release 스캔은 영구입니다. UI나 API에서 스캔 metadata를 확인하십시오.
- `SCAN_RETENTION_KEEP_LAST` 하한 안에 있습니다 — 프로젝트당 최신 N개에 든 ref-less·실패 스캔은 나이와 무관하게 보호됩니다.
- 유예 기간이 아직 지나지 않았습니다 — 대체된 스캔은 정리 작업이 회수하기 전 `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` 동안 생존합니다.
- 저장된 게이트 판정의 근거입니다. 커밋의 머리 판정은 판정을 만든 뒤 `GATE_VERDICT_REPOST_WINDOW_DAYS`(기본 30일) 동안 그 스캔을 남깁니다. [데이터 보존 → 게이트 판정](./data-retention.md#gate-verdicts)을 봅니다.

### 정리 작업 회수보다 디스크가 더 빨리 참 {#disk-fills-faster-than-sweep}

정리 작업은 6시간 주기로 실행되므로 CI 부하가 큰 날에는 추월당할 수 있습니다. `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS`를 낮춰 대체된 스냅샷을 더 일찍 회수하거나, 최악의 항목을 수동 삭제하십시오. workspace 수준 아티팩트 정리는 [디스크와 상태 → 디스크가 찼을 때](./disk-and-health.md#디스크가-가득-찼을-때-할-일)를 참고하십시오.

### 스캔 삭제 시 `409` {#409-on-delete}

스캔이 아직 `queued`·`running`이거나(먼저 취소 — [스캔 취소](../user-guide/scans.md#스캔-취소)) `release` 라벨이 있는데 `?force=true`를 전달하지 않은 것입니다. RFC 7807 본문의 확장 필드가 어느 쪽인지 알려 줍니다 — `scan_active: true` 대 `scan_release_protected: true`.

## 함께 보기 {#see-also}

- [스캔](../user-guide/scans.md) — 스캔 단위 라이프사이클과 취소 흐름
- [GitHub Actions](../ci-integration/github-actions.md) — 보존 키로서 ref 전달
- [GitLab CI](../ci-integration/gitlab-ci.md) — 보존 키로서 ref 전달
- [디스크와 상태](./disk-and-health.md) — workspace 아티팩트 정리
- [감사 로그](./audit-log.md) — 회수·삭제 이벤트
- [환경변수 → 스캔 보존](../reference/env-variables.md#scan-retention)
