---
id: github-actions
title: GitHub Actions
description: 모노레포의 actions/scan 컴포지트 액션으로 BomLens Portal을 GitHub Actions 워크플로에 연결합니다 — 트리거·폴링·게이트·코멘트.
sidebar_label: GitHub Actions
---

# GitHub Actions

BomLens Portal 컴포지트 액션은 BomLens Portal 스캔을 트리거하고 종료를 기다린 다음 빌드 게이트를 평가하고 (pull request에서는) SCA 보고서를 PR로 다시 게시합니다. 게이트가 실패하면 non-zero로 종료해 PR 체크가 빨갛게 변하고 브랜치 보호 룰이 머지를 차단합니다.

:::note 대상 독자
GitHub Actions를 사용하는 GitHub 저장소를 운영하는 엔지니어. 포털용 API 키가 필요합니다 — [API keys](../admin-guide/api-keys.md) 참고.
:::

:::note 액션 출처
모노레포의 `actions/scan/action.yml` 컴포지트 액션을 `uses: bomlens/bomlens-portal/actions/scan@v0.33.0`로 직접 참조하세요. 독립된 Marketplace 게시는 로드맵에 있습니다.
:::

## 시작 전 준비

아래 워크플로가 돌기 전에 세 가지가 갖춰져야 합니다.

- **러너가 접근할 수 있는 포털.** GitHub 호스트 러너는
  `http://localhost:5173`에 접근할 수 없습니다 —
  [빠른 시작](../quickstart.md)의 노트북 데모 스택으로는 부족합니다.
  네트워크로 접근 가능한 URL을 가진 BomLens Portal 배포가 필요하고
  ([Docker Compose 설치](../installation/docker-compose.md) 참고), 그 URL이
  `api-url`이 됩니다. 같은 네트워크 안의 셀프 호스트 러너라면 내부 URL도
  됩니다.
- **API 키.** 포털의 **통합** 화면에서 발급합니다 — 아래
  설정 1단계에서 다룹니다.
- **프로젝트 id.** 저장소가 매핑되는 포털 프로젝트의 id로, 포털 주소
  `/projects/<uuid>`에서 마지막 경로 조각입니다. 아래 설정 3단계에서 다룹니다.

워크플로를 커밋하기 전에 아래 설정 1~3단계를 마치십시오. 워크플로는 그 단계에서 만든 시크릿과
변수를 읽으므로, 마치지 않으면 빈 값으로 실행됩니다.

PR 코멘트는 선택 사항입니다. 포털이 자신의 GitHub 토큰으로 코멘트를 게시하므로 포털 관리자가
먼저 `GITHUB_TOKEN`과 `PR_COMMENT_REPOSITORIES`를 설정해야 합니다([PR 코멘트는 어떻게 게시되나](#pr-코멘트는-어떻게-게시되나)).
설정하지 않아도 검사는 동작하고 코멘트만 나타나지 않습니다.

## 빠른 시작

action의 기본값인 종료 코드 모드로 시작하십시오. 게이트가 실패하면 잡이 실패하고, 어느
포털에서나 동작합니다. 포털이 커밋 상태를 대신 게시하는 커밋 상태 모드는 v0.31.0부터
쓸 수 있고, 필요한 포털 설정은 기본적으로 꺼져 있습니다.

### 종료 코드 모드 {#quick-start-exit-code}

게이트가 실패하면 잡이 실패합니다. `gate-mode`를 설정하지 않았을 때 action이 이렇게
동작합니다.

`<your-host>`를 포털의 주소로 바꾸십시오.

<!-- docs-uat: id=gha-quickstart-workflow kind=manual tier=manual -->
```yaml
# .github/workflows/sca.yml
name: BomLens Portal SCA
on:
  pull_request:
  push:
    branches: [main]

jobs:
  sca:
    runs-on: ubuntu-latest
    permissions:
      contents: read          # action이 체크아웃 외에 필요로 하는 권한은 없습니다
    steps:
      - uses: actions/checkout@v4
      - name: BomLens Portal SCA scan
        uses: bomlens/bomlens-portal/actions/scan@v0.33.0
        with:
          api-url: https://<your-host>
          api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
          project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
```

이게 최소 구성입니다. action은 다음을 수행합니다.

1. `kind=source`로 `POST /v1/projects/{project-id}/scans`를 호출해 cdxgen + scancode + Trivy를 큐에 넣습니다.
2. 30초마다 `GET /v1/scans/{scan-id}`를 폴링해 최종 상태(`succeeded` / `failed` / `cancelled`)에 도달할 때까지 대기, 30분 타임아웃.
3. `GET /v1/projects/{project-id}/gate-result?ref=<ref>`를 호출해 verdict를 워크플로의 job summary에 기록.
4. `pull_request` 이벤트에서는 `POST /v1/scans/{scan-id}/post-pr-comment`를 호출해 SCA Markdown 보고서를 PR 코멘트로 게시.
5. 게이트 verdict가 `fail`이면 1로 종료.

3단계의 `ref`가 풀 리퀘스트의 판정을 그 브랜치의 것으로 지켜 줍니다. ref 없이 프로젝트의 게이트 결과를 물으면 포털은 메인 라인에서 가장 최근에 성공한 스캔으로 답합니다. 그래서 자기 스캔이 끝나기를 기다린 PR 빌드가 정작 `main` 기준으로 판정됩니다. 자기가 넣지도 않은 심각한 취약점 때문에 막히거나, 반대로 자기가 들여온 취약점을 안은 채 통과합니다. action은 스캔을 요청할 때 보낸 ref를 그대로 다시 보내고, 포털은 양쪽을 같은 규칙으로 정규화하므로(`refs/heads/main`과 `main`은 같은 키입니다) 판정은 언제나 실제로 스캔한 코드를 가리킵니다.

성공한 스캔이 없는 ref는 다른 브랜치의 결과 대신 신호 없음(pass)을 돌려줍니다. 의도된 동작입니다. 브랜치를 지정했다면 그 브랜치이거나 아무것도 아니어야 합니다.

### 커밋 상태 모드 {#quick-start-status}

v0.31.0부터 쓸 수 있습니다. 그 전의 action에는 이 설정이 없어 값을
넣어도 종료 코드 모드로 동작하고 상태를 게시하지 않습니다. 포털에는 `GATE_VERDICTS_ENABLED`와 `COMMIT_PINNED_SCANS_ENABLED`가 켜져 있고
저장소에 상태를 게시할 수 있는 코드 호스트 연결이 있어야 합니다. 포털 관리자에게
확인하십시오.

이 기능이 있는 action 버전에서는 입력 하나로 모드를 고릅니다.

```yaml
        with:
          gate-mode: status
```

그러면 BomLens Portal이 풀 리퀘스트의 헤드 커밋(또는 푸시한 커밋)에 커밋 상태를
게시합니다.

GitHub에서 상태를 필수로 지정하기 전까지는 아무것도 병합을 막지 않습니다. 커밋 상태
모드의 잡은 판정과 상관없이 통과하기 때문입니다. 그러므로 종료 코드 잡을 그대로 두고 다음
순서로 바꾸십시오.

1. 종료 코드 잡 옆에 판정을 요청하는 단계를 추가합니다([전환 절차 3번](../admin-guide/merge-gate-operations.md#rollout)).
   그러면 모든 파이프라인이 상태를 게시합니다. 종료 코드 잡이 대상 브랜치의 필수 검사로
   지정돼 있으면 병합은 이 잡이 계속 막습니다.
2. 대상 브랜치의 필수 검사에 상태를 추가합니다. GitHub는 저장소에서 한 번이라도 보고된
   상태 이름만 보여 줍니다.
3. 그다음에 잡을 커밋 상태 모드로 바꾸고 추가했던 단계를 없앱니다.

절차는 [호스트에서 상태를 필수로 지정하기](../admin-guide/merge-gate-operations.md#require-github)에,
잡의 동작은 [커밋 상태 모드](gate-mode.md)에 있습니다.

## 셋업

### 1. API 키 생성
<span id="1-api-key-생성"></span>


포털에서 **통합** 화면의 **API 키 생성**을 누릅니다. 스코프는 `project`를 선택하고 CI가 스캔할 프로젝트에 바인딩합니다(한 팀의 모든 프로젝트를 커버해야 한다면 `team`). "이 키가 할 수 있는 일"은 "읽기·쓰기"로 설정합니다. 스캔을 실행하는 동작이라 기본값인 읽기 전용 키는 거부됩니다. 그 외에는 발급한 사용자의 역할을 그대로 물려받습니다. 스코프와 권한 범위 모델은 [API keys](../admin-guide/api-keys.md) 참고.

### 2. GitHub에 Key 저장

저장소에서 **Settings → Secrets and variables → Actions → New repository secret**.

- Name — `TRUSTEDOSS_API_KEY`
- Value — 전체 Key(`tos_<prefix>_<secret>`)

### 3. 프로젝트 ID를 변수로 저장

같은 화면에서 **Variables**로 전환 후 추가.

- Name — `TRUSTEDOSS_PROJECT_ID`
- Value — 프로젝트의 UUID. 포털 주소 `/projects/<uuid>`의 마지막 경로 조각입니다.

(시크릿이 아니라) 변수에 두면 워크플로 로그에서 프로젝트 ID가 그대로 보입니다 — 민감 정보가 아니므로 무방합니다.

### 4. 워크플로 추가

위 `.github/workflows/sca.yml`을 저장소에 두세요. 다음 PR부터 SCA 체크가 PR 상태로 나타납니다.

## 입력

| 이름 | 필수 | 기본값 | 설명 |
|---|---|---|---|
| `api-url` | yes | — | 포털 base URL, 예: `https://<your-host>`. 끝의 슬래시는 무방. |
| `api-key` | yes | — | API 키. **항상** `${{ secrets.* }}`로 공급. |
| `project-id` | yes | — | 프로젝트 UUID. |
| `scan-kind` | no | `source` | `source`(cdxgen + scancode + Trivy) 또는 `container`(Trivy 이미지 스캔). |
| `image-ref` | `scan-kind: container`일 때 필수 | — | 포털이 받아 올 이미지. 예: `ghcr.io/acme/api:1.4.0`. 이 스텝 전에 푸시해 두세요. |
| `release` | 아니요 | - | 스캔의 [릴리스 라벨](../admin-guide/scan-retention.md#release-label-from-ci)입니다. 예: `v1.4.0`. 영문자, 숫자, `.`, `_`, `/`, `-`만 최대 100자이며 그 밖은 `422`로 거절합니다. 라벨이 붙은 스캔은 보존 정리가 지우지 않으므로(팀 관리자는 삭제할 수 있습니다) 릴리스 빌드에만 지정하십시오. 0.32.0부터입니다. |
| `fail-on-gate` | no | `true` | `false`(대소문자 무관)일 때만 권고 모드입니다. 게이트가 실패해도 잡은 계속되고 그 사실을 출력합니다. 그 밖의 값은 verdict가 `fail`이면 1로 종료합니다. verdict가 `pass`도 `fail`도 아니면 항상 잡이 실패합니다. |
| `post-pr-comment` | no | `true` | `true`이고 `pull_request` 이벤트로 트리거되면 SCA 보고서를 PR 코멘트로 게시. |
| `sarif-file` | no | - | 스캔의 미해결 결과를 SARIF 2.1.0 문서로 쓸 경로입니다. 저장소의 Code scanning 탭에 올리는 데 씁니다. 비워 두면 아무것도 쓰지 않습니다. exit-code 모드에서만 기록하며, status 모드는 이 단계를 건너뜁니다. [코드 스캐닝에 결과 게시](#코드-스캐닝에-결과-게시)를 보세요. |
| `poll-timeout-seconds` | no | `1800` | 스캔이 최종 상태에 도달할 때까지 기다리는 최대 초. 그 전에 다른 커밋의 스캔이 끝나기를 기다리는 시간에도 같은 값을 씁니다. |
| `poll-interval-seconds` | no | `30` | 스캔 상태 폴링 간격(초). |
| `gate-mode` | no | `exit-code` | `exit-code`는 게이트가 실패하면 1로 끝납니다. `status`는 BomLens Portal에 커밋 상태 게시를 요청하고, 게시하지 못했을 때만 1로 끝납니다. [커밋 상태 모드](gate-mode.md)를 보세요. |
| `commit-sha` | no | - | status 모드에서 스캔하고 판정할 커밋의 전체 id입니다. 비워 두면 풀 리퀘스트의 헤드 커밋이나 푸시한 커밋을 씁니다. |
| `pin-commit` | no | `false` | `true`이면 exit-code 모드의 스캔도 ref 대신 그 커밋을 정확히 체크아웃합니다. |
| `verdict-timeout-seconds` | no | `600` | status 모드에서 게이트가 아직 실행 중일 때 기다리는 최대 초. |

## 출력

| 이름 | 설명 |
|---|---|
| `scan-id` | 큐에 넣고 평가한 스캔의 UUID. |
| `gate` | `pass` 또는 `fail`. status 모드에서는 커밋 상태를 게시한 판정입니다. |
| `reason` | 판정의 사유를 사람이 읽을 수 있게 적은 문장입니다. 통과일 때는 비어 있습니다. 다만 범위 때문에 판정에서 빠진 컴포넌트가 있으면 그 사실을 적습니다. status 모드에서는 비어 있습니다. |
| `critical-cve-count` | 평가된 스캔의 미해결 critical 발견 수. |
| `forbidden-license-count` | 금지 분류 라이선스를 가진 고유 컴포넌트 수. |
| `epss-gate-count` | EPSS score가 구성된 EPSS 임계 이상인 미해결 결과 수. EPSS 게이트가 비활성(기본)이면 `0`. [EPSS로 빌드 게이팅](#epss로-빌드-게이팅-선택) 참고. |
| `malicious-component-count` | 악성 패키지 스냅샷이 지목한 컴포넌트 수. 심각도와 무관하게 빌드를 막습니다. 패키지를 제거하고 이 빌드가 닿을 수 있던 자격 증명을 교체하세요. |
| `epss-outcome` | 게이트의 EPSS 축이 무엇을 판정할 수 있었는지입니다. `not_configured`는 임계가 설정되지 않아 축이 꺼져 있었다는 뜻이고, `evaluated`는 미해결 결과에 모두 EPSS 점수가 있어 `epss-gate-count`가 완전한 답이라는 뜻입니다. `partial`은 점수가 없는 미해결 결과가 섞여 있어 `0`이 곧 임계를 넘는 것이 없었다는 증거가 되지 못한다는 뜻이고, `no_data`는 점수를 가진 결과가 하나도 없어 축이 아무것도 판정하지 못했다는 뜻입니다. 이 값을 보고하지 못하는 구버전 포털에서는 비어 있습니다. |
| `sarif-file` | 기록한 SARIF 문서의 경로입니다. `sarif-file` 입력을 주지 않았거나 게이트 모드가 `status`이면 비어 있습니다. |
| `kev-gate-count` | CVE가 CISA Known Exploited Vulnerabilities 목록에 있는 미해결 결과 수입니다. KEV 축이 꺼져 있으면(기본) `0`입니다. `0`을 이상 없음으로 읽기 전에 `kev-outcome`을 보세요. |
| `kev-outcome` | KEV 축이 무엇을 판단할 수 있었는지입니다. `not_configured`는 꺼 둔 상태, `evaluated`는 모든 미해결 결과가 목록 동기화를 거친 상태, `partial`은 마지막 동기화 이후에 발견된 결과가 있어 그 플래그가 답이 아니라 기본값인 상태, `no_data`는 이 배포에서 목록이 한 번도 동기화되지 않아 축이 아무것도 판단하지 못한 상태입니다. |
| `eol-gate-count` | 평가한 스캔에서 지원 종료된 릴리스 라인을 쓰는 컴포넌트 수입니다. 지원 종료 축이 꺼져 있으면(기본) `0`입니다. |
| `eol-outcome` | 지원 종료 축이 무엇을 판단할 수 있었는지이며 값 네 개는 같습니다. 여기서는 `partial`이 통상적인 상태입니다. 수명 카탈로그가 런타임과 프레임워크를 추린 목록이라 대부분의 애플리케이션 의존성에는 항목이 없습니다. |
| `component-outcome` | 스캔의 SBOM에 무엇이 담겼는지입니다. `components_found`가 통상적인 경우입니다. `empty_no_manifests`와 `empty_with_manifests`는 둘 다 컴포넌트가 하나도 나오지 않았다는 뜻이라, 게이트 통과는 깨끗하다는 판정이 아니라 판단할 대상이 없었다는 뜻입니다. 앞은 BomLens Portal이 읽지 못하는 빌드 시스템에서 정상적으로 나오는 값이고, 뒤는 스캔이 실패했다는 신호입니다. 이 값을 보고하지 못하는 구버전 포털에서는 비어 있습니다. |
| `commit-status` | status 모드에서 BomLens Portal이 게시한 커밋 상태(`success`, `failure`, `error`)이고, 기다리는 시간이 끝났으면 `pending`입니다. exit-code 모드에서는 비어 있습니다. |
| `status-posted` | status 모드에서 코드 호스트가 커밋 상태를 받아들였으면 `true`입니다. exit-code 모드에서는 비어 있습니다. |
| `checks` | status 모드에서 판정의 게이트별 결과를 담은 JSON 배열입니다. exit-code 모드에서는 비어 있습니다. |
| `verdict-url` | status 모드에서 포털의 판정 화면 주소이며 커밋 상태의 링크와 같습니다. exit-code 모드이거나 포털의 `PORTAL_PUBLIC_URL`이 https 주소가 아니면 비어 있습니다. |

status 모드에서는 액션이 게이트 결과를 읽지 않으므로 `reason`, 개수, `*-outcome` 값, `sarif-file`이 비어 있습니다. 이 모드에서는 `gate`, `commit-status`, `status-posted`, `checks`를 쓰세요.

후속 스텝에서 사용:

```yaml
- name: BomLens Portal SCA scan
  id: sca
  uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: 'false'    # 수집만, 실패 안 함
- name: Branch on the gate verdict
  if: steps.sca.outputs.gate == 'fail'
  run: |
    echo "Critical CVEs: ${{ steps.sca.outputs.critical-cve-count }}"
    echo "Forbidden licenses: ${{ steps.sca.outputs.forbidden-license-count }}"
    exit 1
```

## 레시피

### Advisory 모드(실패시키지 않고 보고만)

정책을 시드하는 동안 PR을 차단하지 않으려는 경우에 유용합니다.

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: 'false'
```

PR 코멘트는 그대로 게시되며 체크는 green으로 유지됩니다.

### 컨테이너 스캔

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    scan-kind: container
    image-ref: ghcr.io/acme/api:${{ github.sha }}
```

컨테이너 스캔은 이미지의 OS 패키지와 설치된 언어 패키지를 Trivy로 검사합니다. `image-ref`는 필수입니다. 포털에는 프로젝트별 기본 이미지가 없고, 이 값이 없는 컨테이너 스캔은 워커에서 실패하는 대신 트리거 시점에 거부됩니다.

이미지는 포털이 직접 받아 오므로 이 스텝 전에 푸시해 두세요. 러너의 로컬 Docker 데몬에만 있는 태그는 닿지 않고, 비공개 레지스트리라면 러너가 아니라 포털에 자격 증명을 설정해야 합니다.

### 소스와 컨테이너 둘 다

소스용과 이미지용으로 포털 프로젝트를 둘 만들고, 서로 다른 `id`로 두 스텝을 실행하세요. 스캔은 종류와 상관없이 `(project, ref)` 단위로 보존되므로, 같은 프로젝트에서 컨테이너 스캔이 성공하면 같은 ref의 소스 스캔이 대체됩니다. 그러면 프로젝트의 현재 결과, 게이트 판정, PR 코멘트가 이미지만 설명하게 됩니다.

```yaml
- name: SCA — source
  uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    scan-kind: source

- name: SCA — container
  uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_IMAGE_PROJECT_ID }}
    scan-kind: container
    image-ref: ghcr.io/acme/api:${{ github.sha }}
    post-pr-comment: 'false'   # PR당 코멘트는 하나입니다. 아래 설명을 보세요
```

기본적으로 어느 한 스텝의 실패가 잡 전체를 실패시킵니다.

포털에 두 번째 프로젝트를 만들고 그 UUID를 변수 `TRUSTEDOSS_IMAGE_PROJECT_ID`로 저장하세요. 키의 스코프가 두 프로젝트를 모두 포함하면 같은 키를 쓸 수 있습니다. 포털은 `(project, ref)` 하나당 진행 중인 스캔을 하나만 허용하므로, 프로젝트를 나누면 두 스텝을 병렬 잡으로 돌려도 됩니다. 포털은 PR마다 SCA 코멘트를 하나만 두고 나중 코멘트가 앞의 것을 대체하므로 한 스텝만 코멘트를 게시하게 하며, 위 컨테이너 스텝은 게시를 끕니다.

### 브랜치별 게이트

`main`에서만 게이트를 적용하고 PR에서는 advisory:

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' && 'true' || 'false' }}
```

### 악용 중인 CVE와 지원 종료 컴포넌트로 게이팅 (선택) {#gate-axes}

심각도는 결함이 얼마나 나쁠 수 있는지를 말합니다. 심각도가 말하지 못하는 신호가
셋 있고, 각각 포털에서 따로 켜는 축입니다(`.env`를 고친 뒤 `docker-compose stop backend`, `docker-compose rm -f backend`, `docker-compose up -d backend`로 백엔드 컨테이너를 다시 만듭니다).

| 변수 | 무엇을 막는지 |
|---|---|
| `GATE_KEV_ENABLED=true` | CVE가 [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 목록에 있는 미해결 결과입니다. 점수가 얼마든 지금 실제로 악용되고 있다는 뜻입니다. |
| `GATE_EOL_ENABLED=true` | 지원이 끝난 컴포넌트입니다. 앞으로 고쳐지지 않을 결함은 아직 발견되지 않은 것들이라, CVE 개수가 위험을 실제보다 작게 보이게 합니다. |
| `GATE_INCOMPLETE_SCAN_ENABLED=true` | 불완전한 것으로 확인된 스캔입니다. SBOM 생성이 더 단순한 방식으로 바뀌었거나, 빌드 준비나 CocoaPods 보완이 열화됐거나, 배포판 패키지를 [대조에서 뺐거나](./sbom-upload.md#several-distributions), 소스가 의존성 매니페스트를 선언했는데 아무것도 찾지 못한 경우입니다. 이런 스캔은 다른 개수도 같은 이유로 작아지므로 다른 축을 모두 통과합니다. 판정은 [SBOM 내보내기가 밝히는 것](../user-guide/sbom.md#completeness)과 같습니다. 다만 대조에서 뺀 패키지는 게이트만 봅니다. 내보낸 문서의 컴포넌트 목록과 의존성 그래프에는 빠진 것이 없기 때문입니다. |

셋 다 기본은 꺼져 있습니다. 켜면 실패하는 빌드가 달라지므로 운영자가 정할 일입니다. 기본 게이트는 이미 Critical 결과, 금지 라이선스, 악성 패키지 스냅샷이 표시한 패키지를 막습니다(`GATE_MALICIOUS_ENABLED`, 기본 켜짐).

불완전 스캔 축은 게이트 결과에 `incomplete_scan_outcome`(`complete`, `incomplete`, `unknown`)과 `incomplete_scan_basis`를 담습니다. `incomplete`는 축이 켜져 있으면 항상 빌드를 실패시킵니다. `unknown`(단계 기록보다 먼저 만든 스캔, 업로드한 SBOM, 매니페스트가 없는 소스)은 기본적으로 통과하며, `GATE_INCOMPLETE_SCAN_ON_UNKNOWN=block`을 설정하면 실패시킵니다. SBOM을 모두 직접 생성하는 배포에 맞는 설정입니다.

**축이 판단하지 못했을 때.** 각 축은 개수와 함께 `*-outcome`을 보고합니다. 개수 `0`이
두 가지 전혀 다른 뜻을 갖기 때문입니다. 찾았는데 없었다는 뜻일 수도 있고, 아무것도
확인하지 않았다는 뜻일 수도 있습니다. 목록을 한 번도 동기화하지 않은 포털에서 나온 KEV
개수 `0`은 이상 없음이 아니고, 컴포넌트를 수명 카탈로그와 대조한 적이 없는 스캔의 지원
종료 개수도 마찬가지입니다. 액션은 두 미판단 상태 모두에 경고 주석과 작업 요약 행을
남기므로, 통과한 빌드가 깨끗해 보이는 대신 그 사실을 말합니다.

판단하지 못한 축을 조용히 통과시키는 대신 빌드를 실패시키려면 포털에
`GATE_KEV_ON_MISSING_DATA=block` 또는 `GATE_EOL_ON_MISSING_DATA=block`을 설정하세요.
둘 다 `no_data`에만 적용되고 `partial`에는 적용되지 않습니다. 데이터가 일부만 있는 것은
세 축 모두에서 정상이고, 정상 상태에서 발화하는 옵션은 일주일 안에 꺼지며 꺼진 안전
장치는 아무것도 지키지 못합니다.

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  id: sca
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}

- name: 악용 중인 결과를 즉시 드러내기
  if: steps.sca.outputs.kev-gate-count != '0'
  run: echo "::error::이 빌드에 악용 중인 CVE ${{ steps.sca.outputs.kev-gate-count }}건이 있습니다"
```

### 코드 스캐닝에 결과 게시

게이트는 이 빌드를 진행해도 되는지 하나만 답합니다. 결과를 검토자가 읽는 자리에
놓아 주지는 않습니다. `sarif-file`을 지정하면 스캔의 미해결 결과를 SARIF 2.1.0
문서로 기록하고, GitHub이 그것을 저장소의 **Code scanning** 탭에서 다른 스캐너
결과와 나란히 보여 줍니다.

```yaml
permissions:
  contents: read
  security-events: write   # upload-sarif에 필요합니다

steps:
  - uses: bomlens/bomlens-portal/actions/scan@v0.33.0
    id: sca
    with:
      api-url: https://<your-host>
      api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
      project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
      sarif-file: bomlens-portal.sarif

  - uses: github/codeql-action/upload-sarif@v3
    # `always()`가 중요합니다. 게이트가 실패하면 액션이 0이 아닌 값으로 끝나므로,
    # 이것이 없으면 보고할 것이 가장 많은 순간에 업로드를 건너뜁니다.
    # 두 번째 조건은 파일이 기록되지 않았을 때(예를 들어 스캔이 실패하거나
    # 시간이 초과됐을 때) 업로드를 건너뜁니다.
    if: always() && steps.sca.outputs.sarif-file != ''
    with:
      sarif_file: ${{ steps.sca.outputs.sarif-file }}
```

알아 두면 좋은 동작이 셋 있습니다.

- **파일은 exit-code 모드에서만 기록합니다.** status 모드에서는 액션이 게이트
  결과를 읽지 않으므로 파일을 기록하지 않고 `sarif-file`도 비어 있습니다. 게이트를
  읽기 전에 스캔이 실패하거나 시간이 초과된 경우도 같습니다.
- **게이트가 통과해도 파일을 씁니다.** 앞서 올린 경보가 해소됐다는 것을 코드
  스캐닝이 아는 방법이 결과가 비어 있는 실행 하나뿐입니다. 통과했다고 업로드를
  건너뛰면 이미 고친 경보가 브랜치에 계속 남습니다.
- **suppressed 결과는 빠집니다.** 게이트는 그것을 세는데도 그렇습니다. 억제는
  팀이 이미 내린 판단이고, 그것을 경보로 다시 올리는 것은 검토자에게 스캐너를
  무시하도록 가르치는 일입니다. 게이트가 반대로 세는 것도 의도한 것입니다.
  "보지 않기로 했다"는 릴리스를 내보내도 되는지에 대한 답이 아니기 때문입니다.
- **심각도는 SARIF의 세 단계로 옮깁니다.** SARIF에는 critical이 없어서 critical과
  high가 모두 `error`로 갑니다. 정확한 심각도는 경보 본문에 남고, GitHub이 정렬에
  쓰는 것은 숫자 값인 `security-severity`입니다.

#### 승인된 예외 {#sarif-exceptions}

조직의 [`gate_reflects_exceptions`](../reference/gate-result-checks.md#exceptions-in-gate)가
켜져 있으면, 승인된 예외 때문에 게이트가 세지 않은 critical 결과가 문서에서 빠집니다. EPSS나 KEV
규칙이 여전히 막는 결과는 남습니다. 실행(run)의 `properties`에는 게이트 판정과,
예외 때문에 게이트가 세지 않은 critical 결과의 수(`releasedByException`)가 들어갑니다.
PR 코멘트에 적히는 건수와 같습니다. 게이트는 suppressed 결과도 세지만 문서에는 원래
싣지 않으므로, 이 수는 문서에서 빠진 결과 수보다 클 수 있습니다.

```json
"properties": {
  "gate": "pass",
  "releasedByException": 1,
  "scanId": "5b0c0c8e-7a52-4c55-9b8e-0a5f3f1d2c11",
  "currentResult": true
}
```

`scanId`는 문서가 기술하는 스캔이며 스캔이 없으면 빠집니다. `currentResult`는 그 스캔이
프로젝트의 현재 결과이거나 요청에 준 `ref`의 현재 결과인지를 나타냅니다. 지난 `scan_id`를
주면 200과 `"currentResult": false`로 답합니다. 문서를 올리는 일은 빌드 판정이 아니기
때문입니다. 두 속성은 어떤 이름이든 받는 SARIF 2.1.0 스키마의 속성 모음(property bag)에
들어갑니다. GitHub 문서는 유효한 2.1.0 파일을 모두 받고 그중 지원하는 속성만 쓴다고
밝힙니다.

- 예외가 철회되거나 만료되면 다음 문서에 같은 지문으로 결과가 다시 들어갑니다. BomLens
  Portal이 보장하는 것은 여기까지입니다.
- GitHub의 동작은 GitHub 문서를 근거로 예상한 것이며 실제 업로드로 확인하지 않았습니다.
  업로드에서 사라진 결과의 경보는 닫히면서 예외가 아니라 **fixed**로 표시되고, 결과가 다시
  나오면 다시 열리며, 실행의 `properties`는 화면에 나오지 않을 것으로 봅니다. 예외 내역과
  사유, 승인자는 BomLens Portal에서 확인하세요.
- SARIF `suppressions`로 표시하지 않고 결과를 빼는 이유는, GitHub이 지원한다고 밝힌 속성에
  이 항목이 없기 때문입니다. 표시만 하면 게이트는 통과했는데 경보는 열린 채로 남습니다.

문서는 워크플로가 도는 브랜치를 기술하며 게이트 판정과 같은 방식으로 해석하므로,
Pull Request의 경보는 main이 아니라 그 PR 자신의 것입니다.

SARIF 도구 이름은 `BomLens Portal`이고, 경보마다 지문은
`partialFingerprints.bomlensPortalFindingId`에 들어갑니다. 0.26.0까지는 도구
이름이 `TRUSCA`, 키가 `truscaFindingId`였습니다. 코드 스캐닝은 도구마다 분석을
따로 두므로, 업그레이드한 뒤에는 새 도구가 옛 도구 옆에 나타나고 옛 경보는 그
이름으로 더는 업로드되지 않아 열린 채로 남습니다. 새 이름으로 첫 업로드가 들어온
뒤 옛 분석을 지우세요. 코드 스캐닝의 **Tool status** 화면에서 `TRUSCA`를 골라
그 구성을 삭제하거나 REST API를 씁니다. 옛 분석 목록은
`GET /repos/{owner}/{repo}/code-scanning/analyses?tool_name=TRUSCA`로 조회하고,
하나씩 `DELETE /repos/{owner}/{repo}/code-scanning/analyses/{analysis_id}`로
지웁니다. 한 묶음의 마지막 분석은 `confirm_delete` 파라미터도 필요합니다. 도구 이름이나
지문 키를 비교하는 규칙이나 스크립트도 새 이름으로 바꿔야 합니다.

### EPSS로 빌드 게이팅 (선택)

빌드 게이트는 기본적으로 Critical CVE, 금지 라이선스, 악성 패키지 표시를 평가합니다. 여기에 EPSS 차원을 더하면 악용 예측 확률이 높은 CVE가 **Critical이 아니어도** 빌드를 실패시킬 수 있습니다 — 가장 공격받기 쉬운 소수의 결과를 잡는 데 유용합니다.

이 값은 워크플로 입력이 아니라 포털에서 정합니다. **정책** 화면의 **빌드 게이트** 영역에서 조직 전체 또는 팀 하나의 악용 예측 임계값을 설정하세요. 값을 정하지 않은 팀은 값을 정한 가장 가까운 상위 그룹을 따르고, 그런 그룹이 없으면 조직 설정을 따릅니다. 환경변수 `GATE_EPSS_THRESHOLD`는 배포 기본값이며, 정책이 임계값을 정하지 않은 곳에 쓰입니다. `.env`에서 이 값을 바꾼 뒤에는 `docker-compose stop backend`, `docker-compose rm -f backend`, `docker-compose up -d backend`로 백엔드 컨테이너를 다시 만드세요. **기본은 비활성**입니다. 둘 다 설정하지 않으면 위의 기본 조건만 빌드를 막습니다.

<!-- docs-uat: id=gha-epss-threshold-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# 배포 기본값. 포털의 .env(CI 워크플로가 아님), 0~1 사이 값:
GATE_EPSS_THRESHOLD=0.5
```

임계가 설정되면 미해결 결과 중 `epss_score >= GATE_EPSS_THRESHOLD`인 것이 있을 때도 게이트가 실패합니다. 게이트 결과에는 추가 필드 `epss_gate_count`(위반 결과 수)와 `epss_threshold`(구성된 값)가 실리며, action은 `epss-gate-count`를 [출력](#출력)으로 노출합니다. EPSS 값이 없는 결과는 게이트를 트리거하지 않습니다(누락된 score는 `>=`를 만족할 수 없음). 전체 레퍼런스는 [`GATE_EPSS_THRESHOLD`](../reference/env-variables.md#build--policy-gate), 개념은 [EPSS — 악용 확률](../user-guide/vulnerability-signals.md#epss--exploitation-probability) 참고.

#### 임계를 평가할 수 없을 때

`epss_gate_count`는 임계를 넘는 것이 없을 때도 `0`이고 점수가 매겨진 것이 하나도
없을 때도 `0`인데, 둘은 같은 결과가 아닙니다. EPSS 값은 **기본값이 꺼짐**인 일간
동기화(`EPSS_REFRESH_ENABLED`)가 채웁니다. 그래서 한 번도 켠 적이 없는 배포나
미러에 닿지 못하는 배포에서는 모든 미해결 결과의 점수가 NULL이고, 설정한 임계가
아무것도 판정하지 못합니다. 이 사실을 보고하기 전에는 그 상태가 빌드 통과로
보였습니다.

어느 경우인지는 `epss-outcome` [출력](#출력)이 알려 주고, action은 `no_data`와
`partial`에 대해 작업 요약 행과 경고 어노테이션을 남깁니다. 판정을 어떻게 할지는
포털의 `GATE_EPSS_ON_MISSING_DATA`가 정합니다.

<!-- docs-uat: id=gha-epss-on-missing-data kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# 기본값. 판정하지 못한 EPSS 축은 빌드를 통과시킵니다. 이 옵션이 생기기 전에
# 모든 배포가 하던 동작입니다.
GATE_EPSS_ON_MISSING_DATA=allow

# 대신 빌드를 실패시킵니다. 설정한 임계가 조용히 무시되지 않습니다.
GATE_EPSS_ON_MISSING_DATA=block
```

`block`은 `no_data`에만 적용됩니다. `partial`에는 의도적으로 적용하지 않습니다.
EPSS는 모든 CVE에 점수를 매기지 않아 동기화가 정상이어도 빈 자리가 생기는데, 흔한
상태에서 발화하는 옵션은 아무도 켜 둘 수 없고, 꺼 둔 안전장치는 아무것도 지키지
않기 때문입니다.

### 태그 핀

릴리스 태그는 지금은 커밋 하나를 가리키지만 태그는 옮기거나 지울 수 있습니다.
재현성이 필요하면 커밋 자체에 고정하세요. 태그가 가리키는 커밋은 이 명령으로 확인합니다.

<!-- docs-uat: id=gha-commit-of-a-tag kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
git ls-remote https://github.com/bomlens/bomlens-portal 'refs/tags/<tag>^{}'
```

```yaml
- uses: bomlens/bomlens-portal/actions/scan@c119e9d861d077a799b7967eabe5cf1c38a015af  # v0.33.0
```

## ref가 하는 일 {#how-the-ref-becomes-a-retention-key}

액션은 워크플로의 ref를 스캔 metadata로 자동 전달합니다. push에서는 `github.ref`(`refs/heads/<branch>`)를 보냅니다. 풀 리퀘스트에서는 두 게이트 모드 모두 풀 리퀘스트의 브랜치인 `refs/heads/<head 브랜치>`를 보냅니다. 포크에서 온 풀 리퀘스트는 저장소에 브랜치가 없으므로 `refs/pull/<n>/head`로 보냅니다. 브랜치 이름에 영문자, 숫자, `. _ / + -` 외의 문자가 있을 때도 같습니다. 이 값은 두 가지 일을 합니다.

포털이 이 ref를 체크아웃합니다. 워커가 보낸 ref를 가져와 그 트리를 스캔하므로, 풀 리퀘스트의 스캔은 병합한 뒤의 상태가 아니라 브랜치에 있는 그대로의 의존성을 봅니다. GitHub가 만드는 병합 커밋(`refs/pull/<n>/merge`)은 스캔하지 않습니다. 워커가 스캔을 집어들 시점에 그 ref가 사라졌다면(대기 중에 머지되거나 force-push된 경우) 기본 브랜치로 넘어가고 `metadata.ref_fallback`에 그 사실을 기록합니다. 그 스캔은 풀 리퀘스트에 관한 결과가 아니므로 풀 리퀘스트의 잡은 실패합니다.

보존 키이기도 합니다. 포털은 ref를 정규화하고(`refs/heads/main` → `main`, `refs/pull/12/head` → `pr-12`) `(project, 정규화된 ref)`로 스캔을 묶습니다. 키별로 가장 최근 성공 스캔이 살아 있고 이전 것을 대체합니다.

이를 위해 설정할 것은 없습니다. `push`와 `pull_request`에서 액션을 실행하면 브랜치마다 현재 스캔이 하나씩 유지되고, 그 브랜치의 풀 리퀘스트도 이 스캔을 함께 씁니다. push 한 번에 두 이벤트가 모두 시작되면 나중 잡은 이미 실행 중인 스캔의 결과를 씁니다. 다른 커밋의 스캔이 실행 중이면 끝나기를 기다렸다가 자기 스캔을 시작합니다. 스캔을 영구 보존하려면(태그 릴리스용) `release` 입력을 지정하십시오. 전체 모델과 release 면제는 [스캔 보존](../admin-guide/scan-retention.md) 페이지에서 다룹니다.

## PR 코멘트는 어떻게 게시되나

PR 코멘트는 워크플로가 아니라 **포털이 서버 측에서** 게시합니다. 액션은 결과를 업로드하지 않습니다. 게이트를 읽고 나면 포털에 그 스캔의 보고서 게시를 요청하고(`POST /v1/scans/{scan-id}/post-pr-comment`), 포털이 환경에 저장된 GitHub PAT(`GITHUB_TOKEN` 또는 `TRUSTEDOSS_GITHUB_TOKEN`)를 사용해 `https://api.github.com`을 직접 호출합니다. 워크플로는 절대로 `secrets.GITHUB_TOKEN`을 포털로 전달하지 않습니다. [GitHub App 연결](../admin-guide/github-app.md)은 커밋 상태에 쓰이고 이 코멘트에는 쓰이지 않습니다.

코멘트는 멱등합니다. 같은 PR에서 워크플로를 다시 실행하면 기존 코멘트가 그 자리에서 갱신됩니다. 포털은 코멘트 본문의 마커 `<!-- trustedoss-sca-bot -->`로 이를 찾습니다. 찾는 범위가 PR의 최근 코멘트 500개까지라, 그보다 긴 스레드에서는 갱신 대신 새 코멘트를 답니다.

코멘트는 프로젝트의 **Git URL**에 적힌 저장소에 답니다. 다른 저장소에서 워크플로를 실행했거나 프로젝트에 Git URL이 없으면 포털은 `422`로 답합니다. `PR_COMMENT_REPOSITORIES`에서 프로젝트의 그룹에 그 저장소를 허용하지 않은 때도 `422`이며, 목록이 비어 있으면 모두 거절합니다. [토큰으로 코멘트할 수 있는 저장소](../admin-guide/vcs-connections.md#comment-repositories)를 참고하세요.

승인된 예외로 풀린 결과를 코멘트에 어떻게 적는지는 [승인된 예외](gate-mode.md#exceptions)에서 설명합니다.

## 브랜치 보호

모든 PR에 SCA를 강제하려면:

1. **Settings → Branches → Branch protection rules → Add rule**.
2. Branch name pattern — `main`.
3. **Require status checks to pass before merging** 체크.
4. 위 워크플로의 잡 이름 `sca`를 검색해 체크.
5. 저장.

이제 SCA 체크가 pending이거나 실패 중이면 PR을 머지할 수 없습니다. 필수 검사로 쓸 때는 [`pin-commit: 'true'`](gate-mode.md#pinning)를 권합니다. 검사가 보고되는 커밋을 정확히 판정합니다.

## 트러블슈팅

### "Polling scan status"에서 잡이 타임아웃

worker가 과부하이거나(`poll-timeout-seconds`를 늘려보세요) 스캔이 정말 멎어 있을 수 있습니다. 포털 UI에서 해당 스캔을 열어 라이브 로그를 확인하세요.

타임아웃은 기다리기를 멈출 뿐 스캔을 멈추지 않습니다. 포털은 계속 돌리고 있습니다. 그래서 워크플로를 바로 다시 실행하면 새 스캔을 만드는 대신 그 스캔에 붙어 기다리고, 끝나는 즉시 완료됩니다.

### "Attaching to the scan already running for this ref"

오류가 아닙니다. 포털은 `(project, ref)` 하나당 진행 중인 스캔을 하나만 허용하므로, 자기 커밋이 이미 스캔되고 있으면 실패하는 대신 그 스캔을 기다립니다.

흔한 원인은 이 워크플로의 이전 실행입니다. `cancel-in-progress: true`는 러너를 취소하지만 그 러너가 띄운 스캔은 서버에서 계속 돌기 때문에, 새로 뜬 실행이 아무도 지켜보지 않는 스캔과 부딪힙니다. 붙어서 기다리면 이 상황이 평범한 대기로 바뀝니다.

### "This ref is being scanned at another commit"

실행 중인 스캔이 같은 ref의 다른 커밋을 읽고 있거나, 어느 커밋인지 아직 알 수 없는 상태입니다. 잡은 ref가 빌 때까지 기다린 뒤 자기 커밋을 스캔합니다. `poll-timeout-seconds`보다 오래 걸리면 실패합니다. 다른 스캔이 끝난 뒤 다시 실행하거나 제한을 늘리세요.

### 트리거가 레이트 리밋에 걸림 (`429`)

action은 `Retry-After`를 존중해 최대 네 번까지 다시 시도한 뒤 실패합니다. 보통은 API 키 하나를 여러 저장소에서 함께 쓰는 것이 원인입니다. 제한은 Key 단위이므로 저장소마다 Key를 따로 발급하세요.

### action에서 `403 Forbidden`

응답 본문의 `detail`이 아래 세 원인 중 어느 것인지 알려 줍니다.

- **키가 읽기 전용입니다.** 키는 기본이 읽기 전용이고 스캔을 시작하는 일은 무언가를 바꾸는 요청입니다. "이 키가 할 수 있는 일"을 "읽기·쓰기"로 한 새 키를 발급하세요.
- **키의 스코프가 프로젝트를 포함하지 않습니다.** 해당 프로젝트에 바인딩된 스코프 `project`(권장)로 재발급하거나, 팀의 모든 프로젝트에 도달해야 한다면 스코프 `team`으로 발급하세요. 프로젝트가 해당 스코프 팀에 속하는지 확인하세요.
- **키를 발급한 사용자의 역할이 부족합니다.** 키는 발급자의 역할로 동작하며, 스캔을 시작하려면 프로젝트가 속한 그룹에서 `developer` 이상이어야 합니다.

[API keys](../admin-guide/api-keys.md)를 참고하세요.

### PR 코멘트가 표시되지 않음

다섯 가지 가능성:

- 워크플로가 `pull_request`가 아닌 `push`로 트리거됨 — PR 이벤트만 코멘트를 받음.
- 포털의 `GITHUB_TOKEN` / `TRUSTEDOSS_GITHUB_TOKEN` 환경변수가 없거나 만료됐거나, 대상 저장소의 풀 리퀘스트에 쓰기 권한이 없습니다. 코멘트는 워크플로의 `GITHUB_TOKEN`이 아니라 포털이 자기 자격 증명으로 게시하므로, 잡에 권한을 더 줘도 달라지지 않습니다. 운영자가 포털 `.env`의 토큰을 교체하거나 기간을 늘린 뒤 `docker-compose stop backend`, `docker-compose rm -f backend`, `docker-compose up -d backend`로 백엔드 컨테이너를 다시 만드세요.
- 포털에 전달된 PR 번호가 잘못됐거나 비어 있습니다. action은 이 값을 `github.event.pull_request.number`에서 읽는데, `pull_request` 이벤트가 아니면 비어 있습니다.
- 프로젝트의 **Git URL**이 비어 있거나, 저장소 이름이 바뀐 경우처럼 다른 저장소를 가리킵니다. 프로젝트 설정에서 고치세요.
- 포털의 `PR_COMMENT_REPOSITORIES`가 프로젝트의 그룹에 그 저장소를 허용하지 않습니다. 작업 로그에 `Repository Not Allowed`와 그룹 id가 나오며, 포털 관리자가 [목록에 추가합니다](../admin-guide/vcs-connections.md#comment-repositories).

### chore PR에서 건너뛰고 싶음

`sca`를 필수 검사로 지정했다면([브랜치 보호](#브랜치-보호) 참고) 트리거의 `paths-ignore`나 `paths`로 건너뛰지 마세요. 시작하지 않은 워크플로는 검사를 보고하지 않으므로 필수 검사가 대기 상태로 남아 PR을 병합할 수 없습니다. 워크플로는 항상 실행하고 스캔 스텝만 건너뛰게 하세요. 스텝이 모두 건너뛰어진 잡은 통과로 보고됩니다.

```yaml
on:
  pull_request:
  push:
    branches: [main]

jobs:
  sca:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: 문서 밖의 파일이 바뀌었는지 확인
        id: changed
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          scan=true
          if [ "${GITHUB_EVENT_NAME}" = "pull_request" ]; then
            files=$(git diff --name-only "origin/${BASE_REF}...HEAD")
            if ! printf '%s\n' "${files}" | grep -qvE '^docs/|\.md$|^$'; then
              scan=false
            fi
          fi
          echo "scan=${scan}" >> "$GITHUB_OUTPUT"
      - name: BomLens Portal SCA scan
        if: steps.changed.outputs.scan == 'true'
        uses: bomlens/bomlens-portal/actions/scan@v0.33.0
        with:
          api-url: https://<your-host>
          api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
          project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
```

필수 검사가 없다면 트리거의 경로 필터만으로 충분합니다.

## 함께 보기

- [GitLab CI](./gitlab-ci.md)
- [Jenkins](./jenkins.md)
- [Webhooks](./webhooks.md) — Action 이외의 push 자동화
- [API keys](../admin-guide/api-keys.md)
- [스캔 보존](../admin-guide/scan-retention.md) — 브랜치별·PR별 스캔이 보존·회수되는 방식
