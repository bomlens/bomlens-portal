---
id: gitlab-ci
title: GitLab CI
description: include 가능한 templates/gitlab-ci.yml로 BomLens Portal을 GitLab CI에 연결합니다 — 트리거·폴링·게이트·코멘트.
sidebar_label: GitLab CI
---

# GitLab CI

포털은 GitHub Action을 미러링하는 `include` 가능한 GitLab CI 템플릿을 제공합니다 — 스캔을 트리거하고 최종 상태까지 폴링한 다음 빌드 게이트를 평가합니다. 템플릿은 단일 잡이며, 어떤 필드든 확장하거나 오버라이드할 수 있습니다.

:::note MR 코멘트에는 포털 설정이 필요합니다
템플릿이 SCA 보고서를 머지 요청 노트로 답니다. 그러려면 포털에 다음을 설정해야
합니다.

- `GITLAB_TOKEN` 입니다. 스캔 대상 프로젝트에 노트를 쓸 수 있는 토큰이어야 합니다.
  배포 단위라서 포털은 어디서나 하나의 신원으로 코멘트합니다.
- 자체 호스팅이라면 `GITLAB_API_BASE` 입니다. 기본값이
  `https://gitlab.com/api/v4` 이고, 자체 호스팅은
  `https://gitlab.example.com/api/v4` 형태입니다.

- `PR_COMMENT_REPOSITORIES` 입니다. GitLab 프로젝트나 그룹마다 그곳에 코멘트할 수 있는
  포털 그룹을 짝지어 적습니다. 비어 있으면 노트를 게시하지 않습니다.
  [토큰으로 코멘트할 수 있는 저장소](../admin-guide/vcs-connections.md#comment-repositories)를 봅니다.

노트는 `GITLAB_API_BASE`의 호스트에서 프로젝트의 **Git URL**에 적힌 저장소에
답니다. 다른 저장소이거나 프로젝트에 Git URL이 없으면 포털은 `422`로 답하고, 작업
로그에 이유가 나옵니다. 프로젝트가 같은 GitLab의 다른 호스트 이름으로 클론한다면 그
이름들을 `GITLAB_HOST_ALIASES`에 쉼표로 구분해 적습니다
(`gitlab.example.com,git.internal.example`). 다른 GitLab 서버는 적지 마세요. 그
서버의 프로젝트를 이 GitLab에서 경로가 같은 프로젝트로 취급하게 됩니다. 포트는
비교하지 않으므로 한 호스트에서 도는 GitLab 두 대는 구분하지 않습니다.

그 인스턴스가 사내 인증기관의 인증서를 쓴다면 이 호출도 다른 모든 외부 호출과 같은
방식으로 검증합니다. [사설 인증기관](../admin-guide/private-ca.md)을 봅니다.
:::

:::note 대상 독자
GitLab CI/CD를 사용하는 GitLab 프로젝트를 운영하는 엔지니어. 포털용 API 키가 필요합니다 — [API keys](../admin-guide/api-keys.md) 참고.
:::

## 빠른 시작

템플릿의 기본값인 종료 코드 모드로 시작하십시오. 게이트가 실패하면 잡이 실패하고, 어느
포털에서나 동작합니다. 포털이 커밋 상태를 대신 게시하는 커밋 상태 모드는 v0.31.0부터
쓸 수 있고, 필요한 포털 설정은 기본적으로 꺼져 있습니다.

### 종료 코드 모드 {#quick-start-exit-code}

게이트가 실패하면 잡이 실패합니다. `TRUSTEDOSS_GATE_MODE`를 설정하지 않았을 때 템플릿이
이렇게 동작합니다.

`<your-host>`를 포털의 주소로 바꾸십시오.

<!-- docs-uat: id=gitlab-quickstart-pipeline kind=manual tier=manual -->
```yaml
# .gitlab-ci.yml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

variables:
  TRUSTEDOSS_API_URL: 'https://<your-host>'
  TRUSTEDOSS_PROJECT_ID: '<프로젝트 UUID>'
  # TRUSTEDOSS_API_KEY는 masked CI/CD 변수입니다 — 여기에 절대 적지 마세요.
```

베이스 템플릿은 hidden입니다 — 직접 만든 잡에서 extend해 materialize해야 하며, 베이스를 extend하지 않는 파이프라인은 SCA를 자동 트리거하지 않습니다. 다음과 같은 잡을 추가하세요.

```yaml
sca:
  extends: .trustedoss-sca
```

### 커밋 상태 모드 {#quick-start-status}

v0.31.0부터 쓸 수 있습니다. 그 전의 템플릿에는 이 설정이 없어 값을
넣어도 종료 코드 모드로 동작하고 상태를 게시하지 않습니다. 포털에는 `GATE_VERDICTS_ENABLED`와 `COMMIT_PINNED_SCANS_ENABLED`가 켜져 있고
저장소에 상태를 게시할 수 있는 코드 호스트 연결이 있어야 합니다. 포털 관리자에게
확인하십시오.

이 기능이 있는 템플릿에서는 변수 하나로 모드를 고릅니다.

```yaml
variables:
  # 파이프라인 전체에 둡니다. 그래야 SARIF 업로드 잡도 같은 커밋을 기록합니다.
  TRUSTEDOSS_GATE_MODE: status
```

그러면 BomLens Portal이 `CI_COMMIT_SHA`에 커밋 상태를 게시합니다. [병합 결과
파이프라인](gate-mode.md#merged-results)을 쓰는 프로젝트에서 소스 스캔에 이 모드를
쓰려면 0.31.1과 그 릴리스의 템플릿이 필요합니다.

커밋 상태 모드의 잡은 판정과 상관없이 통과하므로, 1번부터 3번까지 마치기 전에는 아무것도
막지 않습니다. 종료 코드 잡을 그대로 두고 다음 순서로 바꾸십시오.

1. 프로젝트의 병합 설정에서 **Pipelines must succeed**를 켜고 **Skipped pipelines are
   considered successful**를 끕니다. 앞의 설정이 없으면 종료 코드 잡도 병합을 막지 못합니다.
2. 종료 코드 잡 옆에 판정을 요청하는 단계를 추가합니다([전환 절차 3번](../admin-guide/merge-gate-operations.md#rollout)).
   그러면 모든 파이프라인이 상태를 게시하고, 병합은 종료 코드 잡이 계속 막습니다.
3. GitLab에는 필수 상태 목록이 없으므로, 포털 관리자에게 대기 상태와 파이프라인 웹훅
   설정을 요청합니다. 대기 상태가 없으면 판정을 요청하지 않은 파이프라인도 병합할 수
   있습니다.
4. 그다음에 잡을 커밋 상태 모드로 바꾸고 추가했던 단계를 없앱니다.

절차는 [호스트에서 상태를 필수로 지정하기](../admin-guide/merge-gate-operations.md#require-gitlab)에,
잡의 동작은 [커밋 상태 모드](gate-mode.md)에 있습니다.

## 셋업

### 1. API 키 생성
<span id="1-api-key-생성"></span>


포털에서 **통합** 화면의 **API 키 생성**을 누릅니다. 이 파이프라인이 스캔할 프로젝트에 `project` scope로 묶거나, 팀이 소유한 모든 프로젝트를 덮으려면 `team`을 고르세요. "이 키가 할 수 있는 일"은 "읽기·쓰기"로 설정하세요. 스캔을 실행하는 동작이라 기본값인 읽기 전용 키는 거부됩니다. 그 외에는 발급자의 역할을 그대로 물려받습니다. [API keys](../admin-guide/api-keys.md) 참고.

### 2. masked CI/CD 변수로 Key 저장

GitLab 프로젝트에서 **Settings → CI/CD → Variables → Add variable**.

- Key — `TRUSTEDOSS_API_KEY`
- Value — 전체 Key(`tos_<prefix>_<secret>`)
- Type — `Variable`
- Flags — **Masked**(yes), **Protected**(이 키를 쓰는 파이프라인이 모두 보호된 ref에서 돌 때만. MR 파이프라인은 보통 그렇지 않습니다)
- Environment scope: 기본값 `*`로 두면 항상 동작합니다. Key를 받는 잡을 제한하려면 템플릿이 선언한 환경 `trusca-upload`를 지정합니다(이름은 제품 이름이 바뀌기 전의 것입니다). 이 값은 0.26.0 이상의 템플릿에서만 쓸 수 있으며 이 문서의 include도 해당합니다. 0.25.0 이하에서는 `*`로 두십시오. 범위를 지정하면 잡이 Key를 받지 못합니다

masked 플래그는 잡 로그에 Key가 그대로 노출되는 것을 막습니다.

`trusca-upload` 범위를 지정하면 그 환경을 선언한 잡만 Key를 받습니다. `.trustedoss-sca`는 이 환경을 `action: access`로 선언하며, 배포 기록은 생기지 않습니다. 기본 범위(`*`)도 그대로 동작하고, 이때는 파이프라인의 모든 잡이 Key를 받습니다. 환경 범위를 지정한 변수는 `rules:`에서 보이지 않습니다. Key 변수를 조건으로 쓰는 잡은 조건을 바꿔야 하며, 바꾸지 않으면 파이프라인에서 빠집니다. 환경 범위는 브랜치에서 `.gitlab-ci.yml`을 고칠 수 있는 사람을 막지 못합니다. 그 사람은 환경을 선언해 Protected가 아닌 Key를 읽을 수 있습니다. SARIF 업로드와 두 번째 Key는 [SARIF 결과 업로드](./sarif-upload.md#gitlab-ci)를 보세요.

### 3. URL과 프로젝트 ID 설정

`TRUSTEDOSS_API_URL`과 `TRUSTEDOSS_PROJECT_ID`는 다음 중 하나에 둘 수 있습니다.

- `.gitlab-ci.yml`의 `variables:`(읽기 권한자에게 보임).
- 또는 CI/CD 변수(여러 환경을 운영한다면 더 나은 선택).

어느 쪽이든 `TRUSTEDOSS_API_KEY`만 masked여야 합니다.

## 변수

| 변수 | 필수 | 기본값 | 설명 |
|---|---|---|---|
| `TRUSTEDOSS_API_URL` | yes | — | 포털 base URL. |
| `TRUSTEDOSS_API_KEY` | yes | — | API 키(masked CI/CD 변수). |
| `TRUSTEDOSS_PROJECT_ID` | yes | — | 프로젝트 UUID. |
| `TRUSTEDOSS_SCAN_KIND` | no | `source` | `source` 또는 `container`. |
| `TRUSTEDOSS_IMAGE_REF` | `container`일 때 | — | 포털이 받아 올 이미지입니다. 예: `registry.example.com/acme/api:1.4.0`. 잡이 실행되기 전에 푸시해 두세요. |
| `TRUSTEDOSS_RELEASE` | 아니요 | (없음) | 스캔의 [릴리스 라벨](../admin-guide/scan-retention.md#release-label-from-ci)입니다. 영문자, 숫자, `.`, `_`, `/`, `-`만 최대 100자이며 그 밖은 `422`로 거절합니다. 라벨이 붙은 스캔은 보존 정리가 지우지 않으므로(팀 관리자는 삭제할 수 있습니다) 릴리스 빌드에만 지정하십시오. 예: `$CI_COMMIT_TAG`. 0.32.0부터입니다. |
| `TRUSTEDOSS_FAIL_ON_GATE` | no | `true` | `false`(대소문자 무관)일 때만 권고 모드입니다. 게이트가 실패해도 잡은 계속되고 그 사실을 출력합니다. 그 밖의 값은 게이트 실패 시 1로 종료합니다. |
| `TRUSTEDOSS_POLL_TIMEOUT` | no | `1800` | 최종 상태까지 기다리는 최대 초. |
| `TRUSTEDOSS_POLL_INTERVAL` | no | `30` | 폴링 간격(초). |
| `TRUSTEDOSS_GATE_MODE` | no | `exit_code` | `exit_code`는 게이트가 실패하면 1로 끝납니다. `status`는 BomLens Portal에 `CI_COMMIT_SHA`의 커밋 상태 게시를 요청하고, 게시하지 못했을 때만 1로 끝납니다. 파이프라인 전체에 설정합니다. [커밋 상태 모드](gate-mode.md)를 보세요. |
| `TRUSTEDOSS_PIN_COMMIT` | no | `false` | `true`이면 exit_code 모드의 스캔도 브랜치 대신 `CI_COMMIT_SHA`를 정확히 체크아웃합니다. |
| `TRUSTEDOSS_UPLOAD_BUILT_COMMIT` | no | `false` | `true`이면 exit_code 모드의 SARIF 업로드 잡도 status 모드처럼 머지 요청의 소스 브랜치 헤드 대신 `CI_COMMIT_SHA`를 기록합니다. 파이프라인 전체에 설정합니다. [SARIF 업로드](sarif-upload.md#gitlab-ci)를 참고하십시오. |
| `TRUSTEDOSS_VERDICT_TIMEOUT` | no | `600` | status 모드에서 게이트가 아직 실행 중일 때 기다리는 최대 초. |
| `TRUSTEDOSS_POST_MR_COMMENT` | no | `true` | `true`이면 머지 요청 파이프라인에서 SCA 보고서를 머지 요청 노트로 답니다. 포털에 `GITLAB_TOKEN`이 필요합니다(페이지 맨 위 안내 참고). 다른 값이면 이 단계를 건너뜁니다. |

게이트 결과의 `gate` 값은 `pass` 또는 `fail`입니다. 그 밖의 값이 오면 판정을 기록하기 전에 `FATAL:` 줄을 남기고 종료 코드 1로 작업을 멈춥니다. 게이트 엔드포인트가 예상하지 못한 HTTP 상태를 돌려줄 때와 같은 처리이고, `TRUSTEDOSS_FAIL_ON_GATE`가 `false`여도 마찬가지입니다. 템플릿이 읽지 못한 판정을 통과로 다루지 않기 위해서입니다.

## 레시피

### Advisory 모드

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

variables:
  TRUSTEDOSS_API_URL: 'https://<your-host>'
  TRUSTEDOSS_PROJECT_ID: '<프로젝트 UUID>'
  TRUSTEDOSS_FAIL_ON_GATE: 'false'

sca:
  extends: .trustedoss-sca
```

잡은 green을 유지하고 MR 노트는 그대로 게시됩니다.

<span id="보호된-브랜치에서만-실행"></span>

### 보호된 브랜치와 머지 요청에서만 실행

include한 잡의 rules를 오버라이드합니다. 이 잡을 확장하는 잡이 있어야 실행됩니다.

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

sca:
  extends: .trustedoss-sca
  rules:
    - if: '$CI_COMMIT_REF_PROTECTED == "true"'
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
```

두 번째 규칙은 모든 머지 요청 파이프라인에서도 스캔을 실행합니다. 보호된 브랜치만 스캔하려면 이 규칙을 빼세요.

### 컨테이너 스캔을 별도 잡으로

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

trustedoss:scan-container:
  extends: .trustedoss-sca
  variables:
    TRUSTEDOSS_SCAN_KIND: 'container'
    TRUSTEDOSS_IMAGE_REF: '$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA'
```

컨테이너 스캔에는 `TRUSTEDOSS_IMAGE_REF`가 필수입니다. 없으면 잡이 요청을 보내기 전에 `FATAL: TRUSTEDOSS_SCAN_KIND is 'container' but TRUSTEDOSS_IMAGE_REF is empty.`로 멈춥니다. 이미지는 포털이 직접 받아 오므로 앞선 잡에서 푸시해 두고, 포털이 그 레지스트리를 읽을 수 있어야 합니다.

### 태그 핀

재현 가능한 파이프라인을 위해 `include` URL을 `main`이 아닌 릴리스 태그(`v0.32.0`)에 고정하세요.

## 템플릿 해부 (고급)

러너가 `include`를 위해 GitHub에 도달하지 못한다면 템플릿을 자기 저장소에 복사해 그 복사본을 include하세요.

```yaml
include:
  - local: 'ci/trustedoss-sca.yml'   # templates/gitlab-ci.yml의 복사본

sca:
  extends: .trustedoss-sca
```

템플릿은 [`templates/gitlab-ci.yml`](https://github.com/bomlens/bomlens-portal/blob/main/templates/gitlab-ci.yml)입니다. 잡을 직접 작성하지 말고, 사용하는 릴리스 태그의 파일 전체를 복사하세요. 폴링, 게이트, 머지 요청 노트, 폴링 중 네트워크 단절, masked 토큰 회전 같은 엣지 케이스를 이미 다루고 있어 다시 구현할 필요가 없습니다. 이 파일은 숨은 잡 `.trustedoss-sca`를 정의하며(`image`, `environment`, `before_script`, `script`, `rules`), 여러분의 잡이 이를 확장합니다.

## ref가 보존 키가 되는 방식 {#how-the-ref-becomes-a-retention-key}

템플릿은 파이프라인의 ref를 전체 이름으로 스캔 metadata에 담아 전달합니다. 브랜치 파이프라인에서는 `refs/heads/<브랜치>`, `merge_request_event`에서는 `refs/heads/<소스 브랜치>`, 태그 파이프라인에서는 `refs/tags/<태그>`입니다. 포크에서 온 머지 요청에서는 소스 브랜치의 이름만 보내고, 이름이 `refs/`로 시작하면 `refs/merge-requests/<IID>/head`를 보냅니다. 이때 커밋 상태 판정 요청에는 ref를 넣지 않습니다. 포털은 그 ref를 정규화하고(`refs/heads/main` → `main`, `refs/merge-requests/7/head` → `mr-7`, 이름만 온 값은 그대로 통과) `(project, 정규화된 ref)`를 보존 키로 사용합니다. 키별로 가장 최근 성공 스캔이 살아 있고 이전 것을 대체합니다.

워커가 체크아웃하는 것도 이 ref입니다. 그래서 스캔은 저장소의 기본 HEAD가 아니라 그 브랜치의 코드를 봅니다. 워커가 시작할 시점에 그 ref가 사라졌다면(머지 후 브랜치가 삭제된 경우 등) 기본 브랜치로 넘어가고 원하던 ref를 `metadata.ref_fallback`에 기록합니다.

템플릿은 MR IID도 `metadata.merge_request_iid`로 함께 보냅니다. 0.31.1부터 포털은 이 값을 [병합 결과](../reference/commit-pinned-scans.md#merged-results)를 확인할 때 씁니다. 보존 키로는 쓰지 않습니다. 그래서 MR의 스캔은 `mr-<iid>`가 아니라 소스 브랜치 이름으로 묶입니다. MR 단위로 묶고 싶다면 트리거와 게이트 조회 양쪽에서 ref로 `refs/merge-requests/$CI_MERGE_REQUEST_IID/head`를 보내세요. 이 ref는 머지 요청의 소스 브랜치 헤드이므로 워커는 이 형태로 받아도 소스 브랜치 끝을 체크아웃합니다. 병합 결과를 스캔하려면 스캔을 그 커밋에 고정합니다. 0.31.1과 그 릴리스의 템플릿이 필요합니다([병합 결과 파이프라인](gate-mode.md#merged-results)).

같은 ref가 게이트 조회에도 쓰이고, 이것이 MR의 판정을 그 MR의 것으로 지켜 줍니다. ref가 없으면 포털은 프로젝트 메인 라인에서 가장 최근에 성공한 스캔으로 답하므로, 자기 스캔이 끝나기를 기다린 MR 파이프라인이 정작 `main` 기준으로 판정됩니다.

설정할 것은 없습니다. 브랜치·MR에서 템플릿을 실행하면 브랜치별·MR별 그룹화가 올바르게 동작합니다. 스캔을 영구 보존하려면(태그 릴리스용) `TRUSTEDOSS_RELEASE`를 지정하십시오. 전체 모델과 release 면제는 [스캔 보존](../admin-guide/scan-retention.md) 페이지에서 다룹니다.

## 스캔이 컴포넌트를 찾지 못했을 때 {#empty-scan}

게이트 결과에는 `component_outcome`이 들어 있고, 템플릿은 판정 줄에 이 값을 `components=<값>`으로 출력합니다. 다음 두 값은 스캔 결과에 컴포넌트가 하나도 없다는 뜻입니다. 이때는 모든 수치가 그 때문에 0이고, `pass`는 판단할 대상이 없었다는 뜻일 뿐입니다.

- `empty_with_manifests`: 소스가 의존성을 선언했는데(의존성 매니페스트가 있는데) 스캔 결과에 컴포넌트가 없습니다. 의존성 해석 같은 스캔 단계에서 문제가 생긴 것입니다. 스캔 로그를 확인하세요.
- `empty_no_manifests`: 소스에 BomLens Portal이 읽는 의존성 매니페스트가 없습니다. BomLens Portal이 그 빌드 시스템을 지원하는지 확인하세요.

두 값 모두 템플릿은 판정 다음 줄에 `WARNING:` 줄을 출력하고 종료 코드는 그대로 두므로 작업은 통과합니다. 이 값은 뒤따르는 작업이 쓸 수 있도록 `trustedoss.env`에 `TRUSTEDOSS_COMPONENT_OUTCOME`으로도 기록됩니다.

`empty_with_manifests`일 때 빌드를 실패시키려면 관리자가 포털에 `GATE_INCOMPLETE_SCAN_ENABLED=true`를 설정합니다([선택 게이트 축](./github-actions.md#gate-axes) 참고). 그러면 게이트가 `fail`을 반환하고 `incomplete_scan_basis`는 `empty_with_manifests`가 되며, 템플릿은 다른 게이트 실패와 똑같이 1로 종료합니다. 각 경우의 뜻은 [스캔이 아무것도 찾지 못했을 때](../user-guide/scans.md#empty-scan)를 보세요.

## 브랜치 / 머지 보호

모든 MR에 SCA를 강제하려면:

1. **Settings → Repository → Protected branches** — `main`을 보호.
2. **Settings → Merge requests → Merge checks** — "Pipelines must succeed"를 켜기.

SCA 잡(`.trustedoss-sca`를 extend한 잡)이 실패하는 MR은 머지할 수 없습니다.

## 트러블슈팅

### include된 잡에 `Authorization` 헤더가 빠짐

GitLab은 빈 변수를 제거합니다. 관련 환경 / 브랜치에 `TRUSTEDOSS_API_KEY`가 정의되어 있는지 확인하세요. 변수의 환경 범위가 `*`이거나 잡의 `environment`(템플릿은 `trusca-upload`)와 일치해야 합니다. 변수의 "Protected" 플래그는 보호된 ref에만 주입됨을 의미하므로 — 일반 MR에도 필요하면 조정.

### MR 노트가 게시되지 않음

이 단계는 머지 요청 파이프라인(`CI_PIPELINE_SOURCE`가 `merge_request_event`)이고 `TRUSTEDOSS_POST_MR_COMMENT`가 `true`일 때만 실행합니다. 포털이 요청을 받으면 잡 로그에 `MR comment ...`가, 받지 못하면 `WARN:` 줄이 나옵니다. 노트 게시가 실패해도 잡은 실패하지 않습니다. 머지 요청 파이프라인인데도 노트가 없으면 다음 순서로 확인합니다.

1. 포털에 `GITLAB_TOKEN`이 설정되어 있고 만료되지 않았는지 확인합니다.
2. 토큰의 사용자가 스캔 대상 프로젝트에 노트를 쓸 수 있는지 확인합니다.
3. 자체 호스팅 GitLab이면 `GITLAB_API_BASE`가 해당 인스턴스(`https://gitlab.example.com/api/v4`)를 가리키는지 확인합니다.
4. `PR_COMMENT_REPOSITORIES`가 [프로젝트의 포털 그룹에 그 저장소를 허용하는지](../admin-guide/vcs-connections.md#comment-repositories) 확인합니다. 허용하지 않으면 잡 로그에 `Repository Not Allowed`와 그룹 id가 나옵니다.
5. 잡 로그의 `WARN:` 줄에 포털이 알려 준 이유가 있는지 읽습니다.

### 폴링 단계에서 잡이 시간 초과

`TRUSTEDOSS_POLL_TIMEOUT`은 기본 30분 — 큰 레포에서는 초과될 수 있습니다. 3600(1시간)으로 올리고 재실행.

### `POST /scans`에서 "Forbidden"

Key에는 동작별 권한이 없으므로 `scan:trigger` 누락이 원인일 수 없습니다. 응답 본문의 `detail`이 원인을 알려 주며, 넷 중 하나입니다. Key가 읽기 전용이거나(기본값입니다. "이 키가 할 수 있는 일"을 "읽기·쓰기"로 한 키를 발급하세요), 발급한 사용자가 그 프로젝트의 팀 구성원이 아니거나, 프로젝트가 속한 그룹에서 그 사용자의 역할이 `developer` 미만이거나, Key가 `TRUSTEDOSS_PROJECT_ID`와 다른 프로젝트에 묶여 있습니다. **통합** 화면에서 Key의 scope를, 그리고 프로젝트가 속한 그룹에서 발급자의 역할을 확인하세요.

참고로 `GET /gate-result`는 다른 프로젝트를 겨냥한 요청에 403이 아니라 404로 답합니다. 프로젝트의 존재 자체를 감추기 때문이고, 두 엔드포인트의 차이는 의도된 것입니다.

## 함께 보기

- [GitHub Actions](./github-actions.md)
- [Jenkins](./jenkins.md)
- [Webhooks](./webhooks.md)
- [API keys](../admin-guide/api-keys.md)
- [스캔 보존](../admin-guide/scan-retention.md) — 브랜치별·MR별 스캔이 보존·회수되는 방식
