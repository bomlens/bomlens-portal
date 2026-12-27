---
id: documentation
title: 문서 작성
description: 모든 문서 페이지가 하나를 골라야 하는 네 가지 토픽 유형, task 제목 규칙, 스크린샷이 제 값을 하는(그리고 하지 못하는) 경우, 그리고 버전 이력 표기 규칙.
sidebar_label: 문서 작성
---

# 문서 작성

BomLens Portal 문서는 그것이 설명하는 코드와 함께 출하됩니다 — 사용자 대면 기능은
해당 가이드 페이지가 완성돼야 완료입니다([릴리스](./releasing.md) 참고). 이
페이지는 그 가이드들의 하우스 스타일입니다: 지금 어떤 종류의 페이지를 쓰고
있는지, 어떻게 제목을 다는지, 스크린샷이나 버전 표기가 언제 필요한지.

## 페이지마다 토픽 유형 하나

모든 페이지는 한 종류의 질문에 답합니다. 시작하기 전에 어느 쪽인지
정하세요 — 두 유형을 섞은 페이지는 독자가 답을 찾으려 절반을 스크롤해야 하는
가장 흔한 원인입니다. 네 유형은 [Diátaxis](https://diataxis.fr/) 프레임워크를
따릅니다.

| 유형 | 답하는 질문 | 형태 | 예시 |
|---|---|---|---|
| **튜토리얼** | "처음 한 번, 처음부터 끝까지 안내해 줄 수 있나요?" | 아무것도 없는 상태에서 동작하는 결과까지 이르는 단일 번호 경로, 중간 확인점 포함. 친근한 어조, 단일 happy path, 분기 없음. | [빠른 시작](../quickstart.md) |
| **하우투** | "X를 어떻게 하나요?" | 독자가 이미 필요하다고 아는 한 가지 과업의 번호 단계. 전제조건은 앞에, 개념적 곁길 없음. | [GitHub Actions](../ci-integration/github-actions.md) |
| **레퍼런스** | "정확한 값, 필드, 상태가 무엇인가요?" | 표와 목록, 스캔 가능, 완결, 서사 없음. 독자는 하나 찾아보고 떠납니다. | [환경변수](../reference/env-variables.md) |
| **설명** | "왜 이렇게 동작하나요?" | 배경과 근거를 주는 산문. 따라 할 단계 없음. | [분석 유형](../reference/analysis-types.md) |

한 페이지가 정말 두 모드가 필요하면 — 대부분의 user-guide 페이지는 하우투
단계와 레퍼런스 표를 함께 담습니다 — 지배적인 쪽을 앞세우고 다른 쪽은
뒤섞지 말고 명확히 분리된 섹션에 두세요. 한 섹션이 독립 페이지로 자라면(VEX
섹션이 `vulnerabilities.md`에서 `vex.md`로 분리됐듯) 분할하세요.

### 제목 규칙

- **하우투 제목은 능동 동사 + 명사**: "Scan a project", "Upload an SBOM",
  "Verify SBOM signatures" — "Scanning"이나 "Project scans"가 아닙니다.
- **튜토리얼 제목**은 주제로 시작해도 됩니다("빠른 시작") - 과업이 아니라
  목적지처럼 읽힙니다.
- **레퍼런스·설명 제목**은 명사구입니다("환경변수", "분석 유형").
- 섹션 제목은 fragment 앵커입니다. 하나를 개명하면 **인바운드 링크가
  깨집니다** — 개명해야 한다면 명시적 `{#old-anchor}`로 기존 앵커를 유지해
  기존 링크가 계속 해석되게 하세요.

## 스크린샷은 제 값을 해야 한다 — 공짜가 아니다

스크린샷은 비쌉니다: UI가 바뀌는 순간 낡고, 스크린 리더에 보이지 않으며,
지역화 표면을 두 배로 늘립니다(모든 KO 페이지가 EN을 미러링). 산문이 담지
못하는 정보를 실을 때만 넣으세요.

**스크린샷을 넣는 경우**: 페이지가 **UI 화면**을 안내하고 그림이 모호함을
없앨 때 — 데이터가 채워진 뷰(Vulnerabilities 테이블, 분포 차트), 다중 필드
폼, 레이아웃이 중요한 드로어·다이얼로그. 이런 페이지는 user-guide와
admin-guide 아래에 있습니다.

**스크린샷을 넣지 않는 경우**:

- 단일 버튼 클릭이나 메뉴 이동 단계 — 텍스트로 서술하세요("**스캔** 클릭").
  버튼 사진은 노이즈입니다.
- 사실상 **명령이나 설정 파일**인 것 — 설치, CI 연동, 그리고 레퍼런스
  서가 대부분은 CLI·YAML이고, 코드펜스가 정확하고 복사 가능하며 diff되는
  산출물입니다. 터미널 스크린샷은 엄밀히 더 나쁩니다.
- 메시지 텍스트, 빈 상태, 에러 문구 — 검색·번역되도록 텍스트로 인용하세요.

그래서 `installation/`, `ci-integration/`, `reference/`에 스크린샷이 없는
것이며, 이는 공백이 아니라 옳습니다. 넣을 때는 손으로 캡처한 스크린샷을
붙이지 말고 자동 파이프라인(CI 캡처 실행, 작성하는 동안은 `make screenshots-capture`.
[시작하기](./getting-started.md#regenerate-guide-screenshots) 참고)으로 캡처해,
일관된 1440×900으로 재생성되고 크기 게이트를 통과하게 하세요.

## 기능이 언제 들어왔는지 표기

사용자 대면 기능은 섹션 제목 바로 아래에 한 줄짜리 버전 표기를 넣어, 독자가
자기 배포에 무엇이 있는지 알 수 있게 하세요.

```markdown
### Group by upgrade — the remediation worklist

*Introduced in v0.17.0.*

...
```

이는 버전별 문서 스냅샷(Docusaurus가 소규모 사이트에는 권하지 않는)의 가벼운
대안입니다. **새** 기능 섹션이 출하될 때 붙이세요 — 기존 트리 전체에 소급할
필요는 없습니다. [릴리스 노트](../release-notes/v0.30.2.md)가 버전별 전체
체인지로그로 남고, 이 표기는 가이드를 읽는 독자가 필요로 하는 "언제부터"를
그 자리에서 알려줄 뿐입니다.

## 두 언어를 함께

`docs-site/docs/**` 아래 모든 페이지는 `docs-site/i18n/ko/.../current/**`에
한국어 미러가 있습니다. 같은 PR에서 함께 바꾸세요 — EN 원본보다 뒤처진 KO
페이지는 드리프트입니다. 한국어 페이지는 추가로 번역투 린터(`node
tools/ko-style/lint.mjs --changed --fail-on S2`)를 통과해야 합니다.
[ko-style README](https://github.com/bomlens/bomlens-portal/blob/main/tools/ko-style/README.md)
참고.

새 페이지는 `docs-site/sidebars.ts`에도 등록해야 합니다. 등록하지 않으면 메뉴로는 닿을 수 없습니다. 다른 페이지가 제목으로 링크한다면 그 제목에 영문 id(`## 제목 {#some-id}`)를 **두 언어 모두** 붙이십시오. 붙이지 않으면 한국어 제목에는 한국어 자동 앵커가 생겨, 영문 앵커로 쓴 링크가 어디에도 닿지 않습니다.

## PR을 열기 전에 확인할 것 {#before-the-pr}

작성하는 동안 사이트를 미리 봅니다. `docs-site/`에서 `npm start`는 영어 사이트를, `npm run start:ko`는 한국어 사이트를 띄웁니다. `npm run build`는 두 언어를 모두 빌드하며 CI가 실행하는 것도 이 명령입니다.

아래 검사는 저장소 루트에서 실행합니다. 문서 PR이 CI에서 거치는 검사입니다.

| 검사 | 명령 | 실패하면 |
|---|---|---|
| 한국어 문체 | `node tools/ko-style/lint.mjs --all --fail-on S2` | 보고서가 가리키는 문장을 고칩니다. 패턴 목록은 도구의 README에 있습니다. |
| 줄표 | `node tools/em-dash/lint.mjs --base origin/main` | 추가한 줄의 줄표를 쉼표, 괄호, 하이픈으로 바꿉니다. |
| 옛 제품명 | `node tools/former-name/lint.mjs` | 현재 이름을 씁니다. |
| 릴리스 참조 | `node tools/release-refs/lint.mjs` | 명령에 고정한 버전이나 태그가 현재 릴리스와 다릅니다. `--fix`가 고쳐 줍니다. |
| 명령 | `node tools/docs-uat/extract.mjs --lint` | 아래를 봅니다. |
| 페이지, 메뉴, 참조 | `docs-site/`에서 `npm run check-docs`(`docs-build` 잡의 `npm test`에 포함) | 보고서가 가리키는 줄을 고칩니다. 아래를 봅니다. |
| 사이트 빌드 | `docs-site/`에서 `npm run build`(`docs-build` 잡) | 깨진 페이지 링크나 앵커, 컴파일되지 않는 페이지입니다. |

`check-docs`는 원본 파일을 읽습니다. `docs-site/`에서 `npm ci`를 한 뒤 실행합니다. git이 추적하는 파일만 보므로 새 파일은 먼저 `git add`하십시오. 다음을 보고합니다.

- 실제로는 없는 저장소 경로, pytest 테스트, 이 저장소의 `python -m` 모듈, `celery -A` 모듈, `make` 대상, `npm run` 스크립트. 문서와 `CONTRIBUTING.md`의 코드 블록, 본문 속 코드 표기, GitHub의 `main`을 가리키는 링크를 읽습니다(릴리스 노트는 제외합니다). 경로는 `apps/`, `scripts/`, `tools/`, `charts/`, `docs-site/`, `.github/`로 시작할 때 검사합니다.
- `sidebars.ts`에 없는 페이지, 거기에는 있지만 파일이 없는 페이지, 한국어 이름이 없거나 영어 이름 그대로인 분류
- 한국어 미러가 없는 페이지, 영어 원본이 없는 한국어 페이지, 없거나 빈 `title`, `description`, `sidebar_label`, 영어 값을 그대로 둔 한국어 값

예시용 경로나 명령, 독자의 저장소에 만드는 파일, 제품명은 `docs-site/scripts/check-docs-allow.json`에 이유와 해당 페이지를 적어 추가합니다. 다른 페이지에는 적용되지 않고, 더는 필요 없는 페이지가 남아 있으면 검사가 실패합니다.

docs-uat 검사는 가이드에 적은 명령이 사실인지 확인합니다. 명령 코드 블록 바로 윗줄에 `docs-uat:`로 시작하는 HTML 주석을 두고 `id`, `kind=shell`, `ctx=host`, `tier`를 적습니다. 사람이 하는 단계에는 `kind=manual tier=manual`을 씁니다. 같은 가이드에 있는 주석을 본보기로 복사하십시오. CI 호스트에서 실행할 수 없는 명령에는 `waiver=<이유>`를 붙입니다. `id`는 영어 페이지와 한국어 미러가 똑같아야 하고, 표시 없는 bash 블록은 docs-uat 표시가 하나 이상 있는 페이지에서만 검사에 실패합니다. 두 언어의 구조도 함께 비교합니다.

## 함께 보기

- [릴리스](./releasing.md) — 문서와 코드를 맞추는 태그 전 문서 일괄 점검
- [시작하기](./getting-started.md#regenerate-guide-screenshots) — 스크린샷 캡처 파이프라인
- [테스트 가이드](./testing-guide.md) — PR이 거치는 검사
- [코딩 표준](./coding-standards.md) — i18n 키 규칙과 더 넓은 하우스 스타일
