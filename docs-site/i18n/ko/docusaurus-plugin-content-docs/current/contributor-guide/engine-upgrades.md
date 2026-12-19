---
id: engine-upgrades
title: BomLens 엔진 올림
description: "BomLens 엔진의 새 릴리스가 BomLens Portal에 반영되는 과정입니다. engine-bump 워크플로가 하는 일, 유지관리자가 직접 하는 일, 검토자가 머지 전에 판단할 일을 설명합니다."
sidebar_label: 엔진 올림
sidebar_position: 6
---

# BomLens 엔진 올림

BomLens Portal은 [BomLens](https://github.com/sktelecom/bomlens) 엔진의 특정
릴리스를 고정해서 실행합니다. 새 릴리스는 `engine/bomlens-next` 브랜치에서 여는
pull request 하나로 반영합니다. 워크플로가 pull request를 준비하고, 사람이
판단해서 머지합니다.

| 단계 | 담당 |
|---|---|
| 새 릴리스 감지 | `engine-bump` 워크플로, 매일 |
| 고정값과 잠금 파일 갱신, 픽스처 재채록 | `engine-bump` 워크플로 |
| pull request 열기 | 유지관리자, 처음 한 번 |
| 스캔 결과 비교 | `golden-nightly`, `engine-bump`가 실행 |
| 차이 판단과 머지 | 검토자 |

## 릴리스를 어떻게 감지하나요? {#detection}

[`engine-bump.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/engine-bump.yml)은
매일 실행되어 `apps/backend/requirements.txt`의 `bomlens-runner==` 고정값을
PyPI의 `bomlens-runner` 최신 릴리스와 비교합니다. 릴리스는 BomLens의 릴리스
게이트를 통과한 뒤에만 PyPI에 올라오므로, PyPI 공개를 "출시 완료" 신호로
삼습니다. 더 새로운 릴리스가 없으면 실행은 거기서 끝납니다.

직접 실행하려면 `main`에서 워크플로를 dispatch합니다. `version` 입력으로 최신이
아닌 릴리스를 고를 수 있습니다. 더 낮은 버전도 지정할 수 있으며, 이때 보고서에
downgrade라고 표시됩니다.

## 워크플로가 바꾸는 것 {#what-changes}

워크플로는 `main` 위에 커밋 하나를 만들어 `engine/bomlens-next`에 force-push합니다.

- `apps/backend/requirements.txt`의 `bomlens-runner==`
- `apps/backend/requirements.lock`과 `requirements-dev.lock`
  (`pip-compile`로 다시 생성)
- `apps/backend/core/config.py`의 엔진 이미지 기본값 두 개
  (새 러너 패키지가 지정한 이미지에서 가져옵니다)
- `apps/backend/tests/fixtures/bomlens/`와 `bomlens-plan/`의 채록 픽스처,
  그리고 각 `PROVENANCE.md`

엔진을 실행하는 잡에는 쓰기 토큰도 비밀값도 없습니다. 별도의 잡이 결과 패치를
검사한 뒤 push합니다. 위 목록에 있는 기존 파일만 바뀔 수 있고, 고정값 파일 네
개는 PyPI에서 다시 만든 내용과 같아야 합니다.

픽스처 사례 하나라도 실패하거나 degraded로 끝나면 픽스처를 쓰지 않습니다. 이때
브랜치에는 고정값만 들어가고, pull request 본문에 실패한 사례가 적힙니다. 사례를
고칠 때까지 픽스처 정합 테스트는 실패합니다.

## 워크플로가 거부하는 것 {#refusals}

다음 경우에는 아무것도 바꾸지 않습니다.

- yank된 릴리스나 prerelease
- 이미지 다이제스트가 `X.Y.Z`와 다른 러너 재배포(`X.Y.Z.postN`)
- 엔진 이미지가 빠졌거나 `ghcr.io/sktelecom/bomlens`,
  `ghcr.io/sktelecom/bomlens-deep-license` 밖에 있는 경우
- 위 목록 밖의 경로를 건드리거나 파일을 추가, 삭제하는 패치

다음 경우에는 브랜치를 그대로 둡니다.

- 실행 중에 `main`이나 `engine/bomlens-next`가 움직인 경우
- 브랜치 끝 커밋이 워크플로가 만든 것이 아닌 경우(사람이 직접 작업을 push함)
- 열린 pull request에 `engine-bump:hold` 라벨이 있는 경우

사람이 커밋을 올리면 그 뒤의 갱신은 모두 멈춥니다. 더 새로운 릴리스도 브랜치를
삭제할 때까지 반영되지 않습니다. 직접 커밋을 올리기 전에 `engine-bump:hold`
라벨을 달아, 작업 중임을 pull request에 표시합니다. pull request를 머지하거나
닫은 뒤에는 브랜치를 삭제합니다.

## 유지관리자가 직접 하는 일 {#manual-steps}

### pull request를 한 번 여는 일 {#open-the-pull-request}

GitHub Actions가 pull request를 만들 수 있게 하는 저장소 설정(Settings, Actions,
General)은 끈 상태로 둡니다. 따라서 브랜치를 처음 push하는 실행은 pull request를
열지 못하고, 실행 요약에 비교 링크와 pull request 본문을 남깁니다. 그 링크에서
pull request를 엽니다. 이후 실행은 제목과 본문을 갱신합니다.

### 봇 push 뒤의 CI 승인 {#approve-ci}

GitHub Actions가 push한 커밋에서는 pull request CI가 저절로 시작되지 않습니다.
봇 커밋이 새로 올라올 때마다 pull request의 체크에서 **Approve and run**을 눌러
(또는 pull request를 닫았다가 다시 열어) 필수 체크를 실행합니다.

## 검토자가 판단하는 것 {#review}

### 판단거리 보고서 {#judgement-report}

pull request 본문에는 재채록 요약과
[`bump-engine.py`](https://github.com/bomlens/bomlens-portal/blob/main/scripts/bomlens/bump-engine.py)가
작성한 보고서가 평문으로 들어갑니다. 보고서의 구성은 다음과 같습니다.

| 항목 | 판단할 내용 |
|---|---|
| Images | 엔진 이미지와 deep-license 이미지의 이전, 이후 다이제스트 |
| Engine contract | 계약 버전과 러너가 지원하는 major 버전. 바뀌면 대개 Portal 어댑터를 고쳐야 합니다. |
| Runner policy lists | 추가되거나 삭제된 옵션, 환경변수, 마운트, 볼륨. 새 항목을 Portal에서 열지 정합니다. |
| `schemas/` diff | 공개된 데이터 형식 중 바뀐 것. 그 형식을 읽는 코드를 확인합니다. |
| Upstream CHANGELOG | 두 버전 사이의 항목. SBOM에 담기는 내용이 바뀌는지 살펴봅니다. |

"not checked"로 표시된 항목은 확인하지 못한 것입니다. "변경 없음"으로 읽지
않습니다.

픽스처 diff도 읽고, 각 변화가 새 릴리스에서 의도한 것인지 판단합니다.

### golden 비교 {#golden-comparison}

`engine-bump`는 이 브랜치에서 BomLens 엔진으로 `golden-nightly`를 실행합니다.
golden 소스 픽스처와 컨테이너 이미지를 고정한 Trivy DB로 스캔하고, 결과를
`main`에 커밋된 baseline과 비교합니다. 실행이 끝나면
[`golden-comment.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/golden-comment.yml)이
결과 표를 pull request 댓글 하나로 게시하고, 이후 실행에서는 그 댓글을
갱신합니다. 사례마다 결과는 하나입니다.

| 결과 | 뜻 |
|---|---|
| same | 스캔이 성공했고 baseline과 같습니다. |
| different | 스캔은 성공했지만 출력이 다릅니다. 행에 다른 필드가 나열됩니다. |
| missing | 사례가 실행되지 않았거나 커밋된 baseline이 없습니다. |
| degraded or failed | 스캔이 실패했거나 단계가 degraded되었습니다. 출력이 같아도 여기에 속합니다. |

missing이나 degraded 사례는 아무것도 비교하지 못한 것입니다. 이 비교는 **머지
게이트가 아닙니다**. 머지 조건은 필수 체크입니다. 또한 golden 사례만
다룹니다.

댓글은 브랜치 끝 커밋이 워크플로가 만든 것이고, 그 커밋을 head로 둔 열린 pull
request가 정확히 하나일 때만 게시됩니다. 그 밖의 경우에는 실행의
`golden-summary` 잡을 읽습니다.

- pull request를 열기 전에 실행이 끝난 경우: pull request를 연 뒤
  `golden-comment` 실행을 다시 돌리면 표가 게시됩니다.
- 사람이 브랜치에 커밋을 올린 경우: 비교를 직접 실행합니다.

```bash
gh workflow run golden-nightly.yml --ref engine/bomlens-next -f engine=bomlens
```

### 언제 머지하나요? {#release-rule}

- 결과가 **바뀌지 않는** 올림은 언제든 머지할 수 있습니다. 바뀌지 않는다는 것은
  golden 사례가 모두 `same`이고, 픽스처 diff에 스캔이 보고하는 내용의 변화가
  없다는 뜻입니다.
- 결과가 **바뀌는** 올림은 다음 minor 릴리스를 자른 뒤에 머지합니다. 사용자에게
  무엇이 달라지는지 `CHANGELOG.md` 항목을 추가합니다.

결과가 바뀌는 올림에는 대개 사람의 커밋도 필요합니다. 새 golden baseline(이
브랜치에서 `golden-nightly`를 `update_baselines=true`로 실행하고 내려받은 파일을
검토), `apps/backend/tests/integration/scan/test_bomlens_result.py`의 컴포넌트와
탐지 건수 갱신, 때로는 어댑터 수정입니다. 모두 같은 pull request에 담습니다.

## 로컬에서 도구를 실행하는 방법 {#local}

두 스크립트 모두 백엔드의 Python 3.12 환경에서 실행합니다. 전체 옵션은
[`scripts/bomlens/README.md`](https://github.com/bomlens/bomlens-portal/blob/main/scripts/bomlens/README.md)에
있습니다.

### 올리면 무엇이 바뀌는지 확인 {#dry-run}

```bash
python scripts/bomlens/bump-engine.py --version <version> --dry-run --upstream ../bomlens
```

`--dry-run`은 고정값을 쓰지 않고 보고서를 출력합니다. `--upstream`은 릴리스
태그가 있는 BomLens 체크아웃입니다(먼저 `git fetch --tags`를 실행합니다).
`--version`을 생략하면 최신 정식 릴리스를 고릅니다. `--dry-run` 없이 실행하려면
`PATH`에 `pip-compile`(pip-tools)도 있어야 합니다.

### 픽스처 비교 {#recapture-check}

```bash
python3 scripts/bomlens/recapture-fixtures.py --runner-version <version> \
  --bundle ~/.cache/bomlens-portal/recapture-bundle \
  --bomlens-repo ../bomlens --check
```

`--check`는 픽스처를 다시 채록해, 실행마다 달라지는 값을 제외하고 비교합니다.
저장소에는 아무것도 쓰지 않으며, 종료 코드는 0(차이 없음), 1(차이 있음),
2(사례가 실패, degraded, 미실행이거나 입력이 없음)입니다. `linux/arm64`를
지원하는 Docker와 이미지 레지스트리 접근이 필요합니다. `--check` 없이 실행하면
모든 사례가 정상으로 끝난 경우에만 채록 결과가 픽스처를 대체합니다.

### 입력 묶음 {#input-bundle}

두 실행을 비교할 수 있도록 채록에는 고정한 입력을 씁니다. 보관해 둔 Trivy DB와
Go 모듈 캐시입니다.

```text
<bundle>/trivy-db/db/trivy.db
<bundle>/trivy-db/db/metadata.json
<bundle>/go-proxy/golang.org/x/...
```

스크립트에는 기본 위치가 없으므로 `--bundle`로 폴더를 지정합니다(예시에서는
`~/.cache/bomlens-portal/recapture-bundle`). 모든 파일을
`scripts/bomlens/recapture-inputs.lock.json`과 대조하고, 맞지 않는 묶음은
거부합니다. Trivy는 지난 DB를 다시 배포하지 않으므로 묶음을 보관해 두어야
합니다. CI에서는 `engine-bump.yml`이 같은 파일을 다시 만들고, DB 압축 파일은
Actions 캐시에 보관합니다. 새 묶음을 만들고 기록하는 방법은 README에 있습니다.

차이는 DB 때문에 생길 수도 있습니다. 픽스처를 채록한 DB가 묶음의 DB와 다르면
엔진이 바뀌지 않아도 Trivy 결과가 달라집니다. 엔진을 원인으로 보기 전에
나열된 경로를 읽습니다.

## 엔진을 바꿔야 할 때는 어디를 고치나요? {#upstream}

Portal은 엔진의 동작을 다시 구현하지 않습니다. 릴리스가 무언가를 잘못 탐지,
식별, 보고하거나 Portal에 새 옵션이나 출력이 필요하면, 그 변경은
[BomLens](https://github.com/sktelecom/bomlens)에서 합니다. Portal 어댑터는 엔진
출력을 Portal 데이터 모델로 변환합니다. 예를 들어 스캔 대상을 컴포넌트 목록에서
빼고, Go 표준 라이브러리를 `pkg:golang/stdlib`로 유지해 탐지 결과와 분류 결정이
이어지게 합니다. 이런 우회는 범위를 좁게 두고, 채록한 엔진 출력으로 테스트하며,
릴리스에서 필요 없어지면 제거합니다.

## 함께 보기 {#see-also}

- [릴리스](./releasing.md)
- [테스트 가이드](./testing-guide.md)
