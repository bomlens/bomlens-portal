---
id: golden-and-ui-gates
title: 골든 게이트와 디자인 게이트
description: 야간 회귀 점검, 고정한 권고 데이터베이스를 쓰는 골든 게이트, 색과 픽셀을 보는 디자인 게이트.
sidebar_label: 골든·디자인 게이트
---

# 골든 게이트와 디자인 게이트

이 쪽은 단위 테스트와 통합 테스트 옆에서 도는 점검을 설명합니다. 야간 회귀 점검, 실제 픽스처를 스캔하는 골든 게이트, 디자인 게이트가 여기에 해당합니다. 테스트 자체는 [테스트 가이드](./testing-guide.md)에 있습니다.

## 회귀망은 의도적으로 두 겹 {#two-regression-nets-on-purpose}

`tests/verify-specs/`는 검증팀의 결정적 스펙 모듈을 저장소에 포함한 것이고(동봉 `PROVENANCE.md` 참조) nightly(`verify-specs-nightly.yml`)가 신선하게 시드된 스택에 전수 실행합니다. 이 nightly는 우리 내부 회귀망입니다 — 검증팀의 독립 Tier-3 재검증을 대체하지 않으며, 후자의 가치는 오라클이 우리 것이 아니라는 데 있습니다.

## 골든 게이트와 고정한 취약점 DB {#golden-trivy-db}

`golden-nightly.yml`은 `apps/backend/tests/e2e/golden/`의 픽스처를 실제 도구로 스캔하고, 결과를 커밋된 baseline과 비교합니다. 비교 대상에는 취약점 항목 하나하나(`id|component@version|severity`)와 게이트 판정도 들어갑니다. 매일 실행은 Compose 설치가 쓰는 BomLens 엔진으로 스캔합니다(baseline은 `baselines-bomlens/`). 주 1회 실행은 에어갭 설치가 계속 쓰는 in-process 엔진으로 스캔합니다(`baselines/`). 수동 실행에서는 `-f engine=bomlens`(기본값)나 `-f engine=inprocess`로 고릅니다. 이 항목은 Trivy DB에서 나오는데, Trivy DB에는 매일 새 권고가 추가됩니다. 그래서 nightly는 최신 DB를 내려받지 않습니다. `apps/backend/tests/e2e/golden/trivy-db.lock.json`에는 DB 압축 파일의 sha256이 적혀 있고, 그 파일은 이 저장소의 GitHub Actions 캐시에만 있습니다(키 `golden-trivy-db-<sha256>`, 다른 곳에는 올리지 않습니다). 각 샤드는 이 키와 정확히 같은 캐시만 복원해 sha256을 확인한 뒤 워커가 시작되기 전에 캐시 볼륨에 풀어 두고, 워커는 `TRIVY_DB_BOOTSTRAP_ON_START=false`로 실행합니다. 오프라인 설치에서 쓰는 사전 적재 캐시 방식과 같습니다. 따라서 픽스처가 고정한 버전에 새 권고가 나와도 게이트는 실패하지 않습니다(이슈 #549). 반면 매처가 어떤 컴포넌트의 취약점을 보고하지 않게 되면 게이트는 여전히 실패합니다.

이 방식은 골든 워크플로에만 적용됩니다. 제품의 DB 내려받기와 주간 갱신은 그대로이고, 비교 실행(`shadow=true`)은 최신 DB를 계속 씁니다. BomLens 엔진이 오래된 DB를 거부하기 때문입니다. 같은 이유로 BomLens 게이트 실행은 캐시 볼륨에 푼 `metadata.json`의 `UpdatedAt`을 실행 시각으로 바꿉니다. DB 파일은 고정한 것 그대로입니다.

더 새로운 DB로 옮기려면(예를 들어 최근 권고가 있어야 확인할 수 있는 매처 변경이 있을 때) 다음처럼 실행합니다.

```bash
gh workflow run golden-nightly.yml --ref main -f refresh_trivy_db=true
```

`trivy-db snapshot` 잡이 현재 상류 DB를 내려받아 sha256 키로 Actions 캐시에 저장하고, 모든 샤드가 선택한 엔진의 baseline을 그 DB로 다시 기록합니다. 다른 엔진의 baseline은 새 lock 파일을 브랜치에 커밋한 뒤, 그 브랜치에서 해당 `engine`으로 `update_baselines=true`를 실행해 기록합니다. `golden-trivy-db-lock` 아티팩트와 `golden-baselines-*` 아티팩트를 내려받아 한 PR로 함께 커밋하십시오. baseline 차이는 다른 변경과 똑같이 검토합니다. 새로 생긴 항목은 새 권고여야 하고, 사라진 항목이 있으면 안 됩니다. 새 lock 파일을 그에 맞춰 기록한 baseline 없이 커밋하면 다음 날 nightly가 실패합니다.

실행은 `main`에서 합니다. 캐시 항목은 그것을 저장한 브랜치와 그 브랜치에서 갈라진 브랜치의 실행에서만 보이므로, 기능 브랜치에서 저장한 항목은 nightly가 읽지 못합니다.

최신 DB로 대신 실행하는 경로는 없습니다. GitHub은 7일 동안 복원되지 않은 항목을 지우고, 저장소의 캐시가 용량 한도를 넘으면 가장 오래 쓰이지 않은 항목부터 지웁니다. 그래서 nightly가 전날 읽은 항목도 사라질 수 있습니다. 이 때문에 `trivy-db snapshot` 작업이 매 게이트 실행마다 lock의 키를 확인하고, 항목이 없으면 다시 채웁니다(reseed). lock에 적힌 상류 다이제스트를 다시 내려받아 sha256이 다르면 실패하고, 같으면 baseline은 바꾸지 않고 그 키로 저장합니다. 샤드가 복원할 때 항목이 없으면 샤드는 여전히 없는 키를 알려 주며 실패합니다. 직접 되살리려면 `main`에서 `-f reseed_trivy_db=true`로 실행합니다. 상류가 그 다이제스트를 더 이상 제공하지 않으면 snapshot 작업이 실패하므로 대신 갱신(refresh)을 실행합니다.

다른 브랜치에서 실행한 갱신의 lock이 `main`에 들어오면 그 키의 캐시 항목은 아직 없습니다. 아래 실행으로 한 번 다시 채우십시오. 이 실행은 게이트도 함께 돌리므로, 성공하면 캐시 항목이 준비된 것입니다.

```bash
gh workflow run golden-nightly.yml --ref main -f reseed_trivy_db=true
```

각 샤드는 마지막에 워커가 실제로 읽은 DB의 `UpdatedAt`을 넣어 둔 값(lock의 `db_updated_at`, BomLens 실행에서는 바꾼 시각)과 비교하고, 다르면 실패합니다. 워커가 DB를 따로 내려받은 경우를 이 검사가 잡습니다.

## 디자인 게이트 — 색과 픽셀 {#design-gates}

리뷰 코멘트로만 지켜지던 규칙 두 가지를 기계가 강제합니다.

**디자인 토큰.** `npm run token:lint`는 `apps/frontend/src/` 아래의 raw hex와 Tailwind 팔레트 클래스(`bg-amber-50`, `text-emerald-700`)에서 실패합니다. 토큰을 쓰세요 — `apps/frontend/design-tokens/`의 시맨틱 계열, finding 심각도는 `risk-*`(`apps/frontend/src/index.css`에 정의), 개체·동작 상태는 `status-*` 입니다. [디자인 시스템 레퍼런스](./design-system.md)를 참고하세요.

기존 부채는 `scripts/token-lint-baseline.json`에 파일별로 동결돼 있고, 게이트는 래칫입니다. 새 위반도, 늘어난 파일도 실패하며, **줄어든 파일도 실패**시켜 낮아진 baseline을 커밋하게 합니다. 마지막 방향이 핵심입니다 — 상환했는데 기록하지 않은 예산은 다른 사람이 다시 쓸 수 있는 예산입니다.

`apps/frontend/src` 안에서 눈에 보이는 원시 색상 클래스가 그것이 허용된다는 증거는 아닙니다. 베이스라인에 올라 있는 항목일 수 있습니다. 옆 파일을 따르기 전에 베이스라인을 확인하십시오. [통과하는 이웃은 허가가 아닙니다](./testing-guide.md#neighbour-passing)를 참고하십시오.

```bash
npm run token:lint          # 검사
npm run token:lint:update   # 부채를 상환한 뒤, 결과를 커밋
```

**시각 baseline.** `ui-gates.yml`은 프런트엔드를 건드리는 모든 PR에서 돌며 픽셀 드리프트를 막습니다. 어떤 화면을 지킬지는 `tests/visual/coverage-manifest.ts`가 정합니다 — 라우터가 렌더하는 모든 화면이 represented(baseline 보유) 이거나 exempt(사유 명시)로 분류되고, 누락되면 `visualCoverage.test.ts`가 실패합니다. 화면 집합은 라우트마다 하나가 아니라 레이아웃 템플릿마다 하나로 의도적으로 제한합니다 — baseline 한 장은 유지보수 부채이고, 흔들리는 diff가 쌓이면 리뷰어는 빨간 표시를 넘겨보게 됩니다.

의도한 UI 변경 후에는 로컬이 아니라 CI에서 baseline을 다시 촬영하세요. macOS 폰트 힌팅은 리눅스 러너와 텍스트 밀집 화면에서 5~20 % 차이가 납니다.

```bash
gh workflow run ui-gates.yml --ref <branch> -f update_baselines=true
# 이후 `visual-baselines` 아티팩트를 내려받아 PNG 를 커밋합니다
```

skip 라벨은 의도적으로 두지 않습니다. 라벨이 필요할 만큼 변동이 큰 것(상대 시각 표시, dev 서버 전용 devtools 런처)은 spec에서 마스킹하거나 숨깁니다.

**접근성.** 같은 워크플로가 같은 화면들에 axe-core(WCAG 2.1 A/AA)를 돌립니다. 실제 브라우저가 필요한 이유는 `color-contrast` 입니다 — axe는 jsdom에서 이 규칙을 평가하지 못하며, 그래서 기존 `badgeContrast.test.tsx`는 컴포넌트 하나의 대비를 손으로 계산합니다.

토큰 린트와 같은 래칫이고 0을 요구하지 않습니다. 이 앱은 한 번도 스캔된 적이 없었고, 충족 불가능한 게이트는 결국 꺼집니다. 위반은 `tests/a11y/a11y-baseline.json`에 화면·규칙별로 동결되며 수치는 줄어들기만 합니다. 매 실행이 관측 결과(건수와 위반 선택자)를 `a11y-observed` 아티팩트로 게시하므로, 실패했을 때 어디를 봐야 할지 다시 파헤칠 필요가 없습니다.

갱신 방법은 시각 baseline과 같습니다 — `update_baselines` dispatch가 둘 다 처리합니다. 픽셀과 규칙 건수는 같은 이유로 함께 움직이기 때문입니다.

두 게이트는 화면 목록 하나(`tests/_harness/screenIds.ts`)를 공유하므로 커버 범위에 대해 서로 어긋날 수 없습니다.
