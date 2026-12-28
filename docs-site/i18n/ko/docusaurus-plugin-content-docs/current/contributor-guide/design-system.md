---
id: design-system
title: 디자인 시스템
description: BomLens Portal 디자인 시스템 — 토큰(색·spacing·radius·shadow·motion·typography)·컴포넌트 규약·마이크로인터랙션·접근성·W11 시각 정체성 재정의.
sidebar_label: 디자인 시스템
---

# 디자인 시스템

포털 프론트엔드는 **Vercel** (light base — surface · dense row · sidebar tint)과 **Linear** (타이포 hierarchy · motion · focus polish)에 영감을 받은 light와 dark 두 테마를 가진 디자인 시스템을 따릅니다. [다크 테마](#다크-테마-w18)를 참고하세요.

:::note 대상 독자
프론트엔드 기여자, 디자이너, 리뷰어. 본 문서의 토큰은 canonical reference 입니다 — 컴포넌트는 hex 값이나 magic spacing을 직접 박지 않습니다.
:::

본 페이지는 시각 결정의 단일 진실입니다. 구현은 아래에 있습니다:

- `apps/frontend/src/index.css` — CSS custom property (`--background`, `--ring`, `--risk-critical`, …)
- `apps/frontend/tailwind.config.ts` — CSS 변수에서 파생된 Tailwind 토큰
- `apps/frontend/src/components/primer/`: Primer React 위에 만든, 토큰에 연결된 공용 컴포넌트

## 철학

BomLens Portal은 **리스크 우선 · 정보 밀도 · 모던 엔터프라이즈** SCA 도구입니다. 시각 정체성이 충족해야 할 것:

1. **한눈에 심각도 전달.** Severity 색(Critical / High / Medium / Low / Info)은 항상 텍스트 라벨, 도형과 함께 씁니다([심각도 도형](#severity-shapes) 참고). 색은 신호의 단독 수단이 아닙니다.
2. **답답하지 않게 데이터 밀도.** 40 px compact 행 · 256 px 사이드바 · 56 px 글로벌 바 · 16/20/24 px 카드 padding 표준화.
3. **모던 엔터프라이즈 제품 톤.** 텍스트와 글로벌 바는 warm near-black `#18181b` · primary 버튼, focus ring, 활성 표식은 네이비 액센트 `#1d4ed8` · BomLens와 같은 흰색 캔버스와 카드(카드는 hairline border와 subtle shadow로 구분) · subtle shadow · semibold heading · 가시 focus ring.
4. **필요한 만큼만 움직임.** Hover/focus 150 ms · drawer slide 200 ms · 페이지 크롬 250 ms. ease-out 만. Bounce 없음, fade-in delay 없음.

### W11 (2026-05-27) — 시각 재정의

W11 마일스톤에서 기존 "enterprise-style 2015" 미감을 Vercel+Linear 혼합으로 교체했습니다. 구조적 결정 (사이드바 nav · 40 px row · drawer-for-detail · severity 의미)은 유지. 바뀐 것:

| Surface | Before | After |
|---|---|---|
| Primary CTA | `#0f172a` cool navy | `#18181b` warm near-black |
| 페이지 배경 | `#ffffff` 순백 | `#fafafa` off-white canvas |
| 카드 surface | grey 톤 | `#ffffff` 순백 (canvas 위로 떠 보임) |
| Border | `slate-200` | `#e5e5ea` neutral hairline |
| Radius | 8 px 일관 | 계층 — sm 4 / md 6 / lg 8 / xl 12 |
| Shadow | 없음 / 기본 | sm (card) / md (popover) / lg (drawer · dialog) |
| Motion | 브라우저 기본 | 150 / 200 / 250 ms ease-out |
| Heading weight | bold | semibold + tracking-tight |
| Focus ring | shadcn 기본 | 2 px outline + 2 px offset (a11y) |
| 디테일 surface | 드로어 전용 | dual surface — 드로어 (빠른 확인) + 페이지 nav (깊은 작업) |

W11은 Severity 팔레트 (Critical / High / Medium / Low / Info)를 바꾸지 않았습니다. Severity hex가 light tint 위 본문 텍스트로 사용될 때 WCAG AA가 안 나오면, 같은 hue family의 더 짙은 shade로 텍스트 색만 어둡게 — 아래 [Severity 색 접근성](#severity-색-접근성) 참고. 2026-11의 Low 변경은 아래 변경 이력에 기록했습니다.

## 색 토큰

모든 색 결정은 `index.css`의 CSS custom property를 참조합니다. 컴포넌트는 hex 값을 직접 박지 않습니다 — Tailwind utility (`bg-background`, `text-foreground`, `bg-risk-critical/10`) 나 CSS 변수를 사용합니다.

### Neutral 팔레트 (Vercel base)

| 토큰 | Hex | HSL | 용도 |
|---|---|---|---|
| `--background` | `#ffffff` | `0 0% 100%` | 페이지 canvas. 카드와 같은 흰색이며, 카드 경계는 border와 `--shadow-sm`이 맡습니다. |
| `--card` | `#ffffff` | `0 0% 100%` | Elevated surface — 카드 · popover · 드로어 본문 · 툴팁. |
| `--foreground` | `#18181b` | `240 6% 10%` | 본문 텍스트. Warm near-black (navy 아님). |
| `--muted` | `#f5f7fa` | `210 29% 97%` | 미묘한 fill. 테이블 헤더 · 사이드바 tint · placeholder · disabled input. |
| `--muted-foreground` | `#6c6c75` | `240 4% 44%` | 보조 텍스트 · caption · 테이블 컬럼 헤더. |
| `--border` | `#e7e7e9` | `240 5% 91%` | Hairline border. 장식용 separator 만 — UI 영역 식별의 유일한 수단이 되지 않습니다. |
| `--input` | `#85858e` | `240 4% 54%` | 컨트롤 경계선: 입력창·버튼 윤곽선, 스위치 꺼짐 트랙. `--card`와 `--background` 위에서 3:1 이상(WCAG 1.4.11). |
| `--primary` | `#1d4ed8` | `224.3 76.3% 48%` | Primary CTA, "이 페이지의 중요 액션". 액센트와 같은 색상의 네이비 채움이며 두 테마에서 같습니다. |
| `--primary-foreground` | `#ffffff` | `0 0% 100%` | Primary 위 텍스트, 6.70:1. |
| `--destructive` | `#dc2626` | `0 72% 50.6%` | Destructive CTA. `--risk-critical`와 같아서 destructive 버튼이 severity와 같은 시각 언어. 소수점이 의미를 갖습니다 — `51%`는 `#dc2828`로 렌더되어 그 hex가 아닙니다. |
| `--destructive-foreground` | `#fafafa` | `0 0% 98%` | Destructive 위 텍스트. |
| `--ring` | `#1d4ed8` | `224.3 76.3% 48%` | Focus ring. primary 채움과 같은 네이비라서 outline이 액션과 같은 색 패밀리로 읽힙니다. `--background` 위 6.70:1. |
| `--overlay` | `#18181b` | `240 6% 10%` | 다이얼로그·드로어 뒤의 스크림, 40 % 로 씁니다. `--foreground`가 아니라 별도 토큰인 이유는 스크림이 두 테마 모두에서 덮는 것보다 어두워야 하기 때문입니다. 텍스트는 그렇지 않습니다. |

#### BomLens와 공유하는 토큰 {#shared-with-bomlens}

두 테마의 중립 표면(`--background`, `--foreground`, `--card`, `--popover`, `--muted`, `--muted-foreground`, `--border`, `--secondary`, `--accent`와 각 foreground)과 `--ring`은 BomLens가 `docker/shared/bomlens-tokens.css`로 공개하는 값을 씁니다. 포털은 이 파일을 바이트 단위로 그대로 복사해 `apps/frontend/design-tokens/bomlens-tokens.css`에 두고, 옆의 `bomlens-tokens.provenance.json`에 원본 커밋을 고정합니다(저장소, 경로, 커밋, sha256). 앱은 이 복사본을 불러오지 않습니다. 같은 이름을 다른 뜻으로 선언하는 토큰이 있기 때문입니다(BomLens의 `--primary`는 거의 검은 채움입니다). 그래서 `index.css`는 자체 선언을 유지하고, `tests/unit/design/bomlensTokenParity.test.ts`가 그 값을 복사본과 대조합니다.

이 테스트는 두 파일이 함께 가진 토큰을 모두 나열하고, 각각을 일치 항목 또는 양쪽 값을 고정한 차이 항목으로 분류합니다. 포털이 자체 값을 유지하는 토큰은 `--primary`와 `--primary-foreground`(네이비 CTA), `--input`(3:1 컨트롤 경계선), `--destructive`(라이트에서는 `--risk-critical`과 정확히 같고 다크에서는 밝게 바꿈), 그리고 아래 Severity 절의 severity 색입니다. 원본의 새 버전을 가져오는 방법은 코딩 표준의 [공유 디자인 토큰](./coding-standards.md#shared-design-tokens)을 보세요.

### Severity (도메인 의미)

| 토큰 | Hex | 용도 |
|---|---|---|
| `--risk-critical` | `#dc2626` | Critical CVE · forbidden 라이선스 · build-blocking finding. |
| `--risk-high` | `#ea580c` | High-severity CVE · conditional 라이선스 위험. |
| `--risk-medium` | `#ca8a04` | Medium CVE · 검토 대기 conditional 라이선스. |
| `--risk-low` | `#0891b2` | Low CVE. |
| `--risk-info` | `#71717a` | 중립 정보. |

Severity hex는 두 테마에서 같고, 기록된 결정이 있을 때만 바뀝니다. 가장 최근 결정(2026-11)은 Low를 파랑 `#2563eb`에서 청록 `#0891b2`로 옮겨 네이비 액센트와 색상이 겹치지 않게 했습니다. Severity 토큰은 심각도에만 씁니다. 분류, 링크, 진행 중 상태에는 액센트나 status 토큰을 씁니다. 사용처:

- 차트 fill · 차트 범례 (raw hex, `--risk-X` 변수 참조).
- 배지 · 콜아웃 · 격자 셀의 `bg-risk-X/N` tint.
- 버튼 · alert의 border accent (`border-risk-high/40`).

Tint 단계는 정확히 셋이며, 표면은 이 밖의 값을 쓰지 않습니다.

| 단계 | 용도 |
|---|---|
| `/10` | tint를 입힌 표면. 콜아웃·배지·셀의 기본값. |
| `/20` | 같은 표면을 강조할 때. hover 상태, 또는 `/10` 위에 겹치는 칩. |
| `/40` | 두 경우 모두의 테두리. |

불투명도 수식어가 동작하는 이유는 `tailwind.config.ts`가 severity 토큰마다 Tailwind의 `<alpha-value>`를 담은 `color-mix()`로 감싸기 때문입니다. `var()`를 그대로 두면 동작하지 않습니다 — Tailwind가 채널을 분해하지 못하고, 값을 낮춰 내보내는 대신 규칙을 아예 만들지 않아 요소가 투명하게 그려집니다. G0-7이 이 구조를 고치기 전까지 앱의 모든 `bg-risk-X/N`은 아무것도 칠하지 않았습니다. `apps/frontend/tests/unit/design/riskTintOpacity.test.ts`가 이 설정을 실제로 컴파일해, 한 단계라도 규칙이 사라지면 실패합니다.

#### Severity tint 전경색

Severity hex는 차트용 색입니다. tint **위에** 얹는 텍스트는 별도의 짙은 shade가 필요하므로, severity 마다 `-foreground` 짝을 제공합니다. 이 토큰을 쓰고 Tailwind 팔레트 클래스를 직접 쓰지 않습니다 — 같은 상태가 어떤 파일에서는 `text-yellow-800`, 다른 파일에서는 `text-amber-900`으로 갈린 것이 그 방식의 결과입니다.

대비 수치는 전경색이 견뎌야 하는 가장 불리한 조건, 곧 가장 짙은 tint(`/20`)를 페이지 바탕(`--background`, 2026-12부터 카드와 같은 흰색) 위에 합성한 값입니다. 일반적인 `/10` 단계에서는 각 수치가 대략 1 정도 높아집니다.

| 토큰 | Hex | `bg-risk-X/20` 위 대비 |
|---|---|---|
| `--risk-critical-foreground` | `#b91c1c` | 4.73:1 |
| `--risk-high-foreground` | `#9a3412` | 5.72:1 |
| `--risk-medium-foreground` | `#854d0e` | 5.63:1 |
| `--risk-low-foreground` | `#155e75` | 5.72:1 |
| `--risk-info-foreground` | `#52525b` | 6.03:1 |

```tsx
// 권장
<Badge className="bg-risk-medium/10 text-risk-medium-foreground">KEV</Badge>
// 지양 — severity hex 는 자기 tint 위에서 읽히지 않습니다 (high 는 3.05:1)
<Badge className="bg-risk-medium/10 text-risk-medium">KEV</Badge>
// 지양 — 파일마다 shade 가 갈리고, 대비를 검사하는 장치가 없습니다
<Badge className="bg-risk-medium/10 text-yellow-800">KEV</Badge>
```

`statusTokenContrast.test.ts`는 양쪽을 모두 단언합니다. 각 전경색이 자기 tint 위에서 AA를 넘는다는 것과, severity 토큰 자체는 넘지 **못한다**는 것 — 그래서 "`text-risk-high`를 쓰면 안 되나?" 라는 물음에는 실패하는 테스트가 답합니다.

[Severity 색 접근성](#severity-색-접근성)을 참고하세요.

### 브랜드 액센트 (W14)

W14에서 인터페이스에 액센트가 생겼고, 전면이 아니라 **화이트리스트**에만 적용합니다. 탭 활성 밑줄, 진행 표시, 빈 상태, 로그인 관문이 그 대상입니다. 사이드바 활성 행은 2026-12까지 네이비 바탕과 왼쪽 막대를 썼고, 지금은 선택이 중립이라는 원칙 6에 따라 중립 선택 바탕(`--accent`)과 semibold 글자를 씁니다. 2026-11까지는 로고의 틸이었고, 지금은 네이비이며 틸은 로고에만 남았습니다. 링크와 `accent` 배지 톤(라이선스 ID나 보고서 유형 같은 분류·장식 라벨)도 `--brand`를 씁니다.

| 토큰 | Hex | 용도 | 대비 |
|---|---|---|---|
| `--brand` | `#1d4ed8` | 인디케이터·진행·활성 표식·링크·`accent` 배지 텍스트 | `--card` 위 6.70:1, `--brand-subtle` 위 6.16:1 |
| `--brand-subtle` | `#eff6ff` | `accent` 배지의 tint 배경 | 본문 텍스트 16.28:1 |
| `--brand-on-ink` | `#2dd4bf` | 로고의 틸, **잉크 표면 전용**: 글로벌 바와 게이트웨이 브랜드 패널 | `--topbar` 위 9.52:1, 흰 배경 2.49:1 |

`--brand-strong`(teal-700, 액센트를 텍스트로 쓰는 용도)은 W14에서 선언했다가 다시 뺐습니다. 그 색으로 그리는 곳이 없었고, `tokenConsumers.test.ts`는 아무도 쓰지 않는 토큰 선언을 실패로 처리합니다. 쓰이지 않는 색은 실제 표면에서 대비를 확인한 적이 없는 약속이기 때문입니다. 필요한 호출부가 생기면 그때 다시 선언하고 그때 측정합니다.



토큰이 둘인 이유는 한 색으로 두 역할을 못 하기 때문입니다. 네이비 액센트는 잉크 바에서 묻히고(2.64:1), 로고 틸은 흰 표면에 쓰기엔 너무 밝습니다.

**액센트를 쓰지 않는 곳**: risk 색상, `--destructive`. severity는 도메인 의미이고, 액센트로 물들이면 신호가 흐려집니다. primary CTA와 focus ring은 의도적으로 액센트와 같은 색상을 씁니다(2026-11). 또 위의 모든 적용에서 액센트는 **두 번째** 표식입니다 — 활성 행의 라벨도, 활성 탭의 제목도 잉크색을 유지하므로 상태가 색에만 의존하지 않습니다.

### 글로벌 바 (W14)

셸의 상단이 전체 폭을 차지하며 사이드바와 콘텐츠 위에 놓입니다. 2026-11 개편 이후 라이트에서는 카드 평면에 하단 경계선을 두어 바와 페이지가 같은 표면 계열을 이루고, 다크에서는 popover 평면에 둡니다. 바는 테마별로 정해지는 자체 `--bar-*` 계열을 갖습니다.

| 토큰 | 라이트 | 용도 |
|---|---|---|
| `--bar` | `#ffffff` | 바 배경(카드 평면). |
| `--bar-foreground` | `#18181b` | 주 텍스트·아이콘: 17.72:1 |
| `--bar-muted-foreground` | `#52525b` | 보조 텍스트: 7.73:1 |
| `--bar-border` | `#e7e7e9` | 하단 경계, 컨트롤 외곽선 |
| `--bar-accent` | `#f5f7fa` | 바 위의 hover·칩 배경 |

`--topbar-*` 계열은 게이트웨이 브랜드 패널 전용 잉크 계열로 남습니다.

| 토큰 | Hex | 용도 |
|---|---|---|
| `--topbar` | `#18181b` | 게이트웨이 브랜드 패널의 잉크 배경. W11의 near-black 잉크입니다. 2026-11에 primary 채움이 네이비로 바뀌기 전까지는 `--primary`와 같았습니다 |
| `--topbar-foreground` | `#fafafa` | 주 텍스트·아이콘 — 16.97:1 |
| `--topbar-muted-foreground` | `#a1a1aa` | 보조 텍스트 — 6.91:1 |

브랜드 마크는 라이트 바에서는 슬레이트 타일을 보이고, 다크 바에서는 타일을 뺍니다.

### Status surface (동작 · 개체 상태)

Severity와 구분합니다. 스캔이 *실행 중* 이고, 게이트를 *통과* 했고, 자격 증명이 *등록됨* 인 것은 finding의 심각도가 아니라 라이프사이클 상태입니다. 콜아웃과 pill이 팔레트 클래스로 우회하지 않도록 별도 계열을 둡니다.

status 마다 토큰 4종을 제공합니다.

| 접미사 | 계약 |
|---|---|
| `--status-X` | dot · bar 등 **텍스트가 아닌** 표식의 solid fill — WCAG 1.4.11, `--background` 대비 3:1 이상. |
| `--status-X-subtle` | tint 배경. |
| `--status-X-border` | tint 위 테두리. tint와 전경색이 이미 의미를 전달하므로 장식용이며 대비 게이트 대상이 아닙니다. |
| `--status-X-foreground` | tint 위 텍스트 — WCAG AA, 4.5:1 이상. |

| Status | Solid | Subtle | Border | Foreground | 텍스트 대비 |
|---|---|---|---|---|---|
| `success` | `#059669` | `#ecfdf5` | `#6ee7b7` | `#047857` | 5.21:1 |
| `warning` | — | `#fffbeb` | `#fcd34d` | `#92400e` | 6.84:1 |
| `danger` | `#dc2626` | `#fef2f2` | `#fca5a5` | `#b91c1c` | 5.91:1 |
| `info` | `#1d4ed8` | `#eff6ff` | `#93c5fd` | `#1d4ed8` | 6.16:1 |

solid은 그 색으로 텍스트가 아닌 표식을 실제로 그리는 곳이 있을 때만 선언합니다. `success`는 스캔 완료 진행 바, `danger`는 대시보드 추이 패널의 "신규" 막대, `info`는 실행 중인 스캔의 dot이 그 자리입니다. `info`는 진행 중 상태(실행 중인 스캔, 검토 중인 승인)를 뜻하며 의도적으로 액센트와 같은 파랑을 씁니다. 배지에서는 `progress` 톤으로 씁니다. `tokenConsumers.test.ts`는 아무도 쓰지 않는 토큰 선언을 실패로 처리합니다. 그리는 곳이 없는 색은 실제 표면에서 대비를 확인한 적이 없는 약속이기 때문입니다. warning dot이 생기면 그때 solid를 선언하고 그때 측정합니다. 이때 amber-600은 쓸 수 없습니다. 흰색 캔버스 대비 3.19:1로 3:1 기준선에 너무 가깝습니다.

`--status-danger`는 `--risk-critical` 및 destructive와 같은 hex 입니다. finding의 심각도와 동작의 상태는 서로 다른 질문이므로 이름은 계속 구분하지만, "잘못됐다"를 뜻하는 빨강이 미묘하게 다른 두 가지 빨강일 이유는 없습니다.

```tsx
<Badge
  variant="outline"
  className="border-status-success-border bg-status-success-subtle text-status-success-foreground"
>
  Succeeded
</Badge>
```

:::note PR 시점에 강제됩니다
`npm run token:lint`는 `src/` 아래에 새로 들어온 raw hex 나 Tailwind 팔레트 클래스에서 실패하며, 기록된 baseline은 줄어들기만 합니다. 위 토큰의 대비는 `tests/unit/design/statusTokenContrast.test.ts`가 단언하므로, 대비를 다시 재지 않고 토큰 값만 바꾸면 빌드가 실패합니다. 정의 파일(`index.css`) · 브랜드 마크 · 외부 서비스 아이콘은 예외입니다.
:::

## 다크 테마 (W18)

중립 표면은 BomLens의 다크 팔레트이며(2026-12), 라이트와 같은 고정 복사본과 대조합니다([BomLens와 공유하는 토큰](#shared-with-bomlens) 참조). 이전에는 포털 고유의 슬레이트 팔레트(캔버스 `#080c16`, 카드 `#11192d`)를 썼고, 두 제품이 한 계열로 보이도록 이를 바꿨습니다. 다크에서도 포털 고유 값으로 남는 것은 액센트, primary 채움, 컨트롤 경계선, destructive 빨강입니다.

`<html>`의 `.dark` 클래스로 전환합니다. 사용자 설정은 번들이 로드되기 전에 `index.html`의 인라인 스크립트가 해석합니다. React 안에서 해석하면 첫 프레임이 라이트로 그려져 새로 고침마다 화면이 하얗게 번쩍이기 때문입니다. 상태는 셋(라이트 · 다크 · 시스템 따라가기)이고 글로벌 바에서 순환합니다.

### 테마가 바꾸지 않는 것

- **severity 5색 hex.** 장식이 아니라 도메인 의미입니다. 다크의 캔버스와 카드 위에서 WCAG 1.4.11이 비텍스트 마크에 요구하는 3:1을 넘습니다. 가장 빠듯한 것은 `--risk-critical`과 `--risk-info`로 3.92:1 입니다.
- **레이아웃 · radius · 모션 토큰.** 테마는 형태나 타이밍에 관여하지 않습니다.

### 라이트가 거저 얻는 것

라이트에서는 조용히 따라오지만 다크에서는 따로 만들어야 하는 것이 둘 있습니다.

라이트에서 카드를 캔버스 위로 띄우는 것은 **그림자**입니다. 어두운 바탕에서 그림자는 어두운 얼룩이라 아무 일도 하지 않고, 다크의 카드는 캔버스와 같은 색이므로 카드의 경계는 `--border` 혼자 맡습니다. 여기서는 `--card` 대비 1.70:1, 라이트에서는 1.23:1 입니다. 라이트에서 장식이던 것이 다크에서는 역할을 갖습니다.

**tint 위 텍스트**는 방향이 뒤집힙니다. 라이트는 severity hue를 짙게 만들고 다크는 밝게 만들어야 하므로, `-foreground`는 400 단계 shade 입니다. 두 바탕과 텍스트를 담는 두 tint 단계를 통틀어 최악이 5.94:1 입니다.

### 중립 팔레트

| 토큰 | 다크 | HSL | 설명 |
|---|---|---|---|
| `--background` | `#0d1117` | `216 28% 7%` | 캔버스. |
| `--foreground` | `#fafafa` | `0 0% 98%` | 본문 텍스트, 캔버스 위 18.13:1. |
| `--card` | `#0d1117` | `216 28% 7%` | 캔버스와 같은 색이며 border가 카드를 구분합니다. |
| `--card-foreground` | `#fafafa` | `0 0% 98%` | |
| `--popover` | `#151b23` | `214 25% 11%` | 카드보다 한 단계 위라서 페이지 위 다이얼로그가 한 층으로 읽힙니다. |
| `--popover-foreground` | `#fafafa` | `0 0% 98%` | |
| `--muted` | `#151b23` | `214 25% 11%` | 테이블 헤더 · 사이드바 tint · disabled input. |
| `--muted-foreground` | `#a1a1aa` | `240 5% 65%` | 캔버스와 카드 위 7.38:1, `--muted` 위 6.76:1. `--muted`는 라이트 테마가 걸렸던 그 표면입니다. |
| `--border` | `#3b3b40` | `240 4% 24%` | 카드 경계를 맡습니다. |
| `--input` | `#566b8f` | `218 25% 45%` | 컨트롤 경계선, `--card`와 `--background` 위 3.51:1. BomLens 값은 구분선 색이라 3:1에 못 미쳐 따르지 않습니다. |
| `--primary` | `#1d4ed8` | `224.3 76.3% 48%` | 반전하지 않습니다. 라이트와 같은 네이비 채움과 흰 라벨이며 6.70:1 입니다. 어두운 바탕 위 액센트 텍스트는 `--brand`를 씁니다. 네이비 텍스트는 카드 위에서 2.61:1 입니다. |
| `--primary-foreground` | `#ffffff` | `0 0% 100%` | |
| `--secondary` | `#1b2027` | `215 18% 13%` | |
| `--secondary-foreground` | `#fafafa` | `0 0% 98%` | |
| `--accent` | `#1b2027` | `215 18% 13%` | |
| `--accent-foreground` | `#fafafa` | `0 0% 98%` | |
| `--destructive` | `#f87171` | `0 90.6% 70.8%` | 반전. 아래 설명 참조. |
| `--destructive-foreground` | `#0d1117` | `216 28% 7%` | 카드 색입니다. |
| `--ring` | `#60a5fa` | `213.1 93.9% 67.8%` | `--primary` 대신 다크 액센트를 씁니다. 카드 위 7.44:1 이고, 네이비 채움은 2.61:1 입니다. 보이지 않는 2 px outline은 focus 표시가 아닙니다. |
| `--overlay` | `#000000` | `0 0% 0%` | 캔버스가 아니라 순수 검정입니다. 캔버스는 이미 어두워서 그것으로 만든 40 % 스크림은 거의 드러나지 않습니다. |

`--destructive`는 두 가지를 겸합니다. destructive 버튼의 배경, 그리고 shadcn의 `text-destructive`를 통한 오류 문장의 색입니다. 라이트에서는 `#dc2626`이 둘 다 해내지만, 다크 카드 위에서 텍스트로는 3.92:1 입니다. 밝게 바꾸면 텍스트가 해결되고 배경도 관례에 맞으며, 설계 주장도 살아남습니다. 라이트는 `--risk-critical`과, 다크는 `--risk-critical-foreground`와 짝을 이룹니다. 다크 텍스트에 필요한 밝기의 같은 빨강입니다.

### Risk tint foreground

severity 배경색은 그대로이고 텍스트 shade 만 뒤집힙니다.

| 토큰 | 다크 | 최악 실측 |
|---|---|---|
| `--risk-critical-foreground` | `#f87171` | 5.94:1 |
| `--risk-high-foreground` | `#fb923c` | 6.72:1 |
| `--risk-medium-foreground` | `#facc15` | 9.35:1 |
| `--risk-low-foreground` | `#22d3ee` | 8.22:1 |
| `--risk-info-foreground` | `#a1a1aa` | 6.06:1 |

최악 실측은 다크의 두 바탕과 텍스트를 담는 두 tint 단계(`/10`, `/20`)를 통틀어 잰 값입니다.

:::note 아이콘은 severity hex를 유지합니다
글자를 그리면 `-foreground`를 쓰고, 아이콘이나 장식용 `aria-hidden` 기호이면 severity hex를 그대로 씁니다. 텍스트는 놓이는 표면에 대해 AA를 지켜야 합니다 — `text-risk-medium`은 흰 카드 위에서 2.86:1 이므로, 다크가 생기기 전에도 라이트에서 이미 미달인 호출부가 있었습니다. 마크는 3:1 이면 되고, 두 테마의 모든 표면에서 그것을 넘으며, 알아볼 수 있다는 것이 마크의 존재 이유입니다.
:::

### Status 표면

| Status | Solid | Subtle | Border | Foreground | 텍스트 대비 |
|---|---|---|---|---|---|
| `success` | `#059669` | `#052e22` | `#15803d` | `#4ade80` | 8.48:1 |
| `warning` | — | `#2e2205` | `#a16207` | `#facc15` | 10.18:1 |
| `danger` | `#dc2626` | `#3a0d0d` | `#b91c1c` | `#f87171` | 6.11:1 |
| `info` | `#60a5fa` | `#0a1a2e` | `#1d4ed8` | `#60a5fa` | 6.88:1 |

success와 danger solid는 값이 그대로이고 비텍스트 마크로서 3:1을 넘습니다(success 5.02:1, danger 3.92:1). info solid는 액센트를 따라 밝아지며 캔버스 위 7.44:1 입니다. border는 라이트와 마찬가지로 장식이며 게이트 대상이 아닙니다.

### 브랜드 액센트와 글로벌 바

| 토큰 | 다크 | 설명 |
|---|---|---|
| `--brand` | `#60a5fa` | 네이비가 blue-400으로 밝아집니다. 카드 위 7.44:1 이고, 라이트의 `#1d4ed8`은 2.61:1 입니다. |
| `--brand-subtle` | `#0a1a2e` | `accent` 배지 바탕. 본문 텍스트 16.76:1, 액센트 6.88:1. |
| `--brand-on-ink` | `#2dd4bf` | 로고의 틸이며 라이트와 같습니다. |
| `--topbar` | `#151b23` | popover 평면에 둡니다. `#18181b`은 이전 캔버스에서 1.06:1로 바가 사라졌습니다. |
| `--topbar-foreground` | `#fafafa` | |
| `--topbar-muted-foreground` | `#a1a1aa` | |
| `--bar` | `#151b23` | 글로벌 바. 다크에서는 `--topbar`와 같은 평면입니다. 캔버스와의 밝기 차이가 작아서(1.09:1) 하단 border(캔버스 위 1.70:1)가 경계를 표시합니다. |
| `--bar-foreground` | `#fafafa` | |
| `--bar-muted-foreground` | `#a1a1aa` | |
| `--bar-border` | `#3b3b40` | |
| `--bar-accent` | `#1b2027` | 바 안쪽 hover 바탕(`--accent`). |

이름은 그대로 유효합니다. `--brand`는 "테마가 무엇으로 정하든 그 액센트" 이고, `--brand-on-ink`는 "바 위의 틸" 입니다.

### 미러링 범위

BomLens Portal과 BomLens는 계보를 공유하고 서로를 기준으로 검토됩니다. 그 검토에는 경계가 있고, 경계는 여기입니다.

- **중립 토큰은 공유합니다.** 두 테마의 캔버스, 카드, popover, border, muted와 그 위의 텍스트 색은 BomLens 값이며, BomLens가 공개하는 토큰 파일과 대조해 테스트합니다([BomLens와 공유하는 토큰](#shared-with-bomlens)). 다크 팔레트는 2026-12까지 포털 고유의 슬레이트였고, 지금은 이것도 BomLens를 따릅니다.
- **액센트와 셸 골격은 제품 정체성입니다.** 네이비 액센트와 primary 채움, 틸 로고, 사이드바 그룹 구성. 어느 방향으로도 미러링하지 않으며, 이것을 수렴시키자는 파리티 검토 제안은 제품이 만들려는 차이를 지우자는 제안입니다.

:::note PR 시점에 강제됩니다
`tests/unit/design/tokenDocParity.test.ts`가 위의 모든 표를 `index.css`의 `.dark` 블록과 대조합니다 — 양방향으로, 그리고 한국어 미러와도 대조합니다. `tokenFormatContract.test.ts`는 각 토큰이 `tailwind.config.ts`가 읽는 형식으로 쓰였는지 확인합니다. config가 `hsl(var(--x))`로 읽는 자리에 hex를 두면 `hsl(#f87171)`이 되어 색이 아니고, 그 요소는 배경 없이 렌더됩니다. 두 게이트 모두 그 결함이 실제로 나갈 뻔한 뒤에 만들어졌습니다.
:::

## Spacing

| 토큰 | 값 | 용도 |
|---|---|---|
| `--layout-sidebar` | 256 px | 펼친 사이드바 폭 (기본값). |
| `--layout-topbar` | 56 px | 글로벌 바 높이 — 셸의 최상단, 사이드바 위 전체 폭. |
| `--layout-sidebar-collapsed` | 64 px | 사용자가 사이드바를 접었을 때의 아이콘 전용 레일 폭 (≥`lg`). |
| `--layout-header` | 48 px | 전체 높이 목록의 크기 계산(`calc(100vh - var(--layout-header) - …)`)에서 페이지 머리 몫으로 빼는 값입니다. DA-1부터 머리 자체에는 고정 높이가 없습니다. 셸의 최상단이 아니며, 그쪽은 `--layout-topbar` 입니다. |
| `--table-row` | 40 px | Compact 테이블 행 높이. |

**사이드바 동작.** 좌측 사이드바는 **사용자가 접을 수 있고 뷰포트에 반응**한다:

- **≥ `lg` (1024 px):** 고정 사이드바. 레일 하단의 토글로 256 px → 64 px 아이콘 전용 레일로 접으며, 접힌 라벨은 `aria-label` + 네이티브 hover 툴팁으로 노출된다. 선택 상태는 reload 후에도 유지된다 (`uiStore` → `localStorage` 키 `trustedoss-ui`). 폭은 `--duration-base` 동안 애니메이션된다. 저장된 선택이 없으면 1280 px 미만에서는 64 px 아이콘 레일이 기본이고(1024 px에서 256 px 사이드바가 본문 폭을 너무 많이 차지하기 때문), 1280 px 이상에서는 펼친 상태가 기본이며 창 크기 변경을 따라간다. 사용자가 한 번 토글하면 그 선택이 모든 폭에서 우선한다.
- **< `lg`:** 고정 사이드바는 숨겨지고 헤더 햄버거가 전체 라벨 내비게이션을 담은 오버레이 드로어(좌측 `Sheet`)를 연다. 드로어는 이동·오버레이 클릭·ESC 시 닫힌다.

**카드 padding**은 **16 / 20 / 24 px** (Tailwind `p-4` / `p-5` / `p-6`)로 표준화:

- `p-4`: compact 상자(요약 상자, 필터 바, 드로어 섹션).
- `p-5` — 표준 카드 (프로젝트 목록 행 · 드로어 섹션).
- `p-6` — 메인 콘텐츠 카드 (페이지 wrapper · 다이얼로그).

## Radius 계층

Affordance 별로 다른 radius — depth가 한눈에 읽힘.

| 토큰 | 값 | Affordance |
|---|---|---|
| `--radius-sm` | 4 px | 작은 input · 배지 · 칩. |
| `--radius` | 6 px | **기본** — 버튼 · 카드 · 테이블 크롬. |
| `--radius-lg` | 8 px | 드로어 · 큰 surface. |
| `--radius-xl` | 12 px | 모달 · 다이얼로그. |

Tailwind config가 `calc()`로 `rounded-sm`/`rounded-md`/`rounded-lg`/`rounded-xl`를 이 토큰에서 파생.

## Shadow 스케일

Vercel 톤의 subtle elevation. 가벼운 그림자만 — glow 없음.

| 토큰 | 값 | 용도 |
|---|---|---|
| `--shadow-sm` | `0 1px 2px 0 rgb(0 0 0 / 0.04)` | 화면이 테두리 상자로 옮겨 가는 동안 `Card` 기본 부품에만 남깁니다. 새 상자는 그림자 없이 테두리를 씁니다([면](#surfaces)). |
| `--shadow-md` | `0 2px 8px -2px rgb(0 0 0 / 0.08), 0 1px 2px 0 rgb(0 0 0 / 0.04)` | 드롭다운 · popover · 툴팁. |
| `--shadow-lg` | `0 10px 28px -8px rgb(0 0 0 / 0.12), 0 3px 8px -3px rgb(0 0 0 / 0.06)` | 드로어 · 다이얼로그. |

## Motion

짧고 ease-out — Linear polish. 세 단계로 대부분의 UI 애니메이션을 커버.

| 토큰 | 값 | 용도 |
|---|---|---|
| `--duration-fast` | 150 ms | Hover · focus 링 fade-in · 배지 tint shift · 버튼 색 transition. |
| `--duration-base` | 200 ms | 드로어 slide · popover open · 드롭다운 reveal. |
| `--duration-slow` | 250 ms | 페이지 크롬 transition · 라우트 전환 진입. |
| `--ease-out` | `cubic-bezier(0.16, 1, 0.3, 1)` | 어디서나 같은 easing 커브. 진입은 snappy, 종료는 gentle. |

**로딩 상태는 spinner가 아닌 스켈레톤.** 장시간 작업 (스캔 · export)은 라벨이 붙은 progress bar — bare spinner 금지.

## Typography

| Element | Family | Size / Weight | Notes |
|---|---|---|---|
| Body | Inter | 14 px / regular | `letter-spacing: −0.005em` (Linear tight body). |
| Heading 1 / 2 / 3 / 4 | Inter | 18 ~ 24 px / semibold | `tracking-tight`. Bold 아님 — semibold가 모던 엔터프라이즈 톤. |
| Mono | JetBrains Mono | 13 px | 코드 · 해시 · CVE ID · PURL · JSON 스니펫. `letter-spacing: 0` — mono는 body tightening 상속 안 함. |
| 한국어 | Pretendard Variable | 함께 놓인 라틴 문자와 같음 | sans 글꼴 목록(Primer `--fontStack-sansSerif`, Tailwind `font-sans`)에서 Inter 바로 다음에 둡니다. Inter에는 한글 글리프가 없으므로 한글은 운영체제 글꼴 대신 Pretendard로 표시됩니다. `pretendard` npm 패키지의 동적 서브셋을 쓰므로 브라우저는 화면에 나오는 유니코드 범위의 파일만 포털과 같은 출처에서 받습니다. |

OpenType `rlig` · `calt`가 `body`에 활성화되어 Inter가 제대로 렌더링.

**raw 유틸리티 대신 타이포그래피 프리미티브를 쓰세요.** `apps/frontend/src/components/primer/typography.tsx`가 스케일을 이름 붙인 컴포넌트로 제공하므로, 같은 역할이 화면마다 어긋나지 않고(`text-lg`와 `text-base`가 섞이지 않고) 동일하게 보입니다.

| 컴포넌트 | 요소 | 역할 |
|---|---|---|
| `PageTitle` | `h1` | 페이지 제목 하나 — 18 px semibold tracking-tight. |
| `SectionTitle` | `h2` | 섹션 · 하위 영역 제목 — 16 px semibold. |
| `Subtitle` | `p` | 페이지 제목 아래 muted 보조 줄 — 14 px. |
| `Body` | `p` | 본문 — 14 px (`muted` prop으로 보조 본문). |
| `Caption` | `span` | 밀집 메타(타임스탬프 · 카운트) — 12 px muted. |
| `Eyebrow` | `span` | overline, 표 머리글, 지표 행 라벨, 메타 라벨. 12 px semibold muted, 문장형 대소문자. |

어떤 프리미티브로도 안 되는 일회성 인라인 span 에만 raw `text-*` 유틸리티를 쓰고, 페이지 제목은 절대 직접 조합하지 마세요.

**글자 크기는 12 px 아래로 내려가지 않고, 라벨은 문장형 대소문자를 씁니다.** 배지를 포함해 모든 글자는 `text-xs`(12 px) 이상입니다. 배지 높이를 맞춰야 하면 글자를 줄이지 않고 세로 여백을 줄입니다. overline, 표 머리글, 지표 행 라벨, 메타 라벨은 `text-xs font-semibold text-muted-foreground`를 쓰고 `uppercase`와 넓은 자간을 쓰지 않습니다. 한국어에는 대소문자가 없어서, 대문자 라벨은 영어와 한국어 화면의 위계를 서로 다르게 만들었습니다. 데이터라서 대문자인 글자(CVE ID, `MIT` 같은 SPDX ID, `VEX` 표시)는 데이터나 번역문에 처음부터 대문자로 적습니다. `tests/unit/design/typeFloor.test.ts`가 `src/` 안의 12 px 미만 크기와 `uppercase` 유틸리티를 찾으면 실패합니다.

## Focus ring

키보드 navigation 시 모든 interactive element가 가시 focus ring 표시:

```css
focus-visible:outline-none
focus-visible:ring-2
focus-visible:ring-ring
focus-visible:ring-offset-2
```

`--ring`은 primary 채움과 같은 네이비 액센트라서 outline이 액션과 같은 색 패밀리로 읽힙니다(다크에서는 채움이 카드 위 2.61:1 이므로 더 밝은 `#60a5fa`를 씁니다). `ring-offset-2`가 2 px 숨돌이를 만들어 tinted 배경 (severity 배지 · alert 카드) 위에서도 ring이 보입니다.

**Focus ring을 절대 끄지 마세요.** 2 px outline은 키보드 사용자의 1차 affordance — 제거하면 UI가 도달 불가.

## 구성 원칙 {#composition-principles}

토큰은 어떤 색과 크기가 있는지를 정하고, 이 절은 화면이 그것을 어떻게 쓰는지를 정합니다. 원칙은 포털과 토큰을 공유하는 스캐너인 BomLens를 따릅니다. 포털은 여러 프로젝트를 묶어 요약하기도 하므로, 포털에만 있는 원칙은 따로 표시합니다.

### 건수와 숫자 {#counts-and-numbers}

1. **숫자 카드를 쓰지 않습니다.** 숫자 카드는 주된 내용이 큰 숫자 하나인 테두리 상자입니다. 건수는 읽는 사람이 이미 보는 자리에 둡니다. 사이드바 항목, 탭, 세그먼트 옆의 Counter, 페이지 제목 아래 메타 줄, 요약 상자의 부제, 건수가 붙은 필터 칩, 차트 범례가 그 자리입니다.
2. **건수는 그 건수가 센 행으로 가는 링크입니다.** 누르면 정확히 그 행 집합이 열립니다. 건수를 낸 목록을 같은 조건으로 거른 화면입니다. 그런 목록이 없으면 목록을 만들거나 건수를 보이지 않습니다. 0은 흐리게 보이고 링크가 아닙니다.
3. **파생 지표는 건수가 아닙니다**(포털 원칙). 점수, 비율, 평균, 증감, 경과 시간, MTTR, SLA 준수율은 요약 상자의 지표 행으로 보입니다. 지표 행은 라벨, 값, 증감, 스파크라인, 그리고 출처와 집계 기간을 적은 한 줄로 이루어집니다. 링크는 거른 목록이 아니라 그 값을 설명하는 화면으로 갑니다.
4. **숫자 하나는 한 곳에만 크게 보입니다**(포털 원칙). 내비게이션 Counter가 헤더 메타 줄과 같은 숫자를 보이는 것은 허용합니다. BomLens도 같습니다.

### 요약 상자와 분포 막대 {#summary-boxes-and-distribution-bars}

5. **요약은 목록형 상자를 세로로 쌓아 보입니다.** 요약 상자는 muted 머리(14 px semibold 제목, 선택 사항인 부제, 오른쪽의 링크나 안내)와 그 아래 compact 행으로 이루어집니다. 건수 행은 아이콘, 두 줄 라벨, Counter, 오른쪽 화살표이고, 지표 행은 위에서 설명한 형식입니다. 분포는 양 끝이 둥근 8 px 분할 막대와, 칸마다 도형, 숫자, 라벨을 적은 범례로 보입니다. 0인 칸은 흐리게 보입니다. 행은 compact 밀도를 유지해 화면의 정보 밀도를 지킵니다.

### 강조색과 빨강 {#accent-and-red}

6. **남색 강조색은 데이터가 아니라 동작과 선택을 표시합니다.** 주 버튼, 링크, 포커스 링, 로고, 활성 탭 밑줄, 체크된 컨트롤(체크박스, 라디오, 토글, 선택된 타일)에 씁니다. 선택된 세그먼트와 필터 칩은 남색이 아니라 중립 진회색으로 그리고, 사이드바 활성 항목은 중립 선택 바탕에 semibold 글자로 표시합니다. 배지, 차트 채움, 데이터 막대, 장식에는 강조색을 쓰지 않습니다.
7. **빨강은 Critical, 오류, 실패만 뜻합니다.** 어떤 면도 의미 색으로 칠하지 않습니다. 위험 점수, 게이트 결과, 대기열은 빨간 면이나 노란 면이 아니라 도형, 단어, 테두리 라벨로 보입니다. 오류 알림과 치명 알림도 화면과 같은 바탕과 테두리를 쓰고 아이콘만 빨간색입니다. 상자, 행, 메뉴 항목 왼쪽에 굵은 강조 막대를 두지 않습니다. 테두리로 그리든 좁은 `before:`·`after:` 요소로 그리든 같습니다. 1 px 구분선은 괜찮습니다.

### 심각도 도형 {#severity-shapes}

8. **심각도와 등급은 도형과 단어로, 숫자가 있으면 숫자와 함께 보입니다.** Critical ◆, High ▲, Medium ●, Low ■, Info ○, Unknown –. 도형은 흑백에서도 순서를 전하고, 단어는 뜻을 전합니다. Info의 ○는 포털 원칙입니다. 이 원칙은 예전의 "색, 라벨, 점" 규칙을 대체합니다.

### 면 {#surfaces}

9. **그림자 대신 테두리를 씁니다.** 상자는 캔버스와 같은 면 위에 1 px 테두리와 6 px radius를 씁니다. 그림자는 팝오버, 메뉴, 툴팁(그리고 드로어와 대화상자 패널)에만 씁니다. 카드 안에 카드를 넣지 않습니다.

### 글자 굵기와 크기 {#type-weights-and-sizes}

10. **굵기 두 가지와 이름 붙은 크기를 씁니다.** 글자 굵기는 400과 600만 씁니다. 크기는 호출하는 자리에서 픽셀 값을 적지 않고 이름 붙은 역할(페이지 제목, 섹션 제목, 머리글, 본문, 작은 본문, 라벨, 고정폭)에서 가져옵니다. 포털은 12 px 하한을 지키므로 12 px보다 작은 역할이 없습니다. 숫자는 `tabular-nums`를 쓰고, 식별자(해시, PURL, CVE ID)는 12 px 고정폭으로 씁니다. 버전은 이름 옆에 muted 글자로 둡니다. 로고 글자(`BrandLockup`)는 예외입니다. 굵기 규칙은 포털 원칙입니다.

### 페이지 머리 {#page-header-pattern}

11. **머리 형식은 하나입니다.** `h1`, 그 아래 가운뎃점(·)으로 항목을 나눈 메타 한 줄, 오른쪽의 보조 버튼으로 이루어집니다. 주 버튼은 한 화면에 하나까지 둡니다.

### 필터 바와 표 {#filter-bar-and-tables}

12. **표 위에는 필터 한 줄을 둡니다.** 검색, 드롭다운 필터, View 메뉴(밀도와 열), 오른쪽의 Export로 이루어집니다. 적용한 필터는 지울 수 있는 칩으로 보입니다. 필터 대화상자는 쓰지 않습니다. 표는 스크롤할 때 머리글 행과 첫 열을 고정하고, 행을 그 자리에서 펼칠 수 있으며, 32 px와 40 px 행 밀도를 고를 수 있고 사용자마다 그 선택을 기억합니다. 행 동작은 모든 행에 놓인 outline 버튼이 아니라, hover와 포커스 때 나타나는 아이콘 버튼입니다.

### 문구 {#microcopy}

13. **짧은 평서문으로 씁니다.** 숫자 옆에 그 숫자의 출처와 다루지 않는 범위를 함께 적습니다. 판정하지 않고 사실을 적습니다("라이선스 커버리지가 나쁩니다"가 아니라 "컴포넌트 3개에 라이선스가 없습니다"). 같은 개념은 어디서나 같은 이름으로 부르고, BomLens가 쓰는 이름과 맞춥니다.

### 움직임과 단축키 {#motion-and-shortcuts}

14. **움직임은 150 ms 안팎으로 둡니다.** hover는 바탕색만 바꾸고, `prefers-reduced-motion`이 켜져 있으면 애니메이션을 없앱니다([마이크로인터랙션 가이드](#마이크로인터랙션-가이드) 참고). 키보드 단축키는 그 단축키가 실행하는 동작 옆에 키캡으로 보입니다.

### 규칙을 확인하는 방법 {#how-the-rules-are-checked}

- `tests/unit/design/numberCards.test.ts`는 모든 컴포넌트를 구문 분석해 숫자 카드를 찾으면 `file:line`과 컴포넌트 이름을 보이며 실패합니다. 카드는 컴포넌트 이름이 아니라 구조(주된 내용이 숫자 하나인 테두리 상자)로 판별합니다. `numberCardAllowlist.ts`의 허용 목록은 비어 있고, 시험이 계속 비어 있는지 확인합니다. 그래서 새 카드를 목록에 올려 통과시킬 수 없습니다.
- `npm run token:lint`는 `scripts/design-lint-rules.mjs`의 디자인 규칙을 적용합니다. 임의 글자 크기 금지, 굵기 400과 600만 사용, 정해진 자리에서만 브랜드 강조색 사용, risk 색을 글자 색으로 그대로 쓰지 않기, 굵은 왼쪽 테두리 금지, 안쪽 여백이 있는 상자를 심각도 색이나 위험 색의 옅은 색으로 칠하지 않기, 임의 그림자와 radius 금지입니다. 규칙마다 BomLens와 같은 규칙인지 포털 규칙인지 표시합니다. 지금 있는 위반은 `scripts/design-lint-baseline.json`에 파일과 규칙별 허용 건수로 기록하고, 이 건수는 줄어들기만 합니다. 규칙은 한 줄씩 읽으므로 클래스 목록이 여러 줄에 나뉘어 있으면 놓칠 수 있습니다.
- `tests/unit/design/colorAlphaModifier.test.ts`는 `src/`에서 쓰는 투명도 붙은 테마 색 클래스(`bg-brand/40`)를 모두 컴파일해, 규칙이 만들어지지 않는 클래스가 있으면 실패합니다. 투명도를 받을 수 없는 색에 투명도를 붙인 요소가 아무것도 그리지 않던 결함을 막습니다.
- 공용 컴포넌트는 규칙 가운데 자기 몫을 단위 시험으로 확인합니다. 0인 건수 행은 흐리고 아무것도 열지 않으며, 0인 분포 칸은 흐리게 그리고, 모든 심각도에 도형이 있습니다.

자동 검사가 없는 원칙은 리뷰에서 확인합니다. 건수가 센 행을 정확히 여는지(2), 파생 지표를 지표 행으로 보이는지(3), 숫자를 한 곳에만 크게 보이는지(4), 빨강을 Critical·오류·실패에만 쓰는지(7, 옅은 색 규칙 밖), 카드 안에 카드를 두지 않는지(9), 숫자의 `tabular-nums`와 식별자의 고정폭 글꼴(10), 화면당 주 버튼 하나(11), 목록마다 필터 줄과 행 동작(12), 문구와 용어(13, 한국어 문체 린트 제외), 움직임(14)입니다.

## 컴포넌트 규약

모든 화면은 `apps/frontend/src/components/primer/`의 공용 컴포넌트를 거쳐 `@primer/react` 위에 만듭니다. 공용 컴포넌트는 화면이 이미 쓰던 어휘(`Button`의 `variant`와 `size`, 대화상자의 `open`과 `onOpenChange`)를 그대로 두고 Primer에 대응시킵니다. 그래서 화면은 한 곳에서만 import하고 Primer의 스타일에 직접 손대지 않습니다. 색은 위 토큰에서만 가져오며, `src/primer.css`가 Primer의 변수를 토큰에 연결합니다.

### Page header

`apps/frontend/src/components/PageHeader.tsx`

모든 라우트는 헤더를 `PageHeader`로 렌더링하며, 형식은 하나입니다([원칙 11](#page-header-pattern)). `h1`, 그 아래 선택적 설명 문장(`description`), 메타 줄 하나, 오른쪽 보조 동작(`actions`)으로 이루어집니다. chrome은 `bg-background` + `border-b`입니다.

- `meta`가 메타 줄입니다. 흐린 작은 글자에 숫자는 `tabular-nums`로 씁니다. 배열로 넘기면 항목 사이에 가운뎃점이 들어가고(`Projects 42 · Updated 2 min ago`), 빈 항목은 가운뎃점과 함께 빠집니다. 좁은 화면 게이트가 숫자를 넓혀 볼 수 있도록 숫자마다 별도 노드에 둡니다. 헤더 루트의 test id에 `-meta`를 붙인 것이 이 줄의 test id입니다.
- `actions` 슬롯은 호출하는 쪽의 마크업이라 버튼과 메타에 붙은 하네스 `data-testid`가 그대로 남습니다. 화면당 주 버튼은 하나까지입니다.
- 48 px `bar` 변형은 DA-1에서 없앴습니다. 대시보드, 프로젝트, 그룹, 검색, 인벤토리도 같은 형식으로 그리며, 대시보드의 "마지막 갱신" 표시는 오른쪽 슬롯에서 메타 줄로 옮겼습니다.

`<header><h1>` 블록을 직접 만들지 말고, 정말 새 레이아웃이 필요하면 `PageHeader`를 확장하세요. **예외:** 상세 페이지(프로젝트 상세, 컴포넌트와 취약점 상세, Compare, 스캔 상세)는 *브레드크럼 헤더*(`<nav>` 브레드크럼과 맥락 제목)를 쓰는데, `PageHeader`는 아직 이 형식을 다루지 않습니다. 이 페이지들은 직접 만든 헤더를 유지하되 글자는 같은 크기 체계를 따릅니다.

### 요약 상자 {#summary-box}

`apps/frontend/src/components/primer/SummaryBox.tsx` · `SummaryCountRow.tsx` · `SummaryMetricRow.tsx`

[원칙 5](#summary-boxes-and-distribution-bars)의 목록형 상자입니다. 1 px 테두리, `rounded-md`, 그림자 없는 섹션이고, 흐린 머리에는 14 px semibold 제목, 선택적 `subtitle` 문장(건수를 싣는 자리이며 숫자마다 `tabular-nums` 노드에 둡니다), 선택적 `end` 힌트나 링크가 있습니다. 그 아래가 행입니다. `layout="body"`로 두면 행 대신 분포 막대 같은 내용을 여백과 함께 담고, `layout="flush"`로 두면 여백 없이 담아 표의 행이 테두리까지 이어집니다.

본문 아래에는 `source`와 `limit`로 각주를 답니다(DA-4). `source`는 "출처:"로 시작하는 한 문장으로 숫자를 어디서 가져왔는지 적으며, 불러오는 중과 오류 상태를 포함해 모든 요약 상자에 둡니다. `limit`는 숫자에 알려진 한계(기간, 행 수 상한, 보관된 프로젝트 제외)가 있을 때만 쉬운 문장 하나로 적습니다. 기간이나 상한은 문구에 숫자를 적지 말고 응답 값을 씁니다.

- **건수 행**(`SummaryCountRow`): 16 px 아이콘, 두 줄 글(무엇을 센 것인지, 그다음 출처), Counter, 오른쪽 화살표(›)로 이루어집니다. 행 전체가 그 건수가 센 행 집합을 엽니다(`to`, `href`, 또는 같은 화면을 거르는 `onSelect`). 0은 흐리게 보이고 아무것도 열지 않습니다. 그 행만 정확히 담은 목록이 없는 건수는 대상 없이 두며, 화살표 없이 보이고 아무것도 열지 않습니다.
- **지표 행**(`SummaryMetricRow`): 라벨, 값, 증감(`delta`, 화살표와 좋음·나쁨·중립 톤, 빨강은 쓰지 않음), 선택적 64 x 16 스파크라인, 출처와 집계 기간을 적은 흐린 한 줄입니다. 그 숫자를 설명하는 화면으로 연결합니다. 행 자체에는 틀이 없어서 숫자 카드 검사가 카드로 보지 않습니다(`numberCards.test.ts`에 이 경우를 고정한 시험이 있습니다).
- test id: 상자의 id 뒤에 `-head`, `-subtitle`, `-end`, `-rows`나 `-body`를 붙이고, 행의 id 뒤에 `-link`, `-count`, `-value`, `-delta`, `-sparkline`, `-source`를 붙입니다.

### 분포 막대 {#distribution-bar}

`apps/frontend/src/components/primer/DistributionBar.tsx` · `distributionSegments.ts`

양 끝이 둥근 8 px 막대이고 구간 사이는 2 px 띄웁니다. 0이 아닌 분류마다 구간 하나를 그리고 길이는 건수에 비례합니다. 막대는 대체 텍스트가 있는 그림 하나입니다. 그 아래가 범례입니다. `legend="cells"`는 심각도 격자(도형과 숫자 아래에 라벨), `legend="chips"`는 테두리 있는 라이선스 칩 줄입니다. 건수가 있는 범례 항목은 링크(`to`)나 필터 버튼(`onSelect`, `selected`를 주면 `aria-pressed`)이고, 0인 항목은 흐리게 보이며 동작하지 않습니다. 선택된 칩은 강조색이 아니라 중립 진회색입니다. `severitySegments`와 `licenseClassSegments`가 알맞은 도형과 색으로 구간을 만듭니다.

### 심각도와 라이선스 분류 라벨 {#severity-and-licence-class-labels}

`apps/frontend/src/components/primer/SeverityLabel.tsx` · `LicenseClassLabel.tsx` · `Marker.tsx`

10 px 도형, 단어, 선택적 건수(별도 `tabular-nums` 노드)를 담은 테두리 알약 모양입니다. 심각도는 Critical ◆, High ▲, Medium ●, Low ■, Info ○, None과 Unknown –입니다. 테두리는 등급 색, 단어는 그 색의 `-foreground` 음영, 도형은 등급 색 그대로이고 바탕은 칠하지 않습니다. `quiet`는 촘촘한 목록용으로 테두리를 중립색으로 두며, Critical은 예외입니다. `plain`은 등급을 나열하는 표 열에 씁니다. 테두리가 없고 단어는 흐린 글자이며 색은 도형에만 둡니다. Critical과 금지 라이선스는 단어를 본문 글자색으로 둡니다. 컴포넌트 표의 Policy 열과 Severity 열이 이 형태입니다. 라이선스 분류는 심각도와 겹치지 않는 도형을 씁니다. 금지는 더하기, 조건부는 육각형, 허용은 빈 고리 ○, 미상은 줄표 –이고, 색은 상태 토큰입니다(금지는 위험 상태이지 Critical 등급이 아닙니다). `SeverityBadge`와 `LicenseCategoryBadge`는 이 부품으로 그리며 test id(`severity-badge-<grade>`, `license-category-badge-<class>`)는 그대로입니다.

### 필터 바 {#filter-bar}

`apps/frontend/src/components/primer/FilterBar.tsx` · `ViewMenu.tsx` · `AppliedFilterChips.tsx` · `FilterField.tsx` · `DateRangeFilter.tsx` · `ListPagination.tsx`

표 위 한 줄입니다([원칙 12](#filter-bar-and-tables)). 검색(`search`), 화면의 드롭다운 필터(`filters`), 오른쪽에 View 메뉴와 내보내기(`exportAction`)를 둡니다. 적용된 필터(`applied`)는 아래에 지울 수 있는 칩으로 보이고, 둘 이상이면 "모두 지우기"가 붙습니다. 걸러진 것이 없으면 칩 줄은 그리지 않습니다. View 메뉴는 행 높이를 정하고, 표가 `columns`를 넘기면 열을 켜고 끕니다. 필수 열은 숨길 수 없습니다.

- **라벨.** 드롭다운은 모두 `FilterField` 안에 둡니다. `FilterField`는 보이는 `<label>`을 같은 줄 왼쪽에 붙이므로, 줄 안의 컨트롤이 모두 한 기준선에 놓이고 이름 없는 컨트롤이 생기지 않습니다. 드롭다운과 검색은 작은 크기(28px)를 씁니다.
- **날짜.** 날짜 범위는 `DateRangeFilter`를 씁니다. 자주 쓰는 범위를 고르는 드롭다운과, ISO 날짜(`YYYY-MM-DD`) 두 개를 입력하는 기간 지정으로 이루어지며, 입력값은 실제 날짜일 때만 적용됩니다. 브라우저 기본 날짜 입력은 운영체제 언어로 달력을 그리므로 쓰지 않습니다.
- **보조 동작.** 새로 고침은 이름이 있는 투명 아이콘 버튼으로, 내보내기와 함께 오른쪽 끝에 둡니다.
- **페이지 이동.** 페이지가 나뉜 목록은 표 바로 아래에 `ListPagination`을 둡니다. 왼쪽에 현재 위치, 오른쪽에 이전과 다음이 있고, 창 아래쪽에 고정하지 않습니다. 첫 페이지와 마지막 페이지에서 더 갈 곳이 없는 버튼은 `disabled`가 아니라 `aria-disabled`로 표시해 키보드 초점을 유지합니다. 같은 이유로 다음 페이지를 불러오는 동안에도 페이지 이동 부품을 화면에 남겨 둡니다. 쿼리에 `placeholderData`를 주면 됩니다.

### Counter와 건수가 붙은 필터 칩 {#counter-and-counted-filter-chips}

`apps/frontend/src/components/primer/Counter.tsx` · `FilterChips.tsx`

`Counter`는 숫자 카드 대신 쓰는 작고 둥근 건수입니다. 요약 문장의 낱말 옆, 칩 안, 탭 옆에 둡니다. 숫자는 `tabular-nums` 노드 하나에 따로 두고, 0은 흐리게 그립니다. `FilterChips`는 하나만 고르는 필터로, 칩마다 그 칩이 남기는 행 수가 붙습니다(BomLens의 "All 2 · Fix available 2 · No fix yet 0"). 칩을 고르면 아래 표가 걸러집니다. 고른 칩은 중립 진회색이고, 건수가 0인 칩은 흐리게 그리며 고를 수 없습니다.

### 표 밀도, 고정 영역, 행 동작 {#table-density-fixed-parts-and-row-actions}

`apps/frontend/src/hooks/useTableDensity.ts` · `lib/tableDensity.ts` · `components/primer/TableFrame.tsx` · `RowActions.tsx`

- **밀도.** 촘촘함 32 px와 보통 40 px(기본값) 두 단계이고, 모든 표에 한 가지 선택이 적용되며 브라우저 저장소의 `table-density`에 남습니다. 앱 셸이 이 값을 루트 요소에 적고 `index.css`가 `--table-row`로 바꾸므로, `height: var(--table-row)`로 그리는 행은 코드 변경 없이 따라갑니다. 일반 `<table>`의 셀은 촘촘함 단계에서 위아래 여백이 절반으로 줄어듭니다. 가상 목록은 `useTableDensity()`의 `rowHeight`를 읽습니다.
- **고정 영역.** `.table-sticky-head`는 머리글 행을 스크롤 영역 맨 위에 고정하고, `.table-sticky-first`는 첫 열을 왼쪽에 고정합니다. 첫 열 셀은 불투명하고 행 hover를 따라갑니다. `TableFrame`이 테두리 틀을 그리고 두 유틸리티를 붙입니다(`stickyHeader`는 기본으로 켜짐, `stickyFirstColumn`, `maxHeight`). 틀은 언제나 가로로 스크롤되므로, 휴대폰보다 넓은 표는 잘리지 않고 틀 안에서 스크롤됩니다. 행을 아래로 스크롤하는 동안에도 머리글 행이 보이게 하려면 `maxHeight`를 지정합니다.
- **행 동작.** 행에 `ROW_ACTIONS_ROW_CLASS`를 붙이고 아이콘 버튼(`IconButton variant="invisible" size="small"`)을 `RowActions` 안에 둡니다. 행에 마우스를 올리거나 행 안에 포커스가 있을 때까지 흐리게 감춰 두지만 Tab 순서에는 남고, hover가 없는 기기에서는 항상 보입니다.

### 컴포넌트 대응표 {#component-map}

화면을 이루는 구성 요소와 그것을 그리는 컴포넌트입니다. 파일은 모두 `apps/frontend/src/components/` 아래에 있습니다. 구성 요소는 BomLens가 쓰는 것을 따르므로 두 제품에서 화면이 같은 방식으로 읽힙니다. 지표 행은 포털에만 있습니다. 화면에서 구성 요소를 새로 만들지 말고 이 컴포넌트를 씁니다.

| 구성 요소 | 컴포넌트 | 파일 | 하는 일 |
|---|---|---|---|
| 글로벌 바와 사이드바 | `AppShell` | `AppShell.tsx` | 글로벌 바, 접히는 사이드바, 사이드바 항목 옆 Counter 배지 |
| 명령 팔레트 | `CommandPalette` 위의 `CommandMenu` | `CommandMenu.tsx`, `primer/CommandPalette.tsx` | ⌘K로 여는 검색과 이동 |
| 페이지 헤더 | `PageHeader` | `PageHeader.tsx` | `h1`, 가운뎃점으로 잇는 메타 줄 하나, 오른쪽 보조 동작 |
| 요약 상자 | `SummaryBox` | `primer/SummaryBox.tsx` | 제목과 부제가 있는 muted 머리, 행이나 본문, 출처와 한계 각주 |
| 건수 행 | `SummaryCountRow`, `SummaryRowLink` | `primer/SummaryCountRow.tsx`, `primer/SummaryRowLink.tsx` | 아이콘, 두 줄 글, Counter, 펼침 표시. 센 행을 열고, 0이면 누를 수 없음 |
| 지표 행(포털 전용) | `SummaryMetricRow` | `primer/SummaryMetricRow.tsx` | 라벨, 값, 증감, 스파크라인, 출처와 집계 기간 |
| 분포 막대와 범례 | `DistributionBar` | `primer/DistributionBar.tsx`, `primer/distributionSegments.ts` | 8px 분할 막대. 범례는 심각도 칸이나 라이선스 칩 |
| 심각도 라벨 | `SeverityLabel`(`SeverityBadge` 경유) | `primer/SeverityLabel.tsx` | 도형, 단어, 건수가 든 테두리 알약 |
| 라이선스 분류 라벨 | `LicenseClassLabel`(`LicenseCategoryBadge` 경유) | `primer/LicenseClassLabel.tsx` | 라이선스 분류 도형, 상태 토큰 색 |
| 도형 표시 | `Marker` | `primer/Marker.tsx` | 범례와 촘촘한 칸에 쓰는 10px 도형 |
| Counter | `Counter` | `primer/Counter.tsx` | 문장, 칩, 탭 안의 작은 둥근 건수. 0은 흐리게 |
| 건수 붙은 필터 칩 | `FilterChips` | `primer/FilterChips.tsx` | 칩마다 남는 행 수가 붙은 단일 선택 필터 |
| 필터 바 | `FilterBar`, `FilterField`, `DateRangeFilter` | `primer/FilterBar.tsx`, `primer/FilterField.tsx`, `primer/DateRangeFilter.tsx` | 검색, 라벨 붙은 드롭다운, 기간, View 메뉴, Export를 한 줄에 |
| 적용된 필터 칩 | `AppliedFilterChips` | `primer/AppliedFilterChips.tsx` | 지금 걸린 필터를 지울 수 있는 칩과 "모두 지우기" |
| View 메뉴와 밀도 | `ViewMenu`, `useTableDensity` | `primer/ViewMenu.tsx`, `../hooks/useTableDensity.ts`, `../lib/tableDensity.ts` | 행 높이 32px 또는 40px를 기억하고 열을 켜고 끔 |
| 표 틀 | `TableFrame` | `primer/TableFrame.tsx`, `../index.css` | 테두리 틀, 자체 가로 스크롤, 머리글 행과 첫 열 고정 |
| 정렬 가능한 열 머리 | `SortableColumnHeader` | `primer/sortable-column-header.tsx` | 정렬 화살표와 `aria-sort`가 있는 머리 버튼 |
| 가상 표 본문 | `VIRTUOSO` 부품 | `primer/virtuoso-table-body.tsx` | 행이 많은 `react-virtuoso` 목록용 표 부품 |
| 행 동작 | `RowActions`, `IconButton` | `primer/RowActions.tsx`, `primer/IconButton.tsx` | 행에 마우스를 올리거나 초점이 오면 보이는 아이콘 버튼 |
| 페이지 이동 | `ListPagination` | `primer/ListPagination.tsx` | 표 바로 아래, 왼쪽에 위치, 오른쪽에 이전과 다음 |
| 배너 | `Banner`, `BannerItem` | `primer/Banner.tsx` | 내용 위의 알림. 같은 종류 여러 건은 배너 하나로 합침 |
| 인라인 알림 | `Notice` | `primer/Notice.tsx` | 양식이나 패널 안의 짧은 메시지 |
| 빈 상태 | `EmptyState` | `EmptyState.tsx` | 목록에 행이 없을 때 아이콘, 제목, 선택적 동작 |
| 로딩 | `Skeleton`, `TableRowsSkeleton`, `Spinner` | `primer/Skeleton.tsx`, `primer/skeletons.tsx`, `primer/Spinner.tsx` | 내용은 스켈레톤, 스피너는 버튼 안에서만 |
| 진행 | `Progress` | `primer/progress.tsx` | 오래 걸리는 작업의 막대. 화면이 옆에 단계 라벨을 둠 |
| 드로어 | `position="right"`인 `PrimerDialog` | `primer/PrimerDialog.tsx` | 오른쪽에서 열리는 상세 보기. 상태는 URL에 둠 |
| 대화 상자 | `PrimerDialog` | `primer/PrimerDialog.tsx` | 확인과 짧은 양식 |
| 탭 | `Tabs` | `primer/tabs.tsx` | 활성 탭에 남색 밑줄이 있는 탭 줄 |
| 세그먼트 컨트롤 | `SegmentedControl` | `primer/SegmentedControl.tsx` | 보기 사이의 단일 선택. 선택된 칸은 중립색 |
| 버튼 | `Button`, `IconButton`, `CopyButton` | `primer/Button.tsx`, `primer/IconButton.tsx`, `primer/copy-button.tsx` | 주 버튼은 화면당 하나, 나머지는 outline이나 invisible |
| 양식 컨트롤 | `Input`, `Textarea`, `Checkbox`, `Switch`, `ComboboxPopover` | `primer/Input.tsx`, `primer/Textarea.tsx`, `primer/Checkbox.tsx`, `primer/switch.tsx`, `primer/ComboboxPopover.tsx` | 라벨이 있고 오류를 바로 옆에 보이는 컨트롤 |
| 토스트 | `ToastProvider`, `useToast` | `primer/toast.tsx` | 끝난 동작을 짧게 알림 |
| 단축키 | `ShortcutHelpDialog` | `ShortcutHelpDialog.tsx` | 단축키 목록을 키캡으로 보임 |
| 테마와 언어 | `ThemeToggle`, `LanguageToggle` | `ThemeToggle.tsx`, `LanguageToggle.tsx` | 라이트, 다크, 시스템. 영어 또는 한국어 |

### Button

`apps/frontend/src/components/primer/Button.tsx`

- 기본 variant: Primer의 주 버튼, `--primary`의 네이비 채움.
- `outline`: 테두리가 있는 기본 버튼, 보조 액션.
- `ghost`: 투명 버튼, hover tint 만, nav 항목 · toolbar 액션.
- `destructive`: 위험 버튼, Critical-aligned 빨강, 되돌릴 수 없는 액션 전용 (delete · revoke · reject).
- 아이콘과 라벨은 한 줄에 놓입니다. `size="icon"`은 정사각 버튼이며 `aria-label`이 필요합니다.
- Hover / focus transition: `transition-colors duration-fast ease-out` (150 ms).
- 모든 variant에 focus ring 포함.

### Input / Select / Checkbox

- Border 색 `--input` · focus ring `--ring`.
- Disabled 상태: `bg-muted text-muted-foreground`.
- Error 상태: `border-destructive` + `aria-live="polite"` 메시지가 필드 아래.

### Card

- 상자는 캔버스와 같은 면 위에 1 px `border`, `rounded-md`(6 px)를 쓰고 그림자를 쓰지 않습니다. 떠 있는 느낌(`shadow-md`)은 팝오버, 메뉴, 툴팁에만 쓰고, 드로어와 대화상자는 `shadow-lg`를 씁니다.
- 카드 안에 카드를 넣지 않고, 주된 내용이 숫자 하나인 카드를 만들지 않습니다. 요약은 [요약 상자](#summary-boxes-and-distribution-bars)를 세로로 쌓아 보입니다.
- `Card` 기본 부품은 아직 `rounded-lg`와 `shadow-sm`을 그립니다. 기존 화면은 요약을 요약 상자로 바꾸면서 이 부품을 떠납니다.

### Table

- 행 높이는 기본 40 px이고, 읽는 사람이 촘촘함을 고르면 32 px입니다([표 밀도](#table-density-fixed-parts-and-row-actions)). 헤더 tint는 `bg-muted`입니다.
- Sortable 컬럼 헤더는 라벨 옆 12 px chevron.
- 행 hover: `bg-muted/50` + 150 ms transition.
- 1 k+ 행이면 virtual scrolling (`react-virtuoso`).
- 심각도 열은 항상 색에 단어와 도형을 함께 씁니다. [심각도와 라이선스 분류 라벨](#severity-and-licence-class-labels)을 참고하세요.
- 행 동작은 모든 행의 테두리 버튼이 아니라 `RowActions` 안의 아이콘 버튼입니다.

### Drawer (`PrimerDialog`, `position="right"`)

- 오른쪽 slide-in, **콘텐츠 밀도에 따라 폭 480 ~ 640 px**.
- 드로어 패널에 `shadow-lg`.
- 200 ms `ease-out` slide.
- 드로어 상태는 **URL 인코딩** (`?drawer=component:abc123`) — 리로드 후 살아남음.
- 드로어는 **빠른 확인** 용 — 표 행의 전체 payload · CVE의 CVSS 분해 · 컴포넌트의 라이선스 체인. 페이지 nav는 **깊은 작업** 용 — 일괄 편집 · 다단계 승인 · 스캔 설정.

### Dialog (`PrimerDialog`)

- 모든 모달과 드로어가 쓰는 하나의 래퍼입니다. Primer 자체의 닫기 버튼 라벨은 영어로 고정되어 있어, 번역된 닫기 버튼을 직접 제공합니다. API 키를 한 번만 보여 주는 대화상자처럼 반드시 직접 응답해야 하는 대화상자는 `dismissible={false}`로 두며, 이 경우 닫기 버튼이 없고 Escape와 배경 클릭은 동작하지 않습니다.
- `--overlay` 토큰으로 칠한 backdrop 위 중앙 정렬 모달.
- `rounded-xl` (12 px) · `shadow-lg`.
- **Destructive confirmation** (프로젝트 삭제 · API key revoke)과 **인라인 생성 플로우** (새 프로젝트 · 새 팀) 전용.

### EmptyState

`apps/frontend/src/components/EmptyState.tsx`

- 중앙 정렬, max-width 420 px.
- 레이어드 아이콘 메달리온 (W12-D) — 부드러운 동심 muted 링 둘 뒤에 떠 있는 흰 안쪽 원판이 아이콘을 담음 — 그 아래 타이틀 (semibold) · 설명 (muted) · 단일 primary CTA. `illustration`을 넘기면 메달리온 대신 더 풍부한 인라인 SVG로 교체(인라인만, 새 에셋 없음).
- 용도: 빈 목록 · 빈 검색 결과 · 빈 드로어 탭 · 첫 사용 온보딩 카드.

### Skeleton

`apps/frontend/src/components/primer/Skeleton.tsx` · `skeletons.tsx`

- `Skeleton`은 기본 바(`animate-pulse` · `rounded-sm`). 전폭 바 하나보다, 최종 레이아웃을 닮은 composite 스켈레톤을 써서 콘텐츠가 reflow 없이 자리잡게 합니다.
- `TableRowsSkeleton`은 로딩 테이블에 컬럼별 셀(컬럼당 너비 하나)을 렌더링. 테이블은 `aria-busy` 유지, 스켈레톤 행은 `aria-hidden`.

### Badge

`apps/frontend/src/components/primer/badge.tsx`

Risk-tinted variant는 상태 단어와 디자인 시스템 색을 짝지움. 배경은 `bg-risk-X/10` — 칩이 색 tint로 읽히도록. 텍스트는 그 severity의 `-foreground` 토큰 — 렌더링 대비가 WCAG AA 4.5:1을 통과 — [Severity 색 접근성](#severity-색-접근성) 참고.

Risk 톤은 심각도에만 씁니다. 그 밖의 톤이 두 가지 있습니다. `accent`(`bg-brand-subtle text-brand`)는 분류와 장식 라벨에, `progress`(`bg-status-info-subtle text-status-info-foreground`)는 실행 중인 스캔이나 진행 중인 검토처럼 진행 중인 상태에 씁니다. 두 톤 모두 `statusTokenContrast.test.ts`가 라이트와 다크에서 대비를 확인합니다.

### Toast

`apps/frontend/src/components/primer/toast.tsx`

`AppProviders`에 마운트된 단일 `<ToastProvider>`가 우하단에 쌓이는 영역 하나를 렌더링하고, `useToast().toast(text, opts)`로 어디서든 띄웁니다. 토스트는 큐로 쌓이고 `aria-live` 영역으로 안내됩니다. 성공 토스트는 4초 뒤 자동으로 사라집니다. 오류 토스트는 사용자가 닫을 때까지 남고 `role="alert"`를 쓰며, 같은 키의 오류가 다시 나면 앞의 것을 대체합니다. 모든 토스트에 닫기 버튼이 있고, 토스트를 닫으면 포커스가 다음 토스트나 원래 있던 곳으로 돌아갑니다. 오류 토스트는 polite 라이브 영역 밖에 표시되어 화면 낭독기가 한 번만 읽으며, 로그인한 사용자가 바뀌면 지워집니다.

- **피드백 규칙.** 성공 · 비차단 알림은 토스트, 폼 검증 에러는 필드 옆 **인라인**(RFC 7807 `detail`) — 사용자가 놓칠 토스트로 쓰지 않습니다.
- **test-id 계약.** `testId` 기본값은 `"admin-toast"` 이고 토스트는 `data-tone` + `data-toast-key`를 달아, 모든 e2e 하네스가 선택하는 마크업(`[data-testid="admin-toast"][data-tone][data-toast-key]`)을 그대로 냅니다. `tone`(`success` / `error`)과 locale 독립 `key`를 넘깁니다. ScanCancelButton 만 `testId: "scan-cancel-toast"`로 덮어씁니다.
- **예외.** 두 표면은 자체 로컬 토스트를 유지합니다: 스캔 상세의 다운로드 알림(success / error 톤이 아닌 중립 `data-toast-variant`)과 Settings 탭의 인라인 `settings-toast` 저장 확인. 둘 다 자체 테스트 계약이 있고 success / error 모델에 맞지 않습니다.

## 컴포넌트 기반

새 컴포넌트는 `@primer/react` 패키지 위에 만듭니다. 디자인 토큰은 `@primer/primitives`, 아이콘은 `@primer/octicons-react`를 씁니다. 세 패키지는 정확한 버전으로 고정합니다. 모든 화면이 이를 사용하며 `components/ui`는 없어졌습니다.

- **색 모드.** Primer는 `<html>`의 속성 세 개(`data-color-mode`, `data-light-theme`, `data-dark-theme`)로 테마를 읽습니다. 이 속성은 `dark` 클래스와 함께 `index.html`의 첫 페인트 스크립트와 `applyTheme`에서 씁니다. 그래서 두 체계가 어긋나지 않고 화면이 깜박이지 않습니다. `data-color-mode`에는 `auto`가 아니라 확정된 모드(`light` 또는 `dark`)가 들어갑니다. `themeGuard.test.ts`가 라이트, 다크, 시스템(OS 설정별)에서 클래스와 속성이 일치하는지 확인합니다.
- **프로바이더.** `PrimerRoot`가 앱 전체를 컨텍스트 전용 `ThemeProvider`로 감쌉니다. 테마 상태가 React 상태가 아니라 모듈 변수이므로, 색 모드는 `MutationObserver`로 `<html>`의 `dark` 클래스를 따라갑니다.
- **덮어쓰기 파일.** `src/primer.css`는 primitives 테마 파일 뒤에 불러오며, Primer 변수(글꼴 스택, 강조색, 초점 윤곽선, 주 버튼, 선택된 컨트롤, 밑줄 탐색의 현재 표시)를 `index.css`의 토큰에 연결합니다. 색 리터럴은 쓰지 않습니다. primitives 테마 파일의 선택자가 이미 속성 두 개를 요구하므로, 덮어쓰기 선택자는 색 모드 속성 세 개를 모두 가져야 우선합니다. 테스트는 선택자, 모든 값이 올바른 표기로 실제 토큰을 가리키는지, 덮어쓴 변수가 설치된 primitives에 있는지를 확인합니다.
- **`BaseStyles` 금지.** Primer의 전역 스타일시트는 문서 전체의 초점, 링크, 글꼴 규칙을 바꾸므로 Primer를 쓰지 않는 화면까지 달라집니다. 그래서 쓰지 않습니다. 글꼴과 색은 `src/primer.css`만 거쳐 Primer 컴포넌트에 전달됩니다.
- **왼쪽 강조선 금지.** Primer는 탐색 목록, 필터 목록, 트리 뷰에서 현재 항목의 왼쪽 가장자리에 장식용 막대를 그립니다. 이 디자인은 굵은 왼쪽 막대를 쓰지 않으므로 `src/primer.css`가 숨깁니다. 테스트는 설치된 Primer 스타일시트에서 이런 막대를 그리는 규칙을 모두 찾아, 각각에 숨김 규칙이 있는지 확인합니다.
- **상표 아이콘 금지.** `@primer/octicons-react`에는 로고와 제품 마스코트가 들어 있습니다. ESLint `no-restricted-imports` 규칙이 이를 막고, 규칙을 우회하는 하위 경로 import도 함께 막습니다. 예외는 `src/features/integrations/GitHubMark.tsx` 한 파일뿐입니다.
- **색 경로.** `npm run token:lint`는 `src/primer.css` 밖에서 Primer의 `sx` 색 키와 `var(--fgColor-*)`, `var(--bgColor-*)`, `var(--borderColor-*)`를 직접 읽는 코드도 잡아냅니다. 이런 코드는 위험도·상태 토큰을 우회합니다.
- **공용 부품.** `Button`, `Input`, `Textarea`, `Label`, `Banner`, `Notice`와 `alert`(메시지), `PrimerDialog`, `ComboboxPopover`(검색형 선택기), `multi-select`, `tabs`, `switch`, `progress`, `Skeleton`과 `skeletons`, `toast`, `CommandPalette`, `sortable-column-header`, `copy-button`, `badge`, `card`, `typography`. Primer에 대응하는 부품이 없으면 동작은 헤드리스 라이브러리에 맡기고(팔레트와 선택기 목록은 `cmdk`, 탭·진행 막대·필터 메뉴는 Radix, 긴 표는 `react-virtuoso`) 모양은 토큰에서 가져옵니다.
- **배너.** 화면 내용 위의 알림은 `Banner`(Primer의 Banner)로 씁니다. 제목 줄, 짧은 설명, 그리고 **자세히** 아래에 접어 둔 긴 설명으로 이뤄집니다. 같은 종류의 알림이 여럿이면 상자를 쌓지 않고 배너 하나에 한 줄씩(`BannerItem`) 넣습니다. 치명 배너는 화면과 같은 바탕과 테두리에 빨간 아이콘을 씁니다. 경고, 정보, 성공 배너는 라이트 테마에서 상태 색을 옅게 깔고, 다크 테마에서는 카드 바탕을 씁니다. 폼이나 상자 안의 메시지에 쓰는 `Notice`와 `alert`도 같은 색 규칙을 따릅니다.
- **예산과 고지.** `npm run bundle:budget`은 진입 청크 390 KB 외에 CSS gzip 합계도 76 KB로 제한합니다. `npm run build`는 모든 운영 의존성의 라이선스 전문을 담은 `dist/licenses/frontend-third-party.txt`도 만듭니다. 웹 빌드가 이 파일을 제공하고 이미지의 `/licenses/`에도 들어갑니다.

## 마이크로인터랙션 가이드

W11-F polish phase가 모든 인터랙티브 transition의 타이밍 · easing을 표준화. 컴포넌트는 토큰에서 motion을 가져옵니다 — 새 값을 hand-roll 하지 않습니다.

| Interaction | Duration | Easing | Property |
|---|---|---|---|
| Button / link hover | 150 ms (`--duration-fast`) | `--ease-out` | `background-color`, `color`, `border-color` |
| 배지 tint shift on hover | 150 ms | `--ease-out` | `background-color` |
| Focus ring fade-in | 150 ms | `--ease-out` | `box-shadow`, `outline` |
| 드롭다운 / popover open | 200 ms (`--duration-base`) | `--ease-out` | `opacity`, `transform: translateY` |
| 드로어 slide | 200 ms | `--ease-out` | `transform: translateX` |
| 다이얼로그 open | 200 ms | `--ease-out` | `opacity` (backdrop), `transform: scale` (panel) |
| 탭 인디케이터 이동 | 200 ms | `--ease-out` | `transform: translateX` |
| 페이지 크롬 — 사이드바 접기 | 250 ms (`--duration-slow`) | `--ease-out` | `width` |
| 라우트 전환 진입 | 250 ms (`--duration-slow`) | `--ease-out` | `opacity` (`<main>`을 pathname으로 key) |
| 스켈레톤 pulse | 2000 ms loop (`animate-pulse`) | `ease-in-out` | `opacity` |

**브라우저 기본 easing 사용 금지.** 항상 `--ease-out` 참조 — 모션이 제품 전반에 걸쳐 단일 언어로 읽혀야 합니다.

**Reduced motion.** `index.css`의 전역 `@media (prefers-reduced-motion: reduce)` 가드가 위의 모든 애니메이션 · transition을 ~0으로 줄이고(부드러운 스크롤도 끔), reduced motion을 요청한 사용자는 즉시 상태 변화를 받습니다 — [접근성](#접근성) 참고.

## 접근성

포털은 **WCAG 2.1 Level AA**를 목표로 합니다. 세 가지 정책으로 구체화.

### 색 대비 — 본문 4.5:1 · UI 3:1

| 쌍 | 비율 | 비고 |
|---|---|---|
| `--foreground` on `--background` | 17.72:1 | 본문. AAA. |
| `--foreground` on `--card` | 17.72:1 | 카드 위 본문. AAA. |
| `--muted-foreground` on `--background` | 5.20:1 | Caption · 보조 텍스트. AA. |
| `--muted-foreground` on `--card` | 5.20:1 | 카드 위 caption. AA. |
| `--primary-foreground` on `--primary` | 6.70:1 | Primary 버튼 라벨. AA. |
| `--destructive-foreground` on `--destructive` | 4.63:1 | Destructive 버튼 라벨. AA. |
| `--ring` on `--background` | 6.70:1 | Focus ring. |

장식용 border (`--border` on `--background`, 1.23:1)는 **의도적으로 저대비**입니다. 시각 분리용일 뿐 정보성 UI 요소가 아니며 WCAG 1.4.11의 면제 대상입니다.

### Severity 색 접근성

Severity hex (`#dc2626` / `#ea580c` / `#ca8a04` / `#0891b2` / `#71717a`)는 채움 색입니다. Light tint 위 **본문 텍스트**로 쓰이면 2.5:1까지 떨어져 AA 실패. 해결은 색이 아닌 구조 — severity 톤이 텍스트로 쓰일 때 렌더링 텍스트 색은 같은 hue의 더 짙은 shade, 곧 그 severity의 `-foreground` 토큰입니다.

| Tone | Tint 배경 | 텍스트 색 | 카드 위 대비 |
|---|---|---|---|
| `critical` | `bg-risk-critical/10` | `text-risk-critical-foreground` (`#b91c1c`) | 5.54:1 |
| `high` | `bg-risk-high/10` | `text-risk-high-foreground` (`#9a3412`) | 6.46:1 |
| `medium` | `bg-risk-medium/10` | `text-risk-medium-foreground` (`#854d0e`) | 6.21:1 |
| `low` | `bg-risk-low/10` | `text-risk-low-foreground` (`#155e75`) | 6.45:1 |
| `info` | `bg-risk-info/10` | `text-risk-info-foreground` (`#52525b`) | 6.85:1 |

G0-7 이전에는 이 색들을 Tailwind 팔레트 클래스(`text-red-700`)로 적고 측정값은 코드 주석에 남겼습니다. 지금은 토큰이므로 같은 조합을 어디서나 재사용하고, 위 수치는 주석이 아니라 테스트에서 나옵니다.

**도형 기호**(`SeverityLabel`, 차트 범례, 분포 막대 범례. [심각도 도형](#severity-shapes) 참고)는 본문 글자가 아니므로 `--risk-X` 색을 그대로 쓰고, 어둡게 하는 것은 글자 색뿐입니다. 아직 점을 그리는 화면은 도형으로 옮겨 갑니다. 참조 구현은 `apps/frontend/src/components/primer/SeverityLabel.tsx`이고, `badge.tsx`의 위험 톤 배지는 위 표를 따릅니다.

한 가지는 분명히 적어 둡니다. `--muted-foreground`는 페이지 바탕 위에서 여유가 작으므로(5.20:1), risk tint 위에서는 AA를 통과하지 못합니다(critical `/20` tint 위 3.80:1). tint를 입힌 콜아웃 안의 보조 텍스트는 `text-foreground`를 쓰고 위계는 크기와 굵기로 표현합니다.

### 색이 신호의 단독 수단 아님

Severity가 표시되는 모든 곳에서 색은 심각도 단어, 도형(◆ Critical, ▲ High, ● Medium, ■ Low, ○ Info, – Unknown)과 함께 쓰고, 숫자가 있으면 숫자도 함께 씁니다. 포털은 흑백 화면에서도 쓸 수 있어야 합니다.

### 키보드 navigation

모든 interactive 요소는 `Tab`으로 도달 가능 · `Enter` / `Space`로 조작 가능. 포털은 열린 `Dialog` 내부 외에는 focus를 trap 하지 않습니다 (Dialog의 focus-trap은 의도된 것).

- 사이드바 링크: `Tab`으로 가시 항목 순환.
- 건너뛰기 링크: 인증된 모든 화면의 첫 tabstop. 포커스 전에는 `sr-only`, 포커스되면 보입니다. `Enter`를 누르면 포커스가 `<main id="main-content" tabindex="-1">`으로 이동하므로 다음 `Tab`이 문서 맨 위가 아니라 본문 안에서 이어집니다.
- 글로벌 바, DOM 순서: 메뉴(`lg` 미만) · 브랜드 · 팀 스위처 · 검색 트리거 · 알림 · 계정 메뉴. 전부 `Tab` 도달 가능합니다. 계정 메뉴에는 프로필 링크, 문서 링크, 단축키 목록, 테마와 locale 토글, 로그아웃이 들어 있고 `Esc`로 닫습니다. 팀 스위처는 `menuitemradio` 그룹이라 현재 팀이 장식용 체크 표시가 아니라 소리로 전달됩니다.
- 테이블 행: 드로어를 여는 행은 `<button>` 또는 `<a>`로 렌더링 · `Enter`로 활성화.
- 드로어: `Esc`로 닫기 · 첫 tabstop은 `X` 닫기 · 드로어 열려 있을 때 `Tab`이 패널 안에서 순환.
- 다이얼로그: 드로어와 같은 패턴 + focus-trap. `Esc`로 취소.
- Active filter chip: 각 칩의 `×`가 `<button>` · `Tab` 도달 가능.
- 콤보 박스 (`Select` · 검색): `↑ ↓`로 옵션 이동 · `Enter`로 확정 · `Esc`로 닫기.

### Form

- 모든 `<input>`은 `<label>`과 연결 — 시각적이거나 `aria-label`로.
- 에러 메시지는 필드 옆 `<p role="alert" aria-live="polite">`.
- 필수 필드는 라벨 옆 `*`와 `aria-required="true"`.
- 검증은 blur와 submit에서 — 모든 키입력마다 X (스크린리더 chatter).

### Live region

- Toast 알림은 `aria-live="polite"`.
- 스캔 progress bar는 `aria-live="polite"` · 단계 전환 시 라벨 업데이트 ("컴포넌트 탐지" → "CVE 매칭" → "보고서 생성").
- 장기 CI build-gate 출력은 `aria-live="polite"` — 스크린리더가 stage 전환을 알림.

## 변경 이력

| Wave | 일자 | 변경 |
|---|---|---|
| W11-A | 2026-05-27 | 토큰 재정의 — Vercel base + Linear polish. Primary `#0f172a` → `#18181b` · 배경 `#ffffff` → `#fafafa` · 새 radius / shadow / motion / focus-ring 토큰. |
| W11-B | 2026-05-27 | Foundation re-skin — Button / Input / Select / Card / Badge 새 토큰 · Project list가 첫 prototype 화면. |
| W11-C | 2026-05-27 | Table / Drawer / Dialog re-skin (PR #244). |
| W11-D | 2026-05-27 | 차트 re-skin: grid / axis / tooltip 토큰 (PR #245). |
| W11-E | 2026-05-27 | 8 EN + 3 KO before-after PNG 비교 (PR #246). |
| W11-F | 2026-05-27 | 마이크로인터랙션 polish — hover / focus / motion (PR #247). |
| W11-G | 2026-05-27 | 빈 상태 일러스트 (PR #248). |
| W11-H | 2026-05-27 | **A11y sweep + 디자인 시스템 문서.** Severity 배지 텍스트 색을 light tint 위 WCAG AA 통과로 짙게 (토큰 변경 없음). 본 페이지 추가. |
| W12-A | 2026-06-11 | **Craft 격상 — 타이포그래피 · 페이지 헤더 체계.** 타이포그래피 프리미티브(`PageTitle` · `SectionTitle` · `Subtitle` · `Body` · `Caption` · `Eyebrow`)와 공용 `PageHeader`(stacked · bar) 추가. 화면마다 어긋났던 페이지 제목 스케일(`text-lg` 대 `text-base`)과 헤더 chrome(`bg-card` 대 `bg-background`)을 통일. |
| W12-B | 2026-06-11 | **Craft 격상 — 전역 토스트.** `ToastProvider` + `useToast()`(큐 · 자동 사라짐 · `aria-live`) 추가, 손으로 짠 페이지별 토스트 11곳을 이전하면서 `admin-toast` / `data-toast-key` e2e 계약 보존. 스캔 상세 다운로드 알림 + Settings 인라인 확인은 문서화된 예외로 유지. |
| W12-C | 2026-06-11 | **Craft 격상 — 모션 (CSS-only).** 라우트 전환 진입 페이드(`<main>`을 pathname으로 key, 250 ms), 사이드바 접기 250 ms 정렬, 전역 `prefers-reduced-motion` 가드. 새 의존성 없음(tailwindcss-animate 만). 스켈레톤 문서를 실제 2000 ms `animate-pulse`로 정정. |
| W12-D | 2026-06-12 | **Craft 격상 — 빈 상태 · 로딩 폴리시.** EmptyState에 레이어드 아이콘 메달리온 + 선택적 `illustration` 슬롯 추가, 신규 `TableRowsSkeleton`이 Scans · Admin Users 테이블에서 컬럼별 로딩 셀(전폭 바 대체)을 렌더링. |
| W12-E/F | 2026-06-12 | **Craft 격상 — 가드레일 + 문서.** `/dev/design-preview`를 살아있는 컴포넌트 레퍼런스(타이포그래피 · 배지 · 빈 / 로딩 · 피드백)로 확장하고, 기여자 coding standards에 "프론트엔드 UI" 섹션 추가. 시각 회귀 베이스라인 확장(4 → ~15)은 CI / 운영자 후속 — darwin 개발 머신에서는 올바른 linux 베이스라인을 생성할 수 없음. |
| Primer | 2026-11 | **Primer 컴포넌트 전환.** 모든 화면이 `components/primer`의 공용 컴포넌트를 거쳐 Primer React를 사용합니다. `components/ui`의 shadcn primitives와 lucide 아이콘은 없애고 Octicons로 바꿨습니다. 드로어와 대화상자는 하나의 `PrimerDialog`를 공유하고, select, 메뉴, 선택기는 Primer의 select, 액션 메뉴, 앵커 오버레이를 씁니다. 프로젝트 · 스캔 · 관리자 · 정책 화면의 원시 팔레트 색은 상태 · 위험 토큰으로 옮겨, 다크 모드가 그대로 따라갑니다. |
| Accent | 2026-11 | **네이비 액센트와 청록 Low.** `--brand`, `--primary`, `--ring`을 네이비 `#1d4ed8`로 옮겼습니다(다크의 `--brand`·`--ring`은 `#60a5fa`). 틸은 로고(`--brand-on-ink`)에만 남습니다. `--risk-low`는 액센트와 색상이 겹치지 않도록 `#2563eb`에서 `#0891b2`로 옮겼고, foreground는 `#155e75` / `#22d3ee` 입니다. Low 색을 빌려 쓰던 심각도 외 호출부는 새 `accent`·`progress` 배지 톤, `--brand`, status 토큰으로 옮겼습니다. |
| Shared tokens | 2026-12 | **BomLens와 공유하는 중립 팔레트.** 두 테마의 중립 표면을 BomLens `bomlens-tokens.css`의 값으로 옮겼습니다. 이 파일은 바이트 단위 복사본으로 고정하고 `bomlensTokenParity.test.ts`가 대조합니다. 라이트: `--background` `#fafafa` → `#ffffff`, `--muted`/`--secondary`/`--accent` `#f4f4f5` → `#f5f7fa`. 다크: 캔버스 `#080c16` → `#0d1117`, 카드 `#11192d` → `#0d1117`, popover `#17213a` → `#151b23`, foreground `#f1f5f9` → `#fafafa`, border `#2d3b53` → `#3b3b40`, muted-foreground `#94a3b8` → `#a1a1aa`이며 글로벌 바도 함께 바뀌었습니다. 액센트, primary, `--input`, destructive, severity 색은 그대로입니다. |
| DA-1 | 2026-12 | **구성 원칙을 위한 공용 부품.** 건수 행과 지표 행이 있는 `SummaryBox`, `DistributionBar`, 도형을 쓰는 `SeverityLabel`과 `LicenseClassLabel`(`SeverityBadge`와 `LicenseCategoryBadge`가 이 부품으로 그림), 형식이 하나인 `PageHeader`(`bar` 변형 제거), View 메뉴가 있는 `FilterBar`, 모든 표가 함께 쓰는 32·40 px 표 밀도, `RowActions`, 표 고정 영역 유틸리티를 더했습니다. 화면은 DA-2와 DA-3에서 이 부품으로 옮깁니다. |
| DA-2 | 2026-12 | **숫자 카드 제거.** 대시보드, 프로젝트 화면과 나머지 화면의 숫자 카드를 건수 행, 지표 행, Counter, 개수 붙은 필터 칩, 범례, 헤더 메타 줄로 바꿨습니다. 숫자 카드 허용 목록은 비었고, 시험이 비어 있는 상태를 지킵니다. |

이전 "enterprise-style 2015" 미감 (`#0f172a` navy · 순백 canvas · 일관 8 px radius · shadow 없음 · 브라우저 기본 easing)은 W11로 완전 은퇴.

## 참고

- [아키텍처](../reference/architecture.md) — backend / frontend / 스캔 파이프라인 개요.
- [코딩 표준](./coding-standards.md) — 포맷·린트·커밋 규약.
- 여기 정리된 디자인 결정은 프로젝트 내부 기획 문서와 함께 관리되며, 그 문서들은 이 사이트로 공개되지 않습니다. 토큰 계약은 이 페이지가 공개 기준입니다.
