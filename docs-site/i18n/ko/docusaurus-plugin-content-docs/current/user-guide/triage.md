---
id: triage
title: 분류
description: BomLens Portal 분류의 통합 지도 — 하나의 결과이 VEX 취약점 분류·컴포넌트 승인·빌드 차단 게이트를 어떻게 거치는지.
sidebar_label: 분류
---

# 분류

<strong>분류(Triage)</strong>는 원시 스캔 결과가 결정으로 바뀌는 단계입니다. BomLens Portal에는 세 가지 분류 표면이 있고 각각 별도 페이지에 자세히 설명되어 있습니다. CVE를 다루는 **VEX 취약점 분류**, 조건부 라이선스 컴포넌트를 다루는 **컴포넌트 승인**, 그리고 이 결정들을 CI의 통과/차단으로 바꾸는 **빌드 차단 게이트**입니다. 이 페이지는 셋을 하나로 묶는 지도입니다. 하나의 결과이 세 표면을 어떻게 거치는지를 한곳에서 보여 주며, 그만큼 중요한 **어떤 결정이 실제로 빌드 차단 게이트에 도달하고 어떤 결정은 그렇지 않은지**를 함께 정리합니다.

VEX(Vulnerability Exploitability eXchange)는 CVE가 제품에 실제로 영향을 주는지 기록하는 표준 어휘입니다. CVE(Common Vulnerabilities and Exposures)는 알려진 취약점의 공식 식별자입니다.

:::note 대상 독자
결과을 분류하며 그 결정이 CI에 어떻게 영향을 주는지 이해해야 하는 엔지니어와 팀 리더. VEX 결정 기록은 `developer` 이상이 필요하며, 컴포넌트 승인 처리와 결과을 `Suppressed`로 옮기는 작업은 팀 관리자가 필요합니다.
:::

## 어디서 시작하나 {#where-to-start}

| 보고 있는 것 | 읽을 쪽 |
|---|---|
| 패키지의 취약점 | [취약점](./vulnerabilities.md) |
| 시크릿이나 SAST 같은 보안 검사 결과 | [DevSecOps 결과](./devsecops-findings.md) |
| 게이트가 막은 커밋 | [병합 게이트와 게이트 판정](./merge-gates.md) |
| 조건부 라이선스가 있는 컴포넌트 | [승인](./approvals.md) |

아래 절은 각 항목의 결정을 어떻게 기록하는지와 그 결정이 무엇을 바꾸는지 설명합니다.

## 세 가지 분류 표면 {#surfaces}

각 표면은 서로 다른 종류의 결정을 담당합니다. 전체 상태 머신·권한·API는 연결된 페이지를 참고하십시오. 이 페이지는 셋이 어떻게 이어지는지만 보여 줍니다.

| 표면 | 적용 대상 | 기록되는 결정 | 빌드 차단 게이트에 도달? |
|---|---|---|---|
| [VEX 취약점 분류](#vex-state-machine) | 컴포넌트의 CVE 결과 | 결과의 악용 가능성 결정 (신규 → 분석 중 → 종료 VEX 상태) | **예** — 제외 상태는 Critical CVE 집계에서 빠집니다 |
| [컴포넌트 승인](./approvals.md#상태-머신) | 조건부 라이선스(LGPL, MPL, EPL, CDDL)를 보유한 컴포넌트 | 컴포넌트의 라이선스 사용 승인 여부 (대기 → 검토 중 → 승인 / 거절) | **아니요**: 게이트는 승인 결정을 읽지 않습니다([주의 사항](#approval-does-not-gate) 참고) |
| [빌드 차단 게이트](./merge-gates.md#gate-conditions) | 프로젝트의 최근 성공 스캔 | CI 통과 / 차단 | 게이트 자체가 결과입니다 — VEX 결정과 `forbidden` 라이선스 단계를 읽습니다 |

## 결과의 흐름 {#flow}

결과은 스캔이 탐지하는 순간 분류에 진입합니다. 경로는 결과의 종류에 따라 갈립니다. 취약점이냐 조건부 라이선스 컴포넌트냐에 따라 다르며, 두 경로는 빌드 차단 게이트에서만 합쳐집니다.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Detected: Scan detects finding
  Detected --> VEX: CVE on a component
  Detected --> Approval: Conditional-license component

  state "VEX triage" as VEX
  state "Component approval" as Approval

  VEX --> Gate: Counted (New / Analyzing / Exploitable / Suppressed)
  VEX --> Cleared: Excluded (Not affected / False positive / Fixed)

  Approval --> ApprovalRecorded: Approved / Rejected
  ApprovalRecorded --> Gate: Only if the license tier is forbidden

  state "Build gate" as Gate
  Gate --> Fail: Open Critical CVE, forbidden license or known-malicious package
  Gate --> Pass: Nothing blocks

  Cleared --> Pass
```

두 경로는 설계상 독립적입니다.

- **CVE 결과**은 [VEX 결정](#vex-state-machine)으로 분류합니다. 모든 결과은 `New`에서 시작해 `Analyzing`을 거쳐 종료 상태에 도달합니다. 세 가지 *제외* 상태(`Not affected`, `False positive`, `Fixed`)는 결과을 빌드 차단 게이트 집계에서 뺍니다. *열린* 상태(`New`, `Analyzing`, `Exploitable`)는 계속 집계하고, `Suppressed`도 마찬가지입니다. `Suppressed`는 팀의 결정을 기록할 뿐 게이트 집계에서 빼지 않습니다. 여러 결과이 같은 결정을 공유하면 드로어를 하나씩 열지 말고 [일괄 변경](./vulnerabilities.md#bulk-transition)하십시오.
- **조건부 라이선스 컴포넌트**는 이와 나란히 [컴포넌트 승인](./approvals.md#상태-머신) 요청을 만듭니다. 검토자가 승인하거나 거절하고 결정은 감사용으로 기록되지만, 게이트는 이 결정을 참조하지 않습니다(아래 참고).

## 각 결정이 빌드 차단 게이트에 도달하는 지점 {#gate-reach}

세 표면이 가장 자주 혼동되는 지점이 바로 여기입니다. 빌드 차단 게이트가 세는 조건과 세지 않게 되는 결과 상태는 [빌드 게이트가 세는 것](./merge-gates.md#gate-conditions)에 한 번만 설명합니다.

VEX 분류는 취약점 조건에 직접 반영됩니다. 결과를 `Not affected`, `False positive`, `Fixed`로 옮기면 다음에 게이트를 평가할 때 새 스캔 없이 집계에서 빠집니다. 컴포넌트 승인은 **어느 조건에도** 반영되지 않습니다.

[`DEPENDENCY_SCOPE_EXCLUDED_ENABLED`](./components-and-licenses.md#excluded-scope)를 켜면 Critical CVE와 금지 라이선스 조건에서 BomLens 엔진 스캔이 `excluded`로 표시한 Go 모듈을 건너뜁니다. 업로드한 SBOM은 기존처럼 판정합니다. 이때 [게이트별 SCA 결과](../reference/gate-result-checks.md)에는 사유 코드 `scope_excluded`와 뺀 컴포넌트 수가 담기고, 게이트가 위반 상태여도 담깁니다. 커밋 상태에는 통과한 경우에만 그 수가 표시됩니다.

이 설정을 켜거나 끈 뒤에도 커밋에 이미 저장된 게이트 판정은 다시 평가할 때까지 그대로입니다. 판정을 근거로 삼기 전에 게이트 확인을 다시 실행하거나 다시 스캔합니다.

### 컴포넌트 승인은 빌드를 차단하지 않습니다 {#approval-does-not-gate}

:::warning
<strong>거절(Rejected)</strong>된 컴포넌트 승인은 빌드를 차단하지 **않습니다**. 게이트는 `forbidden` 라이선스 단계만 평가하며(`apps/backend/services/policy_gate.py`), 승인 결정은 절대 읽지 않습니다. 거절된 컴포넌트는 다음 스캔에서도 `conditional`로 분류되고 빌드는 진행됩니다. 전체 설명과 수동 후속 조치(의존성 제거 또는 라이선스를 `forbidden`으로 승격)는 [거절 결정 주의 사항](./approvals.md#rejected-verdict)을 참고하십시오.
:::

라이선스가 실제로 CI를 차단하게 하려면 승인 결정이 아니라 라이선스 단계를 바꾸십시오. 팀은 [라이선스 정책](../reference/license-policies.md#동적-게이트-평가)을 통해 재배포 없이 런타임에 라이선스를 `forbidden`으로 승격할 수 있습니다. Critical이 아닌 CVE가 CI를 차단하게 하려면 [EPSS 빌드 차단 게이트 차원](../ci-integration/github-actions.md#epss로-빌드-게이팅-선택)을 추가하십시오.

:::note 게이트는 하나, 최근 스캔만
게이트는 항상 프로젝트의 **최근 성공 스캔**을, 게이트를 평가하는 시점의 분류 결정으로 읽습니다. 결정을 기록하면 새 스캔 없이 판정이 바뀝니다. 종료 코드 모드에서는 CI의 게이트 확인을 다시 실행하고, 커밋 상태 모드에서는 포털이 약 1분 안에 커밋을 다시 판정합니다. [빌드 게이트가 세는 것](./merge-gates.md#gate-conditions)을 참고하세요.
:::

## VEX 상태 머신 {#vex-state-machine}

결과는 [CycloneDX VEX(Vulnerability Exploitability eXchange)](https://cyclonedx.org/capabilities/vex/) 7-state 모델을 따릅니다. 각 결과는 **신규**에서 시작하며 분석가가 분류함에 따라 전환됩니다.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> New
  New --> Analyzing: Move to analyzing
  New --> Suppressed: Suppress
  Analyzing --> Exploitable: Mark exploitable
  Analyzing --> Not_affected: Mark not affected
  Analyzing --> False_positive: Mark false positive
  Analyzing --> Fixed: Mark fixed
  Analyzing --> Suppressed: Suppress
  Exploitable --> Analyzing: Move to analyzing
  Not_affected --> Analyzing: Move to analyzing
  False_positive --> Analyzing: Move to analyzing
  Fixed --> Analyzing: Move to analyzing
  Suppressed --> Analyzing: Move to analyzing
```

| 상태 | 정의 | 빌드 게이트 |
|---|---|---|
| **신규 (New)** | 막 발견됨; 분류되지 않음. | 카운트. |
| **분석 중 (Analyzing)** | 분류 진행 중. | 카운트. |
| **악용 가능 (Exploitable)** | 이 프로젝트 맥락에서 악용 가능 확인. | 카운트. |
| **영향 없음 (Not affected)** | 컴포넌트는 있으나 취약 코드 경로에 도달 불가. | 제외. |
| **오탐 (False positive)** | 탐지 자체가 잘못됨(예: 잘못된 purl). | 제외. |
| **억제됨 (Suppressed)** | 팀 관리자가 억제한 상태. 처리할 일은 그대로 남아 있습니다. | 카운트. |
| **수정됨 (Fixed)** | 컴포넌트 업그레이드 또는 패치 적용으로 수정함. | 제외. |

전환은 행위자, `previous_status`, `new_status`, 필수 사유 메시지와 함께 감사 로그에 기록됩니다.

### CVE가 영향 없음임을 기록하기 {#record-not-affected}

새 결과는 곧바로 **영향 없음**으로 갈 수 없고 **분석 중**을 거칩니다.

1. 프로젝트의 **취약점** 탭에서 결과를 클릭해 드로어를 엽니다.
2. **분석 시작**을 클릭합니다.
3. **사유** 입력칸에 이유를 10자 이상 적습니다. 예: "취약한 코드 경로가 `dev_only` 모듈에 있음".
4. **영향 없음으로 표시**를 클릭합니다.

상태 배지가 바로 바뀝니다. 다음에 빌드 게이트를 평가할 때부터는 그 결과를 세지 않습니다. VEX 내보내기에서는 `not_affected`로 나갑니다.

### 필수 사유 {#required-justification}

`Exploitable`, `Not affected`, `False positive`로 바꿀 때는 10자 이상의 자유 텍스트 사유가 필요합니다. `Fixed`와 `Suppressed`는 사유가 필수는 아니지만, 짧게 적어 두면 다음 사람이 읽기 좋습니다. 포털은 사유를 그대로 저장합니다 — 사실 기반으로 작성하세요("lodash를 4.17.21로 업그레이드", "취약 코드 경로는 `dev_only` 모듈에 있음"). 본 텍스트는 CycloneDX VEX 출력에 그대로 노출됩니다.

### 다른 사람의 승인이 필요한 상태 {#transition-approvals}

기본값에서는 권한을 가진 분석자가 혼자 항목을 닫습니다. 조직에 따라 어떤
결과는 한 사람이 정할 일이 아니라고 볼 수 있습니다. 항목을 `Suppressed`나
`Not affected`로 닫으면 취약점을 고치지 않은 채 의무가 끝나기 때문에, 이
결정만큼은 다른 사람이 승인한 뒤에 적용되기를 바라는 팀이 있습니다.

관리자가 [정책] - [빌드 게이트] - [다른 사람의 승인이 필요한 상태]에서 상태별로
켭니다. 기본값은 아무것도 선택되지 않은 상태이고, 선택이 없으면 모든 전환은
지금처럼 한 번의 동작으로 끝납니다.

이 설정은 같은 화면의 임계값과 달리 덮어쓰는 값이 아니라 합집합입니다. 팀이 고른 상태는 조직이 요구하는 상태에 더해지며, 팀이 조직보다 적게 정할 수는 없습니다. 어떤 상태로 옮길 수 있는 역할이 곧 팀 정책을 고치는 역할이기 때문입니다. 팀 단위로 덮어쓸 수 있게 하면 통제를 받는 사람이 통제를 풀 수 있게 됩니다.

상태를 선택하고 나면 이렇게 동작합니다.

1. 평소의 전환은 `409`와 사유로 거절되고 항목은 움직이지 않습니다. 일괄 변경과 VEX
   문서 가져오기에도 똑같이 적용되므로, 여러 건을 한 번에 바꾸거나 문서를 올리는
   방법으로 우회할 수 없습니다. 가져오기는 해당 구문만 `approval_required` 사유로
   건너뛰고 나머지는 평소대로 반영합니다.
2. 사유를 적고 [승인 요청]을 누릅니다. 요청만 기록되고 항목은 그대로입니다.
3. 요청은 그 팀을 관리하는 사람들의 [승인] 화면에 나타납니다. 요청한 본인에게는
   버튼 없이 대기 중으로 보입니다.
4. 다른 팀 관리자가 승인하거나 거절합니다. 승인하면 항목이 옮겨지고 직접 전환과
   똑같이 감사 기록이 남습니다. 거절하면 항목은 그대로 두고 거절한 사실이 기록으로
   남습니다.

켜기 전에 알아 둘 제약이 두 가지 있습니다.

- 요청한 사람은 승인할 수 없습니다. 역할이 아니라 사람 단위로 막기 때문에, 관리자가
  한 명뿐인 팀에서는 어떤 요청도 끝낼 수 없습니다. 먼저 관리자를 한 명 더 두세요.
- 한 항목에 열려 있는 요청은 하나뿐입니다. 대기 중에 들어온 두 번째 요청은
  거절되므로, 승인하는 사람이 서로 다른 두 제안 중 무엇을 정하는지 헷갈릴 일이
  없습니다.

요청이 대기하는 동안 항목이 다른 상태로 옮겨졌다면(예를 들어 누군가 다시 열었다면)
그 요청을 승인하는 시도는 `422`로 실패하고 요청은 열린 채로 남습니다. 일어나지
않은 일을 승인한 기록을 남기지 않기 위해서입니다.

요청은 대기 중이든 결정이 끝났든 해당 결과(프로젝트의 모든 스캔에 걸친 같은
패키지와 취약점)에 딸려 있어서, 자동 재매칭이나 같은 스캔의 재실행, 이후의 스캔을
거쳐도 그대로 남습니다. 이후의 매칭에서 결과가 더 이상 보고되지 않으면(패키지를
올렸거나 권고가 철회된 경우) 그 스캔의 행만 삭제되고 요청은 결과에 남으며, 결과가
다시 나타나면 다시 적용됩니다.

요청은 해당 항목이 속한 프로젝트를 따라갑니다. 프로젝트를 다른 그룹으로 옮기면
대기 중인 요청도 그 그룹의 [승인] 화면으로 옮겨지고, 그 그룹의 관리자가 결정합니다.
요청에 표시되는 그룹(API의 `team_id`)은 언제나 프로젝트의 현재 그룹입니다. API가
돌려주는 각 요청은 무엇에 대한 요청인지를 `subject_kind`에 담습니다. 취약점 요청은
`security_finding`이고, `security_finding_id`에 결과가 들어가며 `finding_id`는
null입니다. 요청을 만들 때는 `finding_id`에 스캔의 행을 적어도 되고, 요청은 그 행이
속한 결과에 저장됩니다. 0.31.0 이전에는 판정이 아직 스캔마다 저장되던 프로젝트의
요청이 `sca_finding`으로 스캔의 행에 저장됐습니다. 0.31.0으로 올리려면 그런 요청이
하나도 남아 있지 않아야 합니다([업그레이드](../installation/upgrade.md#sca-verdict-contract) 참고).

승인 요청과 결정도 직접 상태를 바꿀 때처럼, 같은 프로젝트와 같은 종류의 스캔을
저장하는 동안 최대 10초까지 기다립니다. 저장이 더 오래 걸리면 `503`과 `Retry-After`
헤더로 응답하고 아무것도 기록하지 않으니, 그 초만큼 기다린 뒤 다시 시도하세요.
승인하는 사람은 항목이 속한 프로젝트 그룹이나 그 상위 그룹에서 팀 관리자 역할을
가져야 합니다. 다른 그룹에서 가진 같은 역할은 인정되지 않습니다.

## 자동 해결과 재발 {#finding-lifecycle}

<span id="finding-layer"></span>
**결과 기록**은 프로젝트의 취약점 결과마다 하나씩 있는 기록이며, 그 프로젝트의 모든 스캔이 공유합니다.
상태, 담당, 티켓, 처음 발견한 날짜는 스캔마다가 아니라 여기에 둡니다. 0.31.0 이전 릴리스는
프로젝트의 판정을 결과 기록으로 옮기기 전까지 스캔마다 따로 두었고(관리자는 **/admin/health**에서
확인했습니다), 0.31.0은 그 이동을 끝낸 상태를 요구합니다. 결과마다 상태가 두 가지입니다.

- 결과의 **상태**: [기본 브랜치](./projects.md) 스캔이 바꿉니다. 최신 기본 브랜치
  스캔이 더 이상 보고하지 않는 결과는 **자동으로 해결**(`fixed`)되고, 나중 스캔이
  다시 보고하면 다시 열립니다.
- **사람의 판정**(`exploitable`, `not_affected` 등): 사람만 바꿉니다.

프로젝트의 현재 스캔에서 **상태** 열은 결과의 상태를 보여 줍니다. 사람의 판정이
다른 말을 하면(사람이 악용 가능으로 판정한 결과를 기본 브랜치가 해결한 경우) 배지
뒤에 사람 아이콘이 붙고, 툴팁에 그 판정이 나옵니다. 기록 아이콘은 해결된 뒤 다시
나타난 결과라는 뜻이고, 툴팁에 재발 횟수가 나옵니다. 드로어는 상태 배지 아래에 같은
내용을 **해결 시각**, **재발**, **사람의 판정**으로 보여 줍니다.

<!-- docs-uat: id=vulns-list-lifecycle-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities expect=status:200 tier=nightly -->
목록과 드로어는 두 상태를 `status`와 `verdict_status`로 돌려주고, `resolved_at`,
`reopened_count`, `verdict_cut_over`(프로젝트의 판정을 옮겼는지)도 함께 돌려줍니다.
드로어는 결과가 속한 스캔이 읽는 상태인 `pinned_status`도 돌려줍니다.

**지난 스캔**([스캔] 화면이나 릴리스 전환으로 엽니다)은 사람의 판정만 보여 주고
자동 해결은 보여 주지 않습니다. 그 스캔의 빌드 게이트, 풀 리퀘스트 코멘트, 내보내기도
같은 방식으로 읽습니다. 기본 브랜치가 아닌 스캔에서는 사람의 `fixed`가 `new`로
보입니다. 기본 브랜치에서 패키지를 고쳤다고 해서 옛 버전이 남은 브랜치도 고쳐진 것은
아니기 때문입니다. 지난 스캔의 드로어는 해결 시각을 보여 주는 대신 이 내용을 한 줄로
알려 줍니다.

결과 하나에는 판정이 하나입니다. 옮기기 전에는 스캔마다 판정을 따로 저장했고 새
스캔이 가장 최근 판정을 이어받았습니다. 옮긴 뒤에는 판정이 그 프로젝트와 검사의 모든 스캔에서 같은 패키지와
취약점에 적용됩니다. 판정은 최신 스캔에서 바꿉니다. 지난 스캔의 드로어는 읽기
전용이라 사유 입력란과 모든 상태 버튼이 비활성이고, 툴팁에 **읽기 전용 과거 스냅샷**이
나옵니다. 그래서 지난 스캔은 스캔했을 때의 판정이 아니라 지금의 판정을
보여 줍니다. 오늘 판정을 바꾸면 지난달 릴리스 스캔과 그 스캔의 빌드 게이트,
내보내기에도 바뀐 판정이 나옵니다. 지난 스캔에 절대 나오지 않는 것은 자동 해결뿐입니다.
나중에 기본 브랜치에서 패키지를 올려도 옛 버전을 내보낸 릴리스 스캔에서는 결과가 열린
상태로 보입니다.

판정을 옮길 때는 결과마다 여러 스캔의 판정 중 가장 최근 것을 가져가고, 현재 기본
브랜치 스캔이 모든 결과에 첫 상태를 줍니다. 그 스캔이 아직 보고하는 결과는 열린
상태가 되고, 더는 보고하지 않는 결과는 해결됩니다. 그 스캔이 아직 보고하는 결과에
사람이 `fixed`를 주었다면 패키지가 아직 남아 있다는 뜻이므로 다시 엽니다. 관리자는
옮기기 전 미리 보기에서 이 건수를 확인합니다.

결과 예외도 적용됩니다. 포털 자체 스캔이 검사의
[기준 출처](../admin-guide/security-check-uploads.md#baseline-source)이면 프로젝트의
취약점이 [DevSecOps 결과](./devsecops-findings.md) 목록에도 나오고,
[결과 예외](./devsecops-findings.md#exceptions)로 덮을 수 있습니다. SLA를 멈추는
예외는 여기 보이는 기한도 멈춥니다. 예외는 드로어나 CVE 화면의 **예외** 구역에서
요청합니다. 기본 설정에서 종료 코드 방식의 `gate` 필드는 예외를 읽지 않으므로 예외가 적용된
결과도 상태대로 셉니다(운영자 설정 `GATE_FIELD_REFLECTS_EXCEPTIONS`로 바뀝니다.
[gate의 예외](../reference/gate-result-checks.md#exceptions-in-gate) 참고).
커밋 상태 방식의 [병합 게이트](./merge-gates.md#released)는 예외를 읽습니다.

### 기본 브랜치 설정 {#default-branch-hint}

<!-- docs-uat: id=project-verdict-cutover-api kind=api auth=admin url=/v1/projects/${PROJECT_ID} expect=status:200 tier=nightly -->
결과는 프로젝트의 기본 브랜치 스캔으로만 자동 해결됩니다. 기본 브랜치 스캔이 하나도
없으면(본선은 `master`인데 기본 브랜치를 `main`으로 둔 채 CI로만 스캔하는 경우)
판정이 스캔마다 남고 자동 해결도 없습니다. 이때 **개요**에 **기본 브랜치를
설정하세요** 안내와 **설정** 링크가 나오고, **설정**의 **기본 브랜치** 필드 아래에도
같은 안내가 나옵니다. 스캔에 쓰는 브랜치를 기본 브랜치로 설정하면, 그 브랜치의 다음
스캔부터 판정을 옮길 수 있습니다. 프로젝트 API는 검사마다
`verdict_cutover[].needs_default_branch`로 알려 줍니다.

## 억제됨, 영향 없음, 수정됨의 차이 {#suppression-vs-not-affected-vs-fixed}

자주 혼동되는 부분:

- **영향 없음** — 취약 코드 경로가 실행되지 않음을 확신할 때 사용합니다. 분석가가 파일이나 모듈을 짚을 수 있을 때만 쓰고, 신중하게 판단하세요.
- **억제됨**: 다른 상태에 맞지 않는 사유로 명시적으로 침묵할 때 씁니다(예: "내부 보상 통제 적용"). 더 신중하게 쓰세요. 억제에는 만료일이 없고 어느 게이트에서도 결과를 빼 주지 않습니다. 기한을 두고 위험을 받아들이려면 억제 대신 [예외](./devsecops-findings.md#exceptions-request)를 요청하세요. 승인된 예외에는 마지막 날짜가 있습니다.
- **수정됨**: 컴포넌트를 업그레이드하거나 패치를 적용했을 때 씁니다. 기본 브랜치 스캔이 그 결과를 더 이상 보고하지 않으면 `fixed`로 자동 해결되고([자동 해결과 재발](#finding-lifecycle) 참고), 이후 스캔이 다시 보고하면 다시 열립니다. `closed`라는 상태는 없습니다.
- **예외**: 마지막 날짜가 있는 승인된 [결과 예외](./devsecops-findings.md#exceptions)입니다.

네 가지를 비교하면 다음과 같습니다.

| | 게이트에 반영 | 만료 | 승인 필요 |
|---|---|---|---|
| **영향 없음** | 반영하지 않음 | 없음 | 조직이 그 상태에 다른 사람의 승인을 요구할 때만 |
| **억제됨** | 모든 게이트가 셈 | 없음 | 조직이 그 상태에 다른 사람의 승인을 요구할 때만 |
| **수정됨** | 반영하지 않음 | 기본 브랜치 스캔이 다시 보고하면 다시 열림 | 필요 없음 |
| **예외** | [커밋 상태 방식](./merge-gates.md#released)에서는 빼 줌. 종료 코드 방식의 `gate` 필드는 기본 설정에서 그대로 셈 | 있음, 마지막 날짜에 | 필요함, 그룹의 다른 팀 관리자가 결정 |

## 정상 동작 확인

각 종류의 결과을 하나씩 해당 표면에 통과시키고, 게이트가 VEX 경로는 읽되 승인 경로는 읽지 않는지 확인하십시오.

<!-- docs-uat: id=triage-vex-to-gate kind=manual tier=manual -->
1. **취약점** 탭에서 열린 Critical CVE를 `Not affected`로 옮깁니다. 상태 배지가 즉시 갱신됩니다(아래 VEX 하네스가 검증하는 것과 같은 전환). 게이트를 다시 평가하면 [빌드 게이트](./merge-gates.md#gate-conditions)의 Critical CVE 집계가 하나 줄어듭니다.
<!-- docs-uat: id=triage-vex-badge kind=ui harness=vulnStatusUpdates(portal-web) tier=nightly -->
2. VEX 상태 배지가 페이지 새로 고침 없이 새 상태를 반영합니다.
<!-- docs-uat: id=triage-approval-not-gated kind=manual tier=manual -->
3. 조건부 라이선스 컴포넌트의 승인을 거절한 뒤 다시 스캔합니다. 빌드 게이트 판정은 **바뀌지 않으며**(승인은 게이트에 반영되지 않습니다), [승인](./approvals.md) 큐와 감사 로그는 모두 거절 결정을 기록합니다.

## 트러블슈팅

<span id="반려한-컴포넌트가-ci를-차단하지-않음"></span>

### 거절한 컴포넌트가 CI를 차단하지 않음

의도된 동작입니다. 컴포넌트 승인은 게이트에 도달하지 않습니다. [컴포넌트 승인은 빌드를 차단하지 않습니다](#approval-does-not-gate)를 참고하십시오. [라이선스 정책](../reference/license-policies.md#동적-게이트-평가)으로 라이선스를 `forbidden`으로 승격하거나 의존성을 제거해 차단하십시오.

### 억제한 CVE가 여전히 게이트에 집계됨

의도된 동작입니다. `Suppressed`는 제외 상태가 아니므로 억제한 Critical CVE는 계속 게이트를 실패시킵니다. 집계에서 빠지는 상태는 `Not affected`, `False positive`, `Fixed`뿐입니다. 이 중 하나가 사실이라면 그 상태를 기록하십시오. 최근 스캔 이후에 기록한 VEX 결정은 새 스캔 없이 적용되므로 게이트 확인을 다시 실행하십시오. [VEX 상태 머신](#vex-state-machine)을 참고하십시오.

### 관심 있는 Critical이 아닌 CVE가 빌드를 차단하지 않음

기본 조건 가운데 CVE 조건은 Critical 심각도 하나뿐입니다(나머지 둘은 금지 라이선스와 알려진 악성 패키지입니다). 심각도와 무관하게 악용 확률이 높은 CVE가 차단되도록 EPSS 차원을 추가하십시오. [EPSS로 빌드 차단하기](../ci-integration/github-actions.md#epss로-빌드-게이팅-선택)를 참고하십시오.

## 함께 보기

- [취약점](./vulnerabilities.md) — 전체 VEX 상태 머신, 심각도 모델, 일괄 변경
- [승인](./approvals.md): 컴포넌트 승인 워크플로우와 거절 결정 주의 사항
- [GitHub Actions](../ci-integration/github-actions.md) — 빌드 차단 게이트를 CI에 연결
- [라이선스 정책](../reference/license-policies.md) — 라이선스 단계를 바꿔 실제로 게이트가 걸리게 하기
