---
id: vulnerabilities
title: 취약점
description: "프로젝트의 취약점 탭: 결과 표, 필터, 결과 드로어, 상태 변경과 여러 건 한꺼번에 변경."
sidebar_label: 취약점
---

# 취약점

**취약점** 탭은 스캔 파이프라인이 프로젝트 컴포넌트와 상관시킨 모든 CVE(Common Vulnerabilities and Exposures)를 상태와 함께 나열합니다. 결과는 스캔을 거쳐 유지됩니다. CVE가 한번 발견되면 근본 컴포넌트가 제거·업그레이드될 때까지 상태와 분류 노트와 함께 프로젝트 이력에 남습니다.

![프로젝트 상세 — 심각도 필터와 행별 CVE 링크가 있는 취약점 탭](/img/screenshots/user-vulns-list.png)

:::note 대상 독자
개별 결과를 분류하는 엔지니어; SLA를 추적하는 보안 리드. VEX 상태 변경은 `developer` 이상; 일괄 억제는 팀 관리자.
:::

이 쪽은 탭 자체를 설명합니다. 표, 필터, 드로어, 여러 건 한꺼번에 변경이 여기에 해당합니다. 취약점을 다루는 다른 쪽은 다음과 같습니다.

- [분류](./triage.md): 상태를 고르는 방법, 승인이 필요한 경우, 빌드 게이트에 미치는 영향
- [취약점 신호](./vulnerability-signals.md): 심각도, EPSS, KEV
- [기한과 담당](./vulnerability-deadlines.md): SLA, 담당자, 기한, 티켓
- [취약점 고치기](./fixing-vulnerabilities.md): 수정 버전, 권장 업그레이드, 보안 조치 패널
- [보고서](./reports.md): PDF와 Excel 보고서

## 결과가 0건일 때 {#vuln-data-unavailable-banner}

0건은 스캔이 취약점을 찾지 못했다는 뜻입니다. 새로 설치한 직후라 Trivy DB가 아직 없는 경우처럼 취약점 대조를 실행할 수 없으면 스캔이 실패하고 원인이 표시되며, 빈 목록으로 끝나지 않습니다. 엔진별 동작은 [데이터베이스가 없거나 너무 오래되었을 때](../admin-guide/vulnerability-data.md#db-missing)에 있습니다. 디스크의 DB를 확인하는 명령은 [동작 확인](../admin-guide/vulnerability-data.md#verify-it-worked)에 있습니다.

[소스 매칭](./components-and-licenses.md#source-match)으로 찾은 라이브러리는 예외입니다. 이 라이브러리들은 대부분 취약점을 확인하지 못하며, 스캔에 몇 개가 있는지 탭에 표시합니다.

<span id="결과-테이블"></span>

## 결과 테이블 {#the-findings-table}

열은 다음과 같습니다.

- **CVE ID**: CVE-YYYY-NNNN 식별자. CVE가 CISA KEV(Known Exploited Vulnerabilities, 알려진 악용 취약점) 카탈로그에 등재되어 있으면 옆에 **KEV** 배지가 붙습니다. [KEV: 알려진 악용 취약점](./vulnerability-signals.md#kev) 참고. 표에서 CVE ID는 평문이고, 드로어에서 NVD와 OSV로 이동합니다.
- **우선순위**: 저장된 [우선순위 등급](./devsecops-findings.md#priority-screens)과 그 이유. 배포가 우선순위를 계산할 때(`PRIORITY_STORAGE_ENABLED`)만 이 열이 있습니다.
- **제목**: 권고문의 짧은 요약.
- **컴포넌트**: 영향받는 컴포넌트(`name@version`). 영향받는 컴포넌트가 더 있으면 `+N`이 붙습니다.
- **심각도**: 색상 배지.
- **CVSS**: 스캐너가 전달한 평가 중 CVSS v3 기본 점수. NVD가 평가한 CVE는 NVD 점수를, 아니면 심각도를 정한 출처의 점수를, 그것도 없으면 나머지 출처 중 이름순으로 첫 번째 점수를 씁니다. CVSS v2나 v4.0으로만 평가된 CVE는 대시로 표시됩니다. 이 점수는 같은 CVE를 가진 모든 프로젝트가 함께 씁니다. 처음 점수를 받은 스캔이 값을 정하고, 이후 스캔은 값이 비어 있을 때만 채웁니다.
- **EPSS**: EPSS 확률을 백분율로 표시합니다(예: `97.3%`). EPSS 값이 없는 CVE는 `—`로 표시됩니다. [EPSS: 악용 확률](./vulnerability-signals.md#epss--exploitation-probability) 참고.
- **도달 가능성**: 취약 코드가 프로젝트의 콜 그래프에서 도달 가능한지. 아래 설명을 참고하세요.
- **SLA 기한**: 조치 SLA 기한을 **기한 초과** / **임박** / **여유** 세 상태로 구분해 표시합니다. 기한이 없으면(적용되지 않거나 아직 계산하지 않은 경우) 대시로 표시됩니다. [조치 SLA와 경과시간 추적](./vulnerability-deadlines.md#sla) 참고.
- **담당**: 결과를 고치는 사람. [결과의 담당 지정](./vulnerability-deadlines.md#assignment) 참고.
- **상태**: 현재 VEX 상태.
- **발견 시각**: *이번* 스캔이 결과를 기록한 시점. 재스캔하면 초기화됩니다. SLA 시계는 이 값이 아니라 **최초 탐지** 시각을 씁니다. [최초 탐지 vs. 발견 시각](./vulnerability-deadlines.md#first-detected-vs-discovered) 참고.

제목, 담당, 발견 시각 열은 처음에 숨겨져 있습니다. 사이드바를 펼친 1440px 화면에 기본 열이 다 들어가게 하기 위해서입니다. 우선순위 열이 있는 배포에서는 열을 직접 고르지 않은 브라우저가 그 열의 자리를 만들려고 CVSS, EPSS, 도달 가능성 열도 숨긴 채 시작합니다. **보기** 메뉴의 **열** 목록에서 켜면 나타나고, 화면에 다 들어가지 않으면 표가 넓어져 가로로 스크롤됩니다. 선택은 이 브라우저에 저장됩니다. 아래로 스크롤해도 머리글 행은 위에 남고, 가로로 스크롤해도 선택 상자와 CVE 열은 왼쪽에 남습니다. 같은 메뉴에서 모든 표의 행 높이(촘촘함 32px, 보통 40px)를 고릅니다. 행에 마우스를 올리거나 행 안으로 포커스를 옮기면 CVE ID를 복사하는 버튼이 나타납니다.

**도달 가능성** 열은 불러온 결과 중 도달 가능성 판정이 있는 행이 없으면 숨겨지고, 판정이 있는 행이 생기면 바로 나타납니다. 열 메뉴에서 직접 켠 열은 항상 유지됩니다.

도달 가능성은 취약 코드가 프로젝트의 콜 그래프에서 도달 가능한지를 알려 줍니다. 값은 **도달 가능**, **도달 불가**, **미분석**입니다. 지금은 Go 모듈만 분석하며(소스 스캔 뒤에 가능한 범위에서 실행), 다른 생태계의 결과는 **미분석**으로 남습니다. 분석을 실행하지 못한 Go 결과도 마찬가지입니다. **미분석**은 안전하다는 판정이 아닙니다. [도달 가능성 분석](../reference/analysis-types.md#reachability-detail)을 참고하세요.

### 표 거르기 {#filter-bar}

표 위의 칩 한 줄이 취약점을 **전체**, **수정 버전 있음**(수정된 버전이 알려짐), **수정 버전 없음**, **악용 확인됨**(CISA KEV 등재), **치명과 높음**으로 나눕니다. 칩마다 다른 필터를 적용한 상태에서 그 칩을 고르면 남는 취약점 수가 표시되고, 칩을 고르면 정확히 그 행이 표시됩니다(`?segment=fix_available`, `no_fix`, `kev`, `critical_high`). 해당하는 취약점이 없는 칩은 고를 수 없습니다. **VEX로 억제된 항목만** 필터가 켜져 있는 동안에는 칩에 수가 표시되지 않습니다. 이 필터는 브라우저에서 행을 거르기 때문입니다.

칩 아래에는 필터 바가 있습니다. **검색** 상자(CVE ID, 제목, 컴포넌트를 자유롭게 검색) 다음에 **상태**, **심각도**, **정렬**이 있습니다. **필터 추가**로 **도달 가능성**, **담당**, **SLA**(`sla`), **EPSS 임계**(`min_epss`), **VEX로 억제된 항목만**, **라이선스 분류**를 더할 수 있습니다. 오른쪽 끝에는 **보기**, **CSV 내보내기**, **VEX**가 있습니다. 적용된 필터는 모두 바 아래에 칩으로 표시됩니다. 칩의 <strong>×</strong>를 누르면 그 필터가 빠지고, **모두 지우기**를 누르면 한꺼번에 빠집니다.

기본 정렬은 **우선순위**입니다. KEV 등재 결과가 먼저, 다음은 심각도, 그다음은 EPSS 순입니다. [우선순위 정렬](./vulnerability-signals.md#priority-sort) 참고. 정렬 컨트롤에는 **EPSS**(`sort=epss`)와 **SLA 기한**(`sort=sla_due`)도 포함되며, 해당 값이 없는 행은 마지막으로 정렬됩니다.

개요 탭의 **KEV 기한** 수를 누르면 같은 취약점만 거른 이 표가 열립니다. CISA 조치 기한이 지났거나 일주일 안에 돌아오는 미해결 KEV 취약점입니다(`?kev_due=1`). 이 필터는 **KEV 기한** 칩으로 표시됩니다.

<!-- docs-uat: id=vulns-list-segment-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?segment=critical_high expect=status:200 tier=nightly -->
<!-- docs-uat: id=vulns-list-kev-due-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?kev_due=true expect=status:200 tier=nightly -->

칩 오른쪽의 **그룹화** 컨트롤을 **구분 없음**(기본)에서 **업그레이드별**로 바꾸면, 결과 표가 업그레이드 중심의 조치 작업 목록으로 바뀝니다. [업그레이드별 보기](./fixing-vulnerabilities.md#group-by-upgrade) 참고.

<span id="드로어--결과-상세"></span>

## 드로어: 결과 상세 {#the-drawer-finding-detail}

행을 클릭하면 드로어가 열립니다. 드로어는 다음 순서로 구성됩니다.

- **머리 부분**: 심각도, CVSS 점수, **EPSS 점수와 백분위**(일간 EPSS 동기화가 점수를 낸 CVE에만 표시되고, 없으면 아무것도 나오지 않습니다), CVE가 CISA KEV 카탈로그에 등재되어 있으면 대응 기한이 붙은 **KEV 배지**, **SLA 칩**(기한과 기한 초과 / 임박 / 여유 상태), 도달 가능성 칩, 상태 배지가 나옵니다. 그 아래에 복사 버튼이 있는 **CVE ID**와 NVD, OSV로 이어지는 **외부에서 찾기** 링크, SLA 시계의 시작점인 **최초 탐지** 행, 복사 버튼이 있는 CVSS **벡터**가 있습니다. [EPSS: 악용 확률](./vulnerability-signals.md#epss--exploitation-probability), [KEV: 알려진 악용 취약점](./vulnerability-signals.md#kev), [조치 SLA와 경과시간 추적](./vulnerability-deadlines.md#sla) 참고.
- **VEX 출처**: 가져온 VEX 문서가 상태를 정했을 때만 나옵니다. [VEX 문서](./vex.md) 참고.
- **요약**: 권고문의 요약과 설명.
- **권장 업그레이드**: 컴포넌트의 미해결 CVE를 모두 해소하는 가장 낮은 버전입니다. [업그레이드 추천](./fixing-vulnerabilities.md#upgrade-recommendation-recommended-version) 참고.
- **참조**: 벤더 권고, 수정 커밋, 익스플로잇 데이터베이스.
- **이 매칭의 근거**: 이 패키지를 영향 대상으로 보고한 권고 피드입니다. 언어 생태계는 GitHub Security Advisory, OS 패키지는 배포판 자체 트래커(Alpine Secdb, Debian Security Tracker, Rocky Linux updateinfo)입니다. 어느 피드가 이 매칭을 주장하는지 알려 줍니다. 개발자가 오탐이라고 다툴 때 맞서는 상대가 이 피드입니다. 링크는 그 피드의 권고 목록을 열며 이 CVE로 가지 않습니다. 건별 링크는 위의 참조에 있습니다. 피드를 아예 보고하지 않는 스캔도 있고, 그때는 비워 두지 않고 그렇다고 적습니다.
- **영향 컴포넌트**: 프로젝트의 컴포넌트와 그 버전, purl, 그리고 스캔 파이프라인이 판별할 수 있었던 경우 **수정 버전**(*이 컴포넌트*에 대해 *이 CVE*를 해소하는 버전)이 나옵니다. 판별하지 못했으면 그 줄은 나오지 않습니다. [수정 버전: CVE를 해소하는 버전](./fixing-vulnerabilities.md#fixed-version--the-version-that-remediates-the-cve) 참고. 드로어에는 CWE와 의존성 깊이가 없습니다. 직접 선언한 **직접 의존성**인지는 **권장 업그레이드**의 **직접 의존성** 배지로 알 수 있습니다. 직접 의존성의 CVE는 대개 선언 버전을 올려 본인이 고치고, 전이 의존성의 CVE는 그것을 요구하는 직접 부모를 업그레이드해 고칩니다. [직접 vs. 전이 (의존성 깊이)](./components-and-licenses.md#dependency-depth) 참고.
- **분석**: **사유** 입력란과 상태 버튼. **보이는 버튼은 결과의 _현재_ 상태에 따라 달라집니다.** 모든 종결 결정은 `analyzing` 상태를 거치므로, 새로 발견된 결과는 곧바로 판정으로 넘어갈 수 없습니다.
  - **`new`**(막 발견됨): **분석 시작**(`analyzing`) 또는 **억제**(`suppressed`). "영향 없음", "악용 가능", "오탐", "수정됨"으로는 곧바로 갈 수 **없습니다**. 먼저 분류하세요.
  - **`analyzing`**(작업 중): 다섯 가지 판정 버튼이 나옵니다. **악용 가능으로 표시**, **영향 없음으로 표시**, **오탐으로 표시**, **수정됨으로 표시**, **억제**.
  - 모든 **종결** 상태(`exploitable`, `not_affected`, `false_positive`, `fixed`, `suppressed`): 다시 분류하려면 **분석 시작**.

  먼저 **사유** 입력란에 이유를 적고 버튼을 누릅니다. 별도의 대화 상자는 없습니다. `suppressed`로 **옮기려면** 팀 관리자 이상이어야 하며(억제는 감사 기록을 깨끗하게 유지하려고 제한합니다) 다른 역할에는 **억제** 버튼이 비활성입니다. 나머지 전환은 모두 `developer` 이상입니다. 조직이 그 상태에 다른 사람의 승인을 요구하면 변경이 거절되고 **승인 요청** 버튼이 나옵니다. [다른 사람의 승인이 필요한 상태](./triage.md#transition-approvals) 참고.
- **담당**: 결과를 고치는 사람, 기한, 티켓. [결과의 담당 지정](./vulnerability-deadlines.md#assignment) 참고.
- **예외**: 이 취약점의 [결과 예외](./devsecops-findings.md#exceptions-request)를 요청합니다.
- **상태 이력**: 상태 변경 타임라인. 변경마다 이전 상태와 새 상태, 변경 시각, 변경한 사용자의 ID가 나옵니다. 사유는 여기 나오지 않고 감사 로그에 있습니다([정상 동작 확인](#verify-it-worked) 참고).

![취약점 드로어: VEX 액션 버튼과 사유 입력 텍스트 영역이 있는 분석 섹션](/img/screenshots/user-vulns-drawer-vex.png)

## 일괄 상태 변경 {#bulk-transition}

여러 결과가 같은 처리 방침을 공유할 때(예를 들어 방금 업그레이드한 동일 라이브러리의 결과 10건) 툴바의 **일괄 변경 바**로 드로어를 일일이 열지 않고 한 번에 상태를 바꿀 수 있습니다.

![일괄 변경 바: 두 행을 선택한 뒤 표시되는 선택 개수와 상태 변경 · 적용 / 선택 해제 컨트롤](/img/screenshots/user-vulns-bulk-bar.png)

1. 행의 체크박스를 선택합니다. 머리글의 체크박스는 지금까지 불러온 행을 선택합니다. 표는 아래로 스크롤하면 100행씩 이어서 불러오고, 한 번에 선택할 수 있는 행은 200개까지입니다. 같은 처리 방침의 결과가 200건을 넘으면 필터를 좁혀 나눠서 처리하세요. 필터나 정렬을 바꾸면 선택이 자동으로 해제되므로, 지난 선택이 다른 보기로 넘어가지 않습니다.
2. 표 위의 일괄 변경 바에 선택 개수와 **상태 변경** 목록이 나옵니다. 목록에는 선택한 행이 모두 옮겨 갈 수 있는 상태만 있습니다. 선택한 행에 공통으로 갈 수 있는 상태가 없으면 목록이 비활성이 되고, 이유가 안내됩니다. `developer`에게는 **억제됨**이 나오지 않습니다.
3. 상태를 고르고 사유를 한 번 입력한 뒤 **적용**을 누릅니다. 모든 행에 같은 사유가 기록됩니다. `Exploitable`, `Not affected`, `False positive`는 드로어와 마찬가지로 10자 이상 입력해야 합니다.
4. 결과 알림에 "N건 성공 · M건 실패 (총 T건)" 형식으로 건수가 나옵니다. 실패한 행은 이유와 함께 3건까지만 보여 주고, 나머지는 건수만 알려 줍니다(**외 N건**). 표는 바로 다시 불러옵니다. 거부된 행은 선택된 채로 남고 입력한 사유도 지워지지 않으므로, 고쳐서 다시 적용할 수 있습니다.

요청 하나에는 모든 선택 행에 적용할 대상 상태가 하나뿐입니다. 조직이 그 상태에 다른 사람의 승인을 요구하면([다른 사람의 승인이 필요한 상태](./triage.md#transition-approvals) 참고) 요청 전체가 `409`로 거절되고 어떤 행도 바뀌지 않습니다.

응답은 **행 단위**입니다. 선택한 모든 결과가 각자의 처리 결과를 받습니다. 각 행은 `success`, HTTP 형식의 `status_code`, 기계가 읽는 `error` 코드를 담습니다. 코드는 다음과 같습니다.

- **transitioned**: `success: true`, `status_code: 200`, `error: null`. 상태가 실제로 바뀌었습니다.
- **already_at_target**: `success: true`, `status_code: 200`, `error: "already_at_target"`. 행이 이미 요청한 상태였습니다. 같은 요청을 다시 보내도 결과가 같은 동작은 실패가 아니라 성공입니다(감사 로그 행만 남기지 않습니다).
- **invalid_transition**: `success: false`, `status_code: 422`. 워크플로 매트릭스가 허용하지 않는 전환입니다. 행에 `allowed_to`(다음에 갈 수 있는 상태)가 담깁니다.
- **justification_required**: `success: false`, `status_code: 422`. 10자 이상의 사유가 필요한 상태인데 요청에 사유가 없거나 더 짧습니다.
- **forbidden**: `success: false`, `status_code: 403`. 요청한 사람의 역할이 부족합니다(예: `developer`가 행을 `Suppressed`로 옮기는 경우).
- **not_found**: `success: false`, `status_code: 404`. 이 프로젝트의 결과 ID가 아닙니다.

응답 본문의 `succeeded` / `failed` 개수는 이를 합산합니다(`already_at_target`은 성공으로 셉니다).

서버 쪽에서 요청은 선택한 결과 ID 목록과 대상 상태를 담은 단일 `POST /v1/projects/{id}/vulnerabilities:bulk-transition` 호출입니다. 이 엔드포인트는 행 단위 엔드포인트와 같은 상태 머신 검사를 적용하고, 실제로 상태가 바뀐 결과마다 감사 로그 행을 하나 남깁니다. 한 번에 보낼 수 있는 ID는 **200개**까지입니다. 더 많이 선택했다면 나눠서 보내세요.

:::caution 억제됨으로의 전환은 여전히 팀 관리자 권한이 필요합니다
일괄 변경 엔드포인트는 행 단위 엔드포인트의 권한을 **넓히지 않습니다**. 선택한 *어느* 행이든 `Suppressed`로 옮기려면 프로젝트 팀의 팀 관리자(또는 그 이상) 권한이 필요합니다. 요청 하나에는 대상 상태가 하나뿐이므로, `developer`가 `Suppressed`로 보내면 모든 행이 `forbidden`(`status_code: 403`)으로 돌아오고 아무것도 바뀌지 않습니다. 화면은 이 역할에게 **억제됨**을 고르게 하지 않습니다.
:::

### 변경이 기다려야 할 때 {#change-busy}

상태 변경(한 건 또는 일괄), 담당 변경, 티켓 상태 새로 가져오기는 같은 프로젝트에서 같은 종류의 스캔 결과를 저장하는 동안 최대 10초까지 기다립니다. 저장이 더 오래 걸리면 요청은 `503`과 `Retry-After` 헤더로 답하고 아무것도 바꾸지 않습니다. 헤더가 알려 주는 초만큼 기다린 뒤 다시 요청합니다. 변경마다 이렇게 기다릴 수 있으므로 상태 변경과 담당 변경은 보안 결과 변경과 사용자별 한도(`SECURITY_FINDING_MUTATION_RATE_LIMIT`, 기본 `30/minute`)를 함께 씁니다. 한도를 넘은 요청은 `429`로 답합니다. 티켓 상태 새로 가져오기는 따로 정한 한도(`TICKET_STATUS_REFRESH_RATE_LIMIT`)를 그대로 씁니다. 역할은 기다리기 전에 확인하고, 그사이 프로젝트가 다른 그룹으로 옮겨진 경우에만 다시 확인합니다. 그래서 기다리는 몇 초 사이에 역할이 낮아져도 그 변경 한 건은 막히지 않습니다.

<span id="vex-문서--내보내기와-가져오기"></span>

## VEX 문서 — 내보내기와 가져오기 {#vex-documents--export--import}

트리아지는 표준 문서로 포털을 나갔다가 돌아올 수 있습니다. 프로젝트의 현재
결과 상태를 OpenVEX 또는 CycloneDX VEX 문서로 **내보내거나**, 외부
문서(공급업체의 "영향 없음" 판정, 편집한 왕복 문서, CI 산출물)를 **가져와**
statement를 자동 적용합니다. 두 방향과 상태 매핑, UI 버튼은 별도 페이지에서
다룹니다 — [VEX 문서 — 내보내기와 가져오기](./vex.md) 참고.

<span id="재탐지"></span>

## 재탐지 {#re-detection}

포털은 6시간마다 각 프로젝트의 현재 결과에 저장된 SBOM을 취약점 데이터베이스와 다시 대조하므로, 새 스캔 없이도 새 CVE가 나타납니다. 소스 스캔과 업로드한 SBOM은 다시 대조하지만 컨테이너 이미지는 대상이 아니므로, 새 CVE를 찾으려면 이미지를 다시 스캔하세요. 어떤 스캔을 다시 대조하는지와 새 Critical·High CVE가 생겼을 때 무엇이 전송되는지는 [재탐지](../admin-guide/vulnerability-data.md#re-detection)에 있습니다.

<span id="정상-동작-확인"></span>

## 정상 동작 확인 {#verify-it-worked}

분류 후:

<!-- docs-uat: id=vulns-status-badge-updates kind=ui harness=vulnStatusUpdates(portal-web) tier=nightly -->
1. status 배지가 테이블에서 즉시 갱신.
<!-- docs-uat: id=vulns-audit-recorded kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
2. 결과 드로어의 **상태 이력**에 변경이 나타납니다. 감사 로그에는 `target_table=security_findings&action=update` 행이 남고, diff에 새 `verdict_status`, `previous` 아래의 이전 값, 사유를 적었다면 `analysis_justification`이 담깁니다. 슈퍼 관리자는 `/admin/audit`에서 대상 테이블과 작업으로 걸러 읽을 수 있습니다. 데이터베이스에 접근할 수 있는 운영자는 아래 쿼리로 건수를 셀 수 있습니다. 이 쿼리는 문서 시험이 실행하는 것이므로 프로젝트, 상태, 사유를 방금 분류한 값으로 바꿔 실행하십시오.

   ```sql
   -- 프로젝트, 상태, 사유를 방금 정한 값으로 바꿔 실행
   SELECT count(*) FROM audit_logs a
     JOIN security_findings f ON f.id::text = a.target_id
     JOIN projects p ON p.id = f.project_id
    WHERE a.target_table = 'security_findings'
      AND a.action = 'update'
      AND a.diff ->> 'reason' = 'sca_verdict'
      AND a.diff ->> 'verdict_status' = 'analyzing'
      AND a.diff -> 'previous' ? 'verdict_status'
      AND a.diff ->> 'analysis_justification' = 'docs-uat triage assertion'
      AND p.name = 'portal-web'
      AND a.created_at > now() - interval '1 hour';
   ```

<!-- docs-uat: id=vulns-excluded-risk-score kind=manual tier=manual -->
3. 기본 리스크 점수(v1)는 판정을 반영하지 않으므로 바뀌지 않습니다. [리스크 모델 v2](./projects.md#risk-model-v2)를 켰다면 영향 없음, 오탐, 수정됨으로 닫은 결과가 점수에서 빠집니다.
<!-- docs-uat: id=vulns-excluded-build-gate kind=manual tier=manual -->
4. 제외한 결과는 새 스캔 없이, 게이트를 다시 평가할 때 빌드 게이트에서 빠집니다.

<span id="트러블슈팅"></span>

## 트러블슈팅 {#troubleshooting}

### 기본 브랜치가 아닌 스캔에서 수정됨이 신규로 보임 {#a-fixed-finding-shows-as-new-on-another-branch}

판정은 스캔 하나가 아니라 프로젝트의 결과에 속합니다. 사람이 준 `Fixed`는 기본 브랜치가 아닌 스캔에서 `New`로 읽힙니다. 기본 브랜치에서 패키지를 고쳤다고 해서 옛 버전이 남은 브랜치도 고쳐진 것은 아니기 때문입니다. 기본 브랜치에서는 `Fixed`가 그대로입니다. [자동 해결과 재발](./triage.md#finding-lifecycle)을 참고하세요.

<span id="스캔-간-심각도-변경"></span>

### 스캔 간 심각도 변경 {#severity-changed-between-scans}

상위 피드는 가끔 CVE를 재점수화합니다(NVD 분석가 검토, 벤더 권고). 포털은 스캔 시점 심각도를 저장하고 다음 스캔이나 재매칭(기본 6시간마다)에서 갱신합니다.

<span id="보고서에서-cve-누락"></span>

### 보고서에서 CVE 누락 {#a-cve-is-missing-from-the-report}

가능 원인:

- 컴포넌트의 `purl`이 Trivy DB의 정규화와 일치하지 않음(드물지만 Maven `groupId:artifactId` 스타일이 가장 흔한 원인). 스캔 보고서와 함께 이슈를 등록.
- Trivy DB가 아직 커버하지 않는 생태계의 CVE. [데이터 출처 — 생태계 커버리지](../reference/data-sources.md#생태계-커버리지) 참조.

<span id="pdf-보고서-다운로드가-500을-반환"></span>

### PDF 보고서 다운로드가 `500`을 반환 {#pdf-report-download-returns-500}

PDF는 요청 시점에 weasyprint로 렌더링됩니다. `500`(본문은 `application/problem+json`)은 렌더러를 사용할 수 없다는 뜻으로, 대개 백엔드 이미지가 weasyprint 의존성보다 오래된 경우입니다. 백엔드 이미지를 재빌드한 뒤 재시도하세요. 그래도 지속되면 프로젝트 ID와 요청 시각을 담아 이슈를 등록하세요.

## 옮긴 절 {#moved-sections}

이 쪽의 절 가운데 일부를 다른 쪽으로 옮겼습니다. 이 쪽의 옛 앵커로 연결된 링크는 여기로 옵니다. 새 위치는 다음과 같습니다.

- [심각도 모델](./vulnerability-signals.md#severity-model)<span id="severity-model"></span><span id="심각도-모델"></span>
- [VEX 상태 머신](./triage.md#vex-state-machine)<span id="vex-state-machine"></span><span id="vex-상태-머신"></span><span id="required-justification"></span><span id="필수-사유"></span><span id="transition-approvals"></span>
- [자동 해결과 재발](./triage.md#finding-lifecycle)<span id="finding-lifecycle"></span><span id="default-branch-hint"></span>
- [EPSS — 악용 확률](./vulnerability-signals.md#epss--exploitation-probability)<span id="epss--exploitation-probability"></span><span id="epss--악용-확률"></span><span id="epss-vs-cvss--what-each-one-answers"></span><span id="epss-vs-cvss--각각-무엇을-답하나"></span><span id="how-the-portal-displays-epss"></span><span id="포털의-epss-표시-방식"></span><span id="sort-and-filter-by-epss"></span><span id="epss-정렬필터"></span><span id="read-epss-from-the-api"></span><span id="api에서-epss-읽기"></span>
- [KEV — 알려진 악용 취약점](./vulnerability-signals.md#kev)<span id="kev"></span><span id="kev-vs-epss-vs-cvss"></span><span id="how-the-portal-displays-kev"></span><span id="포털의-kev-표시-방식"></span><span id="kev-due-date-status"></span><span id="priority-sort"></span><span id="where-the-data-comes-from"></span><span id="데이터-출처"></span>
- [조치 SLA와 경과시간 추적](./vulnerability-deadlines.md#sla)<span id="sla"></span><span id="first-detected-vs-discovered"></span><span id="assignment"></span><span id="due-date-precedence"></span><span id="when-the-assignee-can-no-longer-act"></span><span id="담당자가-처리할-수-없게-되면"></span><span id="assignment-on-screen"></span><span id="assignment-filter"></span><span id="ticket-status"></span><span id="per-severity-windows"></span><span id="심각도별-조치-기간"></span><span id="the-three-states"></span><span id="세-가지-상태"></span><span id="person-deadline"></span><span id="filter-and-sort-by-sla"></span><span id="sla-필터정렬"></span><span id="breach-alerts"></span><span id="read-it-from-the-api"></span><span id="api에서-읽기"></span>
- [Jira 자격증명 등록하기 (관리자)](../admin-guide/ticket-integration.md#ticket-status-credential)<span id="ticket-status-credential"></span>
- [수정 버전 — CVE를 해소하는 버전](./fixing-vulnerabilities.md#fixed-version--the-version-that-remediates-the-cve)<span id="fixed-version--the-version-that-remediates-the-cve"></span><span id="수정-버전--cve를-해소하는-버전"></span><span id="it-is-per-component--cve-not-per-cve"></span><span id="cve-단위가-아니라-컴포넌트--cve-단위입니다"></span><span id="where-the-value-comes-from"></span><span id="데이터-출처-1"></span><span id="when-it-is-blank"></span><span id="비어-있을-때"></span><span id="read-it-from-the-api-1"></span><span id="api로-읽기"></span>
- [업그레이드 추천(권장 버전)](./fixing-vulnerabilities.md#upgrade-recommendation-recommended-version)<span id="upgrade-recommendation-recommended-version"></span><span id="업그레이드-추천권장-버전"></span><span id="how-it-is-computed"></span><span id="계산-방식"></span><span id="priority-signals"></span><span id="우선순위-신호"></span><span id="when-there-is-no-recommendation"></span><span id="추천이-없을-때"></span><span id="in-the-ci-build-gate-comment"></span><span id="ci-빌드-게이트-코멘트에서"></span><span id="read-it-from-the-api-2"></span><span id="api에서-읽기-1"></span>
- [업그레이드별 보기 — 조치 작업 목록](./fixing-vulnerabilities.md#group-by-upgrade)<span id="group-by-upgrade"></span><span id="reading-a-cluster"></span><span id="카드-읽는-법"></span><span id="in-lock-step-with-the-build-gate"></span><span id="빌드-게이트와의-동기화"></span><span id="read-it-from-the-api-3"></span><span id="api에서-읽기-2"></span><span id="remediation-panel"></span>
- [보고서 다운로드 (PDF 또는 Excel)](./reports.md#download-a-report-pdf-or-excel)<span id="download-a-report-pdf-or-excel"></span><span id="보고서-다운로드-pdf-또는-excel"></span><span id="download-from-the-ui"></span><span id="ui에서-다운로드"></span><span id="download-from-the-api"></span><span id="api에서-다운로드"></span>
- [억제됨, 영향 없음, 수정됨의 차이](./triage.md#suppression-vs-not-affected-vs-fixed)<span id="suppression-vs-not-affected-vs-fixed"></span>


<span id="함께-보기"></span>

## 함께 보기 {#see-also}

- [VEX 문서 — 내보내기와 가져오기](./vex.md)
- [컴포넌트·라이선스](./components-and-licenses.md)
- [승인](./approvals.md)
- [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md)
- [데이터 출처](../reference/data-sources.md)
- [GitHub Actions — CVE 게이팅](../ci-integration/github-actions.md)
