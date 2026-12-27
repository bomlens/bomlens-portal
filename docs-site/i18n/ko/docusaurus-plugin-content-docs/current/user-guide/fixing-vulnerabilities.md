---
id: fixing-vulnerabilities
title: 취약점 고치기
description: CVE를 해소하는 수정 버전, 컴포넌트의 권장 업그레이드, 업그레이드별 보기, 보안 조치 패널.
sidebar_label: 취약점 고치기
---

# 취약점 고치기

이 쪽은 [취약점](./vulnerabilities.md) 탭에 나열된 결과를 고치는 방법을 다룹니다. CVE를 해소하는 수정 버전, 컴포넌트의 권장 업그레이드, 업그레이드별 보기, 보안 조치 패널이 여기에 해당합니다.

## 수정 버전 — CVE를 해소하는 버전 {#fixed-version--the-version-that-remediates-the-cve}

결과 드로어의 **영향 컴포넌트** 섹션은 영향 받는 각 컴포넌트 옆에 <strong>수정 버전(fixed version)</strong>을 표시합니다. *그 컴포넌트*를 어느 버전으로 올리면 *그 CVE*를 더 이상 가지지 않는지 알려줍니다 — 모든 트리아지 담당자가 가장 먼저 묻는 "무엇으로 올리면 되나?"에 답합니다.

### CVE 단위가 아니라 (컴포넌트 × CVE) 단위입니다 {#it-is-per-component--cve-not-per-cve}

하나의 CVE라도 **패키지마다 서로 다른 버전에서 패치**되는 경우가 흔하고, 하나의 패키지라도 **CVE마다 서로 다른 버전에서 패치**될 수 있습니다. 따라서 수정 버전은 CVE 전역이 아니라 개별 결과(즉 `(컴포넌트, CVE)` 쌍)에 저장됩니다. 같은 CVE에 영향받는 두 컴포넌트가 서로 다른 수정 버전을 보이는 것은 정상이며, 버그가 아닙니다.

### 데이터 출처 {#where-the-value-comes-from}

스캔 파이프라인은 Trivy가 결과에 보고한 수정 버전(`FixedVersion` 필드)을 읽습니다. Trivy가 버전을 여러 개 알려 주면 가장 낮은 버전이 아니라 유효한 첫 번째 값을 씁니다.

수집된 문자열은 저장 전에 검증됩니다. 제어 문자, 과도한 길이, 범위 연산자(`^`, `>=`), 그리고 그럴듯한 버전 토큰이 아닌 값은 저장하지 않고 "알 수 없음"으로 처리합니다.

### 비어 있을 때 {#when-it-is-blank}

다음의 경우 드로어에 **수정 버전** 줄이 나오지 않습니다(API는 `null` 반환).

- Trivy DB가 이 컴포넌트/CVE에 대한 수정을 보고하지 않은 경우(상위 권고에 아직 패치 버전이 없음. 실제 제로데이거나 아직 미수정 CVE), **또는**
- 해당 결과가 이 수집 기능을 도입하기 전의 스캔에서 발견된 경우. 프로젝트를 재스캔하면 채워집니다. **또는**
- in-process 엔진으로 실행한 컨테이너 스캔에서 나온 결과인 경우. 이 엔진은 컨테이너 스캔의 수정 버전을 저장하지 않습니다. 기본인 BomLens 엔진은 저장합니다. 이미지의 패키지 버전은 배포판 자체의 권고에서 확인하세요.

수정 버전이 비어 있다는 것은 "수정이 존재하지 않는다"가 아니라 <strong>"알려진 수정 버전이 없다"</strong>는 의미입니다. CVE가 수정 불가하다고 결론짓기 전에 항상 상위 권고를 확인하세요.

### API로 읽기 {#read-it-from-the-api-1}

수정 버전은 결과 상세의 영향 컴포넌트와 컴포넌트 드로어의 중첩 CVE 참조에 `fixed_version`으로 노출됩니다.

여기서는 API 키를 받지 않습니다. `POST /auth/login`이 돌려주는 액세스
토큰(유효 시간 30분)을 보냅니다.

`<your-host>`를 포털의 주소로 바꾸십시오. `ACCESS_TOKEN`과 예시의 ID(`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`)는 [토큰과 ID 얻기](../reference/api-overview.md#get-a-token-and-ids)에서 얻습니다.

<!-- docs-uat: id=vulns-api-finding-detail kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
# 결과 상세 — 각 영향 컴포넌트의 fixed_version
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://<your-host>/v1/vulnerability_findings/${FINDING_ID}"
```

```json
{
  "cve_id": "CVE-2021-44228",
  "affected_components": [
    {
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "fixed_version": "2.17.1"
    }
  ]
}
```

:::note 업그레이드 추천이 이 위에 쌓입니다
수정 버전은 <strong>업그레이드 추천(권장 버전)</strong>의 입력입니다. 각 결과가 수정 버전을 알게 되면, 포털은 컴포넌트별 최소한의 안전한 업그레이드를 계산합니다. [업그레이드 추천(권장 버전)](#upgrade-recommendation-recommended-version) 참고.
:::

## 업그레이드 추천(권장 버전) {#upgrade-recommendation-recommended-version}

[수정 버전](#fixed-version--the-version-that-remediates-the-cve)이 "*이* CVE를 무엇이 패치하나"에 답한다면, <strong>권장 버전(recommended version)</strong>은 그다음 질문 — "이 컴포넌트를 어느 한 버전으로 올리면 깨끗해지나?"에 답합니다. 이것은 **최소 안전 업그레이드(minimum safe upgrade)** 입니다: 그 컴포넌트의 미해결 CVE를 **모두** 한 번에 해소하는 가장 낮은 버전.

결과 드로어는 이를 요약 아래, 참조와 영향 컴포넌트 위의 **권장 업그레이드** 패널에 표시합니다.

### 계산 방식 {#how-it-is-computed}

하나의 컴포넌트가 여러 미해결 CVE를 가질 수 있고, 각 CVE는 저마다의 버전에서 수정됩니다. 권장 버전은 그 CVE별 [수정 버전](#fixed-version--the-version-that-remediates-the-cve)들의 **시맨틱 버전 최댓값** — 개별 수정 버전 모두 이상이 되는 가장 낮은 버전 — 입니다.

- 컴포넌트 `log4j-core@2.14.1`에 미해결 CVE 두 개가 각각 `2.16.0`, `2.17.1`에서 수정됩니다. 권장 버전은 **`2.17.1`** — 이 버전으로 올리면 둘 다 해소됩니다.

**미해결** 결과만 계산에 포함됩니다. 이미 판정을 내린 CVE(`영향 없음`, `오탐`, `수정됨`)는 제외됩니다 — [빌드 게이트](./vulnerability-signals.md#severity-model)가 보는 집합과 정확히 동일하므로, 추천이 이미 닫은 CVE를 좇으라고 하지 않습니다.

### 우선순위 신호 {#priority-signals}

세 가지 신호로 "지금 고칠 것"과 "나중에 고칠 것"을 구분합니다. 패널과 [업그레이드별 보기](#group-by-upgrade)의 카드는 앞의 두 가지를 보여 주고, 세 번째는 목록을 정렬하는 데만 쓰입니다.

- **직접 의존성** — 직접 선언한 컴포넌트(그래프 깊이 `1`)이므로 본인 매니페스트에서 즉시 버전을 올릴 수 있습니다. 전이 의존성은 배지가 없습니다 — 그것을 끌어오는 직접 부모를 업그레이드해 고칩니다([직접 vs. 전이](./components-and-licenses.md#dependency-depth) 참고).
- **최고 심각도** — 컴포넌트의 미해결 결과 중 가장 심각한 CVE.
- **최고 EPSS**: 그중 가장 높은 [악용 확률](./vulnerability-signals.md#epss--exploitation-probability). 업그레이드를 정렬하는 데 쓰이고 API에는 `max_epss`로 나옵니다. 패널과 카드 머리 부분에는 나오지 않지만, 펼친 카드의 결과 행마다 그 결과의 EPSS가 나옵니다.

이 신호들은 추천의 **정렬**(직접·고EPSS·심각 업그레이드를 먼저)에 쓰일 뿐, 권장 *버전* 자체를 바꾸지 않습니다.

### 추천이 없을 때 {#when-there-is-no-recommendation}

포털은 오해를 부르는 부분 업그레이드를 권하기보다, 일부러 추천을 보류하고 이유를 밝힙니다.

- **알려진 수정 버전 없음** — 컴포넌트의 미해결 CVE 중 하나 이상이 [수정 버전](#fixed-version--the-version-that-remediates-the-cve)을 갖지 않습니다(진짜 제로데이이거나, 이 수집 기능을 도입하기 전의 빌드로 스캔한 결과). *알려진* 수정의 최댓값으로 올리면 컴포넌트가 완전히 깨끗하다고 잘못 암시하므로, 대신 "추천 불가" 안내를 표시합니다.
- **해석 불가한 수정 버전** — 사용 가능한 모든 수정 문자열이 비정상이라 비교할 수 없었습니다.

"추천 불가" 상태는 오류가 아니라 정보입니다 — 미해결 CVE를 상위 권고에서 확인하세요.

### CI 빌드 게이트 코멘트에서 {#in-the-ci-build-gate-comment}

[빌드 게이트](../ci-integration/github-actions.md)가 게시하는 SCA PR 코멘트에는 우선순위가 높은 업그레이드(직접·심각 순)를 나열하는 **Recommended upgrades** 섹션이 포함됩니다. 각 항목은 `컴포넌트 현재 → 권장`과 해소하는 CVE를 함께 보여주며, 실행 가능한 업그레이드가 하나라도 있을 때만 표시됩니다.

### API에서 읽기 {#read-it-from-the-api-2}

결과 상세(`GET /v1/vulnerability_findings/{finding_id}`)는 `upgrade_recommendation` 객체를 함께 반환합니다.

```json
{
  "cve_id": "CVE-2021-44228",
  "upgrade_recommendation": {
    "recommended_version": "2.17.1",
    "reason": "ok",
    "direct": true,
    "max_severity": "critical",
    "max_epss": 0.974,
    "finding_count": 2
  }
}
```

`reason`은 `ok`(버전 계산됨), `no_fix_version`, `unparseable_version`, `no_open_findings` 중 하나이며, `recommended_version`은 `ok` 외의 모든 값에서 `null`입니다.

## 업그레이드별 보기 — 조치 작업 목록 {#group-by-upgrade}

[권장 버전](#upgrade-recommendation-recommended-version)은 컴포넌트 단위로 계산되지만, **구분 없음** 결과 테이블은 CVE 단위로 구성됩니다. 그래서 미해결 CVE 5건을 가진 컴포넌트가 5개 행을 차지하는데, 실제로는 한 번의 버전 인상으로 모두 해소됩니다. **업그레이드별** 보기는 이 테이블을 뒤집습니다: "미해결 결과마다 한 행"이 아니라 **프로젝트에 필요한 업그레이드마다 카드 하나** — 조치 작업 목록 전체가 한눈에 들어옵니다.

툴바의 **그룹화** 컨트롤로 보기를 전환합니다: **구분 없음**(기본 결과 테이블) ⇄ **업그레이드별**. 선택은 방문 단위로만 유지됩니다. 탭을 벗어나면 **구분 없음**으로 돌아옵니다.

![취약점 탭 — 컴포넌트별 조치 클러스터를 실행 가치 순으로 보여주는 업그레이드별 보기](/img/screenshots/user-vulns-group-by-upgrade.png)

### 카드 읽는 법 {#reading-a-cluster}

각 카드는 컴포넌트 하나의 **최소 안전 업그레이드**입니다 — 드로어의 [업그레이드 추천](#upgrade-recommendation-recommended-version) 패널이 보여주는 값과 같으며, 이를 프로젝트 전체로 집계한 것입니다.

- 헤더는 **`{컴포넌트}` `{현재}` → `{권장}` 업그레이드** 형식이고, **N건 해소** 카운트가 붙습니다 — 그 한 번의 버전 인상이 해소하는 미해결 결과 수입니다.
- 목록은 [우선순위 신호](#priority-signals) 세 가지를 기준으로, 실행 가치가 높은 것부터 정렬됩니다: **직접 의존성** 배지(직접 선언한 의존성이라 자신의 매니페스트에서 바로 올릴 수 있음), 최고 심각도, 카드에 묶인 결과 중 최고 EPSS. 카드 머리에는 **직접 의존성** 배지와 최고 심각도가 나오고, 카드에 묶인 결과 중 KEV 등재 결과가 있으면 **KEV** 배지도 나옵니다.
- 카드를 펼치면 포함된 개별 결과가 보이고 — 각각 **`{버전}`에서 해결** 표시를 가집니다 — 결과를 클릭하면 **구분 없음** 표와 같은 결과 드로어가 열립니다.

미해결 결과에 **공개된 수정 버전이 없는** 컴포넌트는, 오해를 부르는 부분 업그레이드를 제시하는 대신 **업그레이드 없음** 그룹으로 묶입니다. 카드에 사유가 함께 표시됩니다("일부 CVE는 아직 해결 버전이 없습니다" 또는 "해결 버전을 해석할 수 없습니다").

이 보기는 기본으로 조치 우선순위가 높은 업그레이드 50건을 보여 줍니다(API는 `limit`으로 200건까지). 업그레이드가 더 많으면 요약 줄에 "업그레이드 63건 중 조치 우선순위가 높은 50건을 보여 줍니다"처럼 알리고, 전체 업그레이드가 해소하는 취약점 수도 함께 알려 줍니다.

### 빌드 게이트와의 동기화 {#in-lock-step-with-the-build-gate}

**미해결** 결과만 클러스터로 묶습니다. [빌드 게이트](./vulnerability-signals.md#severity-model)가 집계하는 것과 정확히 같은 집합입니다. `Not affected`, `False positive`, `Fixed`로 종결한 결과는 빠지고, `Suppressed` 결과는 게이트가 계속 집계하므로 포함됩니다. 따라서 카드 위의 요약 줄("업그레이드 N건으로 취약점 M건 해소")은 프로젝트와 깨끗한 게이트 사이에 남은 작업을 정확히 설명합니다.

### API에서 읽기 {#read-it-from-the-api-3}

<!-- docs-uat: id=vulns-upgrade-clusters-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities/upgrade-clusters expect=status:200 tier=nightly -->
이 보기는 단일 엔드포인트가 제공합니다:

여기서는 API 키를 받지 않습니다. `POST /auth/login`이 돌려주는 액세스
토큰(유효 시간 30분)을 보냅니다.

<!-- docs-uat: id=vulns-api-upgrade-clusters kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vulnerabilities/upgrade-clusters"
```

응답의 클러스터는 다음과 같은 형태입니다(결과 필드는 축약):

```json
{
  "scan_id": "0197fa2e-…",
  "total_findings": 9,
  "clusters": [
    {
      "component_name": "log4j-core",
      "component_purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "current_version": "2.14.1",
      "recommended_version": "2.17.1",
      "reason": "ok",
      "direct": true,
      "max_severity": "critical",
      "max_epss": 0.974,
      "finding_count": 2,
      "findings": [{ "cve_id": "CVE-2021-44228", "fixed_version": "2.17.1" }]
    }
  ]
}
```

클러스터는 기본적으로 프로젝트의 **가장 최근 성공** 스캔을 기준으로 계산됩니다. `?scan_id=`를 주면 특정 성공 스캔에 고정할 수 있습니다 — 결과 목록과 같은 스냅샷 의미론이라, 이 프로젝트의 성공 스캔이 아닌 id는 `404`를 반환합니다. 성공 스캔이 없는(또는 미해결 결과가 없는) 프로젝트는 빈 `clusters` 목록과 `total_findings: 0`으로 `200`을 반환합니다. 보기 조회에는 프로젝트를 볼 수 있는 권한(`viewer` 이상)이면 됩니다. 결과 목록과 같은 기준입니다.

### 보안 조치 패널 {#remediation-panel}

결과 아래에 **보안 조치** 패널이 있고, 처음에는 닫혀 있습니다. **보안 조치 열기**를 누르면 펼쳐집니다. 이 패널은 권장 업그레이드가 뜻하는 npm 버전 변경을 미리 보여 주고, 팀 관리자에게는 연결된 저장소에 보안 조치 풀 리퀘스트를 여는 기능을 제공합니다. [보안 조치 드라이런](../reference/remediation-dry-run.md)과 [보안 조치 풀 리퀘스트](../reference/remediation-pull-request.md)를 참고하세요. 예전 주소 `?tab=remediation`은 이 패널로 이동합니다.
