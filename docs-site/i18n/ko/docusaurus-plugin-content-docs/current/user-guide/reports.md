---
id: reports
title: 보고서
description: 프로젝트 취약점 보고서를 화면이나 API에서 PDF 또는 Excel 통합 문서로 내려받는 방법.
sidebar_label: 보고서
---

# 보고서

프로젝트의 **보고서** 탭에서 취약점 보고서를 만듭니다. 보고서에 담기는 결과는 [취약점](./vulnerabilities.md)에서 설명합니다.

## 보고서 다운로드 (PDF 또는 Excel) {#download-a-report-pdf-or-excel}

포털은 가장 최근 성공 스캔으로부터 프로젝트 단위 **취약점 보고서**를 렌더링합니다 — 리스크 요약, 심각도·라이선스 분포, 취약점(CVE id·CVSS·EPSS·KEV 상태·영향 컴포넌트 포함), 컴포넌트 목록. 요청 시점에 생성되며 별도로 예약할 배치 작업은 없습니다. 두 가지 형식을 제공합니다: 읽기·공유용 **PDF**, 그리고 직접 필터링·피벗하기 좋은 **Excel(`.xlsx`)** 워크북(Overview·Components·Vulnerabilities 3개 시트).

### UI에서 다운로드 {#download-from-the-ui}

1. 프로젝트 열기.
2. **보고서** 탭 클릭.
3. **Vulnerability report** 카드에서 **PDF 보고서 다운로드** 또는 **Excel 다운로드**를 클릭. 문서가 생성되는 동안 버튼에 <strong>생성 중…</strong>이 표시되고, 이어서 다운로드가 시작됩니다.

파일명은 `vulnerability-report-<project>.pdf` 또는 `vulnerability-report-<project>.xlsx`. 직전 시도에서 오류가 있으면 버튼 옆에 인라인으로 표시되며, 각 다운로드는 보고서 탭의 내보내기 이력 표에 기록됩니다.

:::note Excel 수식 주입 방지
스캔된 서드파티 메타데이터(컴포넌트 이름, purl, CVE 요약)에서 온 셀 값은 내보내기 전에 무해화됩니다: `=`, `+`, `-`, `@`로 시작하는 값은 리터럴 텍스트로 기록되므로, 워크북을 열 때 패키지 이름이 스프레드시트 수식으로 실행되는 일은 없습니다.
:::

### API에서 다운로드 {#download-from-the-api}

<!-- docs-uat: id=vulns-report-pdf-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerability-report.pdf expect=status:200 retry=5x2s tier=nightly -->
보고서를 API로 받습니다. PDF 엔드포인트는 PDF 바이트를 반환합니다:

여기서는 API 키를 받지 않습니다. `POST /auth/login`이 돌려주는 액세스
토큰(유효 시간 30분)을 보냅니다.

`<your-host>`를 포털의 주소로 바꾸십시오. `ACCESS_TOKEN`과 예시의 ID(`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`)는 [토큰과 ID 얻기](../reference/api-overview.md#get-a-token-and-ids)에서 얻습니다.

<!-- docs-uat: id=vulns-api-report-pdf kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vulnerability-report.pdf"
```

<!-- docs-uat: id=vulns-report-xlsx-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerability-report.xlsx expect=status:200 retry=5x2s tier=nightly -->
Excel 엔드포인트는 `.xlsx` 워크북 바이트를 반환합니다:

<!-- docs-uat: id=vulns-api-report-xlsx kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vulnerability-report.xlsx"
```

PDF 응답은 `application/pdf`, Excel 응답은 `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`입니다. 둘 다 `Content-Disposition: attachment`가 설정되며(`-OJ` 플래그는 서버가 제공한 파일명으로 저장하도록 curl에 지시), 항상 <strong>가장 최근에 성공한 스캔(latest succeeded)</strong>을 반영합니다 — 특정 과거 스캔 ID로 고정하는 기능은 현재 릴리스에서 지원되지 않습니다.

| 상태 | 의미 |
|---|---|
| `200` | PDF 다운로드. |
| `401` | 미인증 — 유효한 토큰을 제공하세요. |
| `404` | 프로젝트가 없거나, 호출자가 해당 팀의 멤버가 아님(existence-hide, SBOM 내보내기와 동일한 정책). |
| `500` | PDF 렌더러 실패; 본문은 `application/problem+json`. 재시도 후 워커 이미지를 확인하세요(트러블슈팅 참고). |

:::note 접근 권한
보고서 다운로드에는 프로젝트를 볼 수 있는 권한(`viewer` 이상)이면 됩니다. 크로스팀 호출자는 `403`이 아닌 `404`를 받으므로 비멤버는 프로젝트의 존재 여부를 알 수 없습니다.
:::

조직은 머리말 한 줄을 추가하고 "BomLens Portal" 브랜드 표기를 바꾸고, PDF/HTML 보고서가 렌더링하는 열을 좁힐 수 있습니다. [보고서 형식 템플릿](../admin-guide/report-format-templates.md)을 참고하세요. PDF 엔드포인트는 `vulnerability_columns`·`component_columns` 쿼리 매개변수도 받아 한 요청에 한해 조직 기본값을 덮어씁니다.
