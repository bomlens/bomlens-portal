---
id: cra-compliance
title: EU 사이버 복원력법(CRA) — BomLens Portal이 돕는 방식
description: EU 사이버 복원력법(Regulation (EU) 2024/2847)의 취약점 처리·신고 의무를 BomLens Portal의 실제 기능(SBOM, VEX, 조치, 악용 신호)에 대응시키고, 한계를 분명히 밝힙니다.
sidebar_label: CRA 대응
---

# EU 사이버 복원력법(CRA) — BomLens Portal이 돕는 방식

:::note 대상 독자
CRA의 취약점 처리 의무를 BomLens Portal이 어떻게 뒷받침하는지 판단하려는 보안 리드,
제품보안팀, 법무·컴플라이언스 담당자를 위한 문서입니다. 규정 문구를 실제 기능에
대응시키고, 한계를 함께 밝힙니다.
:::

:::warning 법률 자문이 아니며 컴플라이언스 인증도 아닙니다
BomLens Portal은 CRA 프로그램의 일부를 뒷받침하는 도구입니다. BomLens Portal을 쓴다고 해서 제품이
CRA를 준수하게 되는 것은 아니며, 이 문서는 법률 자문이 아닙니다. 준수 여부는
조직의 프로세스·문서·제품이 갖추는 성질이므로, 규정 원문을 근거로 자격을 갖춘
법률 전문가와 함께 평가하십시오.
:::

## CRA가 요구하는 것(SCA 도구가 관여하는 범위)

사이버 복원력법(Regulation (EU) 2024/2847)은 EU 시장에 출시되는 디지털 요소
포함 제품에 보안 요구사항을 부과합니다. 이 가운데 SCA·SBOM 포털이 도울 수 있는
부분은 두 곳입니다.

- Annex I Part II, 취약점 처리 요구사항. 구성요소와 취약점을 식별·문서화하고(1호,
  통용되는 기계 판독 형식의 SBOM 포함), 취약점을 지체 없이 조치하며(2호), 정기적으로
  시험·검토하고(3호), 수정된 취약점은 업데이트가 제공된 뒤 공개하며(4호), 조율된
  취약점 공개 정책을 두고(5호), 취약점 정보 공유를 돕습니다(6호).
- Article 14, 신고 의무. 악용이 확인된 취약점과 중대한 사고를 조율 CSIRT와 ENISA에
  통지합니다. 인지한 때로부터 24시간 이내에 초기 경보를, 72시간 이내에 통지를 내고,
  이어서 최종 보고서를 냅니다. 최종 보고서의 기한은 취약점이면 시정 조치가 제공된 뒤
  14일 이내, 중대한 사고이면 72시간 통지를 낸 뒤 1개월 이내입니다. Article 14는
  2026년 9월 11일부터, 규정 전체는 2027년 12월 11일부터 적용됩니다. 유럽연합
  집행위원회의 [신고 의무 안내](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)를 참고하세요.

아래 대응표는 이 두 곳만 다룹니다. 설계 단계 보안 요구사항(Annex I Part I),
업데이트 배포 인프라, 규제 신고를 실제로 제출하는 행위는 스캐너가 아니라
제품과 조직의 책임입니다.

<span id="의무--bomlens-portal-기능-대응"></span>

## 의무와 BomLens Portal 기능의 대응

| CRA 의무(Annex I Part II / Art. 14) | BomLens Portal이 돕는 방식 | 위치 |
|---|---|---|
| 1호: 구성요소와 취약점을 식별·문서화하고, 통용되는 기계 판독 형식의 SBOM을 포함한다 | cdxgen이 30종 이상 생태계에서 구성요소를 탐지하고 Trivy가 이를 CVE와 대조합니다. SBOM 내보내기는 CycloneDX와 SPDX를 항상 같은 바이트로 생성합니다. | [SBOM 내보내기](../user-guide/sbom.md), [구성요소](../user-guide/components-and-licenses.md) |
| 2호: 취약점을 지체 없이 조치한다 | 각 결과는 수정 버전 정보를 담고, 조치 시뮬레이션과 풀 리퀘스트 생성이 업그레이드 경로를 제안합니다. 심각도별 조치 SLA 추적이 각 결과의 경과시간을 최초 탐지 시각부터 기한 대비로 재고, 기한 초과 필터와 일일 초과 알림을 제공합니다. 빌드 게이트를 호출하는 파이프라인에서는 기본으로 열린 Critical CVE, 금지 라이선스, 알려진 악성 패키지에서 빌드가 실패합니다(`exit 1`). 그래서 이런 빌드를 배포 전에 멈출 수 있습니다. | [SLA 추적](../user-guide/vulnerability-deadlines.md#sla), [조치 PR](./remediation-pull-request.md), [시뮬레이션](./remediation-dry-run.md) |
| 3호: 효과적이고 정기적인 보안 시험·검토를 수행한다 | 예약 스캔에 더해 자동 재매칭이 동작합니다. 6시간마다 Celery beat 태스크가 저장된 소스 스캔과 업로드 SBOM을 현재 데이터베이스와 다시 비교하므로, 새로 공개된 CVE가 재업로드 없이 드러납니다. 컨테이너 이미지는 예약 스캔이 필요합니다. | [데이터 출처](./data-sources.md), [스캔](../user-guide/scans.md) |
| 4호·6호: 수정된 취약점을 공개하고 취약점 정보를 공유한다 | VEX 내보내기가 결과별 악용 가능성 상태(`not_affected`, `under_investigation` 등)를 OpenVEX와 CycloneDX로 전달하므로, 하류 소비자가 원시 CVE 목록 대신 정확한 상태를 받습니다. 4호와 6호에 도움이 되지만 이를 충족하지는 않습니다. 수정된 취약점의 공개(설명, 영향받는 제품, 영향, 심각도, 조치 안내)와 연락처는 제품이 직접 제공해야 합니다. | [VEX](../user-guide/vex.md) |
| Art. 14: 악용이 확인된 취약점을 식별한다 | KEV 표시(CISA Known Exploited Vulnerabilities)는 실제 악용이 확인된 사실을 표시하고, EPSS는 악용 가능성을 점수화합니다(EPSS 동기화를 켜야 하며 기본은 꺼짐). 24시간 신고의 근거가 될 결과를 가려내는 두 신호입니다. BomLens Portal은 신호를 드러낼 뿐 신고서를 제출하지는 않습니다. | [데이터 출처](./data-sources.md), [분류](../user-guide/triage.md) |
| 증거와 감사 추적 | 포털이 기록하는 상태 변경 작업이 감사 로그에 남고(검색·CSV 내보내기), 보고서는 Excel·PDF로 내보내 증거 묶음을 만듭니다. | [감사 로그](../admin-guide/audit-log.md) |

<span id="한계--bomlens-portal이-대신해-주지-않는-것"></span>

## 한계: BomLens Portal이 대신해 주지 않는 것

CRA는 프로세스와 제품 전반을 다루는 규제이고, 스캐너는 그 일부만 담당합니다.

- SLA 기간은 조직의 정책이지 규제 자체의 기준이 아닙니다. BomLens Portal은 각
  결과의 경과시간을 최초 탐지 시각부터 심각도별 조치 기간 대비로 추적하고,
  기한 초과 필터와 초과 알림을 제공합니다.
  [조치 SLA와 경과시간 추적](../user-guide/vulnerability-deadlines.md#sla)을 참고하십시오. 다만
  이 기간은 운영자가 조정하는 기본값이며, 어떤 지연이 CRA가 말하는 "지체"에
  해당하는지는 포털이 대신 판단할 수 없습니다.
- 규제 신고서를 제출하지 않습니다. KEV·EPSS로 악용이 확인된 취약점을 식별하는
  것과 Article 14의 기한 안에 ENISA·CSIRT에 통지하는 것은 별개입니다. 그 절차는 조직의 몫입니다.
- 보안 권고문을 게시하지 않으며, 조율된 취약점 공개(CVD) 절차를 대신 운영하지
  않습니다. BomLens Portal 자체의 공개 채널은
  [`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md)에
  있으나, 제품에는 제품 고유의 채널이 필요합니다.
- 업데이트를 배포하지 않습니다. 보안 패치를 사용자에게 안전하고 신속하며 무상으로
  전달하는 일은 제품의 책임입니다.
- 설계 단계 보안(Annex I Part I)은 범위 밖입니다. 그것은 제품의 공학적 성질이지,
  의존성 스캐너가 단언하는 대상이 아닙니다.

## 실무 점검표

CRA 프로그램 안에서 BomLens Portal을 실용적으로 쓰는 방법입니다.

1. 릴리스마다 SBOM(CycloneDX 또는 SPDX)을 생성해 보관하고, 이를 문서화된
   구성요소 인벤토리로 삼습니다.
2. CI 빌드 게이트를 켜서 열린 Critical CVE나 금지 라이선스, 알려진 악성 패키지가 있는 빌드가 실패하게 하고,
   Trivy DB 갱신과 자동 재매칭을 계속 돌려 출하된 SBOM에 대한 새 CVE가 자동으로
   드러나게 합니다.
3. EPSS 동기화를 켠 다음(`EPSS_REFRESH_ENABLED=true`) KEV와 EPSS로 분류해, Article 14
   신고 기한을 좌우하는 악용 확인 항목을 놓치지 않습니다.
4. 악용 가능성 판단을 VEX로 기록해, 하류 소비자와 감사자가 원시 CVE 개수가
   아니라 정확한 상태를 보게 합니다.
5. 감사 로그와 보고서 내보내기를 증거 추적으로 유지합니다.
6. 심각도별 SLA 기간(`VULN_SLA_DAYS_*`)을 조직의 조치 정책에 맞게 설정하고,
   기한 초과 대기열(`?sla=overdue`)을 처리하며, 초과 알림을 켜 둡니다. 조치에 걸린 시간을
   설명할 때 쓸 수 있는 경과시간 자료가 됩니다.

## 참고

- [Regulation (EU) 2024/2847 (사이버 복원력법)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj)
- [취약점 데이터 출처](./data-sources.md): KEV·EPSS의 출처
- [VEX](../user-guide/vex.md), [SBOM 내보내기](../user-guide/sbom.md)
