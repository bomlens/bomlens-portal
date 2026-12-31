---
id: data-sources
title: 취약점 데이터 출처
description: Trivy DB의 출처(NVD, OSV, GHSA)와 따로 받는 CISA KEV·EPSS 피드의 커버리지, 갱신 주기, 지원 생태계, 분석 유형.
sidebar_label: 데이터 출처
---

# 취약점 데이터 출처

BomLens Portal은 공개 권고 피드 셋(NVD, OSV, GHSA)을 묶은 **Trivy DB**와, 포털이 따로 동기화하는 피드 둘(EPSS, KEV)로 SBOM을 CVE에 대조합니다. 본 페이지는 각 출처가 무엇을 기여하는지, 언제 갱신되는지, 어떤 생태계를 커버하는지 정리한 레퍼런스입니다.

:::note 대상 독자
"이 CVE는 어디서 오는가?", "왜 이 생태계는 빠졌나?"에 답해야 하는 보안 리드·감사인·운영자. 다운로드·갱신·air-gapped 미러 같은 운영자 라이프사이클은 [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md)를 참조하세요.
:::

## 출처 매트릭스

| 출처 | 주체 | 업스트림 갱신 | 기여 항목 |
|---|---|---|---|
| **NVD** — National Vulnerability Database | NIST | 약 6시간 | CVE ID, CVSS v3 벡터, CPE 매칭, 참조. CVE 백본. |
| **OSV** — Open Source Vulnerabilities | Google | 연속 | 생태계별 어드바이저리 + 정밀 버전 범위(`introduced` / `fixed` / `last_affected`). |
| **GHSA** — GitHub Security Advisories | GitHub | 연속 | 어드바이저리 메타데이터, 수정 버전, 철회 상태. npm / pip / Maven은 GHSA가 먼저인 경우가 많음. |
| **EPSS** — Exploit Prediction Scoring System | FIRST | 일간 | 30일 익스플로잇 확률 `0.0–1.0` + 백분위. 선택적 EPSS 게이트 구동. |
| **KEV** — Known Exploited Vulnerabilities | CISA | 발표 시 | 해당 CVE의 실환경 익스플로잇 확인 여부 boolean. 최우선 트리아지 신호. |

다섯 중 셋(NVD, OSV, GHSA)이 같은 Trivy DB 번들에 들어 있습니다. 포털은 스캔
시점에 취약점 API를 **호출하지 않습니다**. 스캔별 매칭은 워커의
`/var/lib/trivy/db/`에서 읽으며, [Trivy DB refresh 태스크](../admin-guide/vulnerability-data.md)가
이를 최신으로 유지합니다.

EPSS와 KEV는 스캐너에서 오지 않습니다. 스캐너 출력에 둘 다 없기 때문에 각각 별도의
일간 동기화가 취약점 카탈로그에 값을 씁니다. KEV는 CISA 피드에서, EPSS는 FIRST의
일간 CSV에서 받습니다.

두 동기화 모두 네트워크를 쓰므로 끌 수 있고, `EPSS_REFRESH_ENABLED`는 **기본값이
꺼짐**입니다. 꺼져 있는 동안 `epss_score`와 `epss_percentile`은 비어 있고, 이를 쓰는
화면도 비어 있습니다. 취약점 탭의 EPSS 열과 `min_epss` 필터, `sort=priority`의
EPSS 항목, Excel·PDF 보고서의 EPSS 열, 그리고 선택적 `GATE_EPSS_THRESHOLD` 빌드
게이트입니다. 특히 게이트는 임계를 아무리 낮춰도 모든 빌드를 통과시킵니다. 이 기능들에
기대기 전에 동기화를 켜거나 `EPSS_FEED_URL`을 사내 미러로 지정하세요.

EPSS는 [FIRST의 EPSS Special Interest Group](https://www.first.org/epss)이 관리하며
점수 생성과 발행은 Empirical Security가 맡습니다. FIRST는 가능한 곳에 귀속 표기를
요청하며, 제시하는 인용은 다음과 같습니다.

```
Jay Jacobs, Sasha Romanosky, Benjamin Edwards, Michael Roytman,
Idris Adjerid (2021), Exploit Prediction Scoring System,
Digital Threats Research and Practice, 2(3)
```

전체 조건은 `THIRD_PARTY_NOTICES.md`에 있습니다. 수집 경로를 벌크 CSV 하나로 둔 것은
의도적입니다. FIRST는 자사 조회 API를 벌크 내려받기나 로컬 사본 동기화에 쓰지 말라고
안내합니다.

Trivy DB 밖에도 출처가 있습니다. 먼저 컴포넌트 수준의 수명 주기 출처입니다.

| 출처 | 발행처 | 갱신 | 기여 내용 |
|---|---|---|---|
| **endoflife.date** — 제품 라이프사이클 날짜 | endoflife.date 커뮤니티 (코드는 MIT, 라이프사이클 날짜는 사실 데이터) | 릴리스마다 저장소에 포함되는 스냅샷 (`scripts/refresh_eol_snapshot.py`) | 선별된 런타임·프레임워크 목록의 지원 종료 판정 — [EOL 배지와 필터](../user-guide/components-and-licenses.md#end-of-life-flagging). 스캔 시 번들된 스냅샷에서 읽으며 네트워크 호출이 없습니다. `EOL_REFRESH_ENABLED=true`(기본 꺼짐. `docker-compose.override.yml`에 설정하며 [환경 변수](./env-variables.md) 참고)이면 실행 중에 endoflife.date에서 날짜를 갱신하기도 합니다. |

그 밖의 출처와 스캔 중 또는 요청 시의 용도입니다.

| 출처 | 용도 | 네트워크 사용 | 기본값 | 설정 키 |
|---|---|---|---|---|
| 알려진 악성 패키지 목록(OSV 기반) | 악성 패키지 배지와 빌드 게이트 조건 | 갱신이 실행될 때만 | 목록 사용은 켜짐, 갱신은 꺼짐 | `MALICIOUS_ENABLED`, `MALICIOUS_REFRESH_ENABLED` |
| 패키지 레지스트리(Maven Central, PyPI, crates.io, pkg.go.dev, RubyGems, NuGet) | SBOM에 없거나 금지 라이선스 하나만 적힌 컴포넌트의 라이선스 | 스캔 중 패키지 이름과 버전을 보냄 | 켜짐 | `LICENSE_FETCH_ENABLED` |
| ClearlyDefined | 레지스트리에서 찾지 못한 라이선스와 저작권자(npm 포함) | 스캔 중 패키지 이름과 버전을 보냄 | 꺼짐 | `CLEARLYDEFINED_ENABLED` |
| deps.dev | 사용자가 직접 시작하는 외부 패키지 조회 | 요청할 때만 | 켜짐 | `EXTERNAL_PACKAGE_LOOKUP_ENABLED` |
| SCANOSS | 포함된 오픈소스 식별 | 스캔 중 | 꺼짐 | `SCANOSS_ENABLED` |
| 등록한 매칭 서비스 | [소스에 복사한 라이브러리](../admin-guide/source-matching.md) 식별. BomLens 엔진 전용 | 스캔 중. 파일의 경로, 이름, 해시를 보냄 | 꺼짐 | **소스 매칭** 화면 |
| endoflife.date 실시간 갱신 | 지원 종료 날짜 갱신 | 갱신이 실행될 때 | 꺼짐 | `EOL_REFRESH_ENABLED` |

## 포털에서의 갱신 주기

| 레이어 | 주기 | 설정 |
|---|---|---|
| 업스트림 Trivy DB 재빌드 | 약 6시간 (Aqua가 새 OCI 태그 게시) | — |
| 포털 워커가 새 DB pull | 주간 | 일요일 03:00 고정. `TRIVY_DB_REFRESH_HOURS`(기본 `168`)는 일정이 아니라, BomLens 엔진 스캔이 허용하는 데이터베이스의 최대 나이를 정하는 값입니다 |
| 로컬 DB에 대한 스캔별 매칭 | 스캔당 (네트워크 없음) | — |
| 기존 SBOM 자동 재매칭 | 6시간마다 | Celery beat 태스크 `trustedoss.vulnerability_rematch_enqueue` |

**자동 재매칭**은 소스 스캔과 업로드한 SBOM의 저장된 SBOM을 데이터베이스와 다시 비교해 새로 일치한 결과를 기록합니다. 사용자는 재스캔 없이 취약점 탭에서 확인합니다. 컨테이너 스캔은 재매칭하지 않습니다.

재탐지의 사용자 뷰(배너·알림 트리거)는 [재탐지](../admin-guide/vulnerability-data.md#re-detection)를 참조하세요.

## 생태계 커버리지

Trivy DB는 컴포넌트를 **package URL**(`purl`)로 매칭합니다. 아래 생태계는 커버리지가 조밀합니다 — 각각 전용 OSV 스트림 + GHSA 기여가 있습니다.

| 생태계 | `purl` 타입 | 주 피드 | 비고 |
|---|---|---|---|
| npm (JavaScript / Node) | `pkg:npm/*` | OSV + GHSA + NVD | 완전 지원. 대부분 CVE는 GHSA에 먼저. |
| PyPI (Python) | `pkg:pypi/*` | OSV + GHSA + NVD | 완전 지원. |
| Maven (Java / Kotlin) | `pkg:maven/*` | OSV + GHSA + NVD | 완전 지원. classifier를 인식합니다. |
| Go 모듈 | `pkg:golang/*` | OSV + GHSA + NVD | 완전 지원. 취약점 DB는 `vuln.go.dev`. |
| RubyGems | `pkg:gem/*` | OSV + GHSA | 완전 지원. |
| crates.io (Rust) | `pkg:cargo/*` | OSV + GHSA | 완전 지원. |
| Packagist (PHP) | `pkg:composer/*` | OSV + GHSA | 완전 지원. |
| NuGet (.NET) | `pkg:nuget/*` | OSV + GHSA + NVD | 완전 지원. |
| Hex (Elixir / Erlang) | `pkg:hex/*` | OSV | 견고. |
| Pub (Dart / Flutter) | `pkg:pub/*` | OSV | 견고. |
| Conan (C / C++) | `pkg:conan/*` | OSV | 위보다 희소 — C/C++ CVE는 OS 패키지 CVE인 경우가 많음(아래). |
| OS 패키지 (Alpine, Debian, RHEL 등) | `pkg:apk/*`, `pkg:deb/*`, `pkg:rpm/*` | NVD + 배포판별 보안 어드바이저리 | **컨테이너 스캔** 파이프라인이 사용. C/C++ 코드 레포의 소스 스캔에선 생성되지 않음. |

컴포넌트의 `purl`이 피드 엔트리와 일치하지 않으면 finding이 만들어지지 않습니다 — 설계상 조용히. 흔한 두 원인:

- **비정규 `purl`.** `cdxgen`은 보수적입니다 — 잘못된 `package.json`은 정규화되지 않는 `purl`을 낼 수 있습니다. 스캔 ID와 함께 이슈로 보고하세요. 생성기는 점진 강화.
- **OSV / GHSA에 아직 없는 생태계.** 커버리지는 매월 늘어납니다. 업스트림 진실은 [OSV 생태계 목록](https://ossf.github.io/osv-schema/).

## finding별 데이터 신호 {#per-finding-signals}

Trivy DB와 포털의 자체 동기화는 finding별로 다음 신호를 제공합니다. 포털은 취약점 탭과 API로 모두 노출합니다.

| 신호 | 출처 | 포털 위치 |
|---|---|---|
| **CVE ID** | NVD / OSV / GHSA | 행 식별자, 헤더 chip. |
| **Severity** (`critical` / `high` / `medium` / `low`) | NVD CVSS v3 (우선) → GHSA → OSV | 행 배지, 분포 카드, severity 필터. |
| **CVSS v3 점수 / 벡터** | NVD → 심각도 출처 → 나머지 평가 출처 이름순(v2·v4.0 평가는 쓰지 않음) | CVSS 열과 `sort=cvss`, Finding drawer → Summary, 내보내기·보고서. |
| **설명 / 제목** | NVD / GHSA | Finding drawer → Summary. |
| **CWE** | NVD | Finding drawer → Summary. |
| **수정 버전** | GHSA → OSV (`fixed` 범위) | Finding drawer → Affected component → "Fixed in". |
| **영향 버전 범위** | OSV (`introduced` / `last_affected` / `fixed`) | 매처가 사용; 직접 노출은 없음. |
| **EPSS 점수 / 백분위** | EPSS | Finding drawer → Summary; 정렬 가능 컬럼; `GATE_EPSS_THRESHOLD` 게이트. |
| **KEV (실환경)** | KEV 카탈로그 | Finding 행 배지. `GATE_KEV_ENABLED`를 켜면 게이트를 구동할 수 있음. |
| **References** | NVD / GHSA / OSV (URL 중복 제거) | Finding drawer → References. |

포털이 **소비하지 않는** 것:

- 독점 피드의 선별된 취약점 리서치. 설계상 공개 피드만 사용합니다.
- NVD로 흘러드는 것 외 벤더 어드바이저리(Oracle CPU, Microsoft MSRC). 향후 릴리스에서 추가 Trivy data source로 붙일 수 있음.
- **Trivy DB 신호로서의** reachability — Trivy DB는 reachability를 담지 않습니다. BomLens Portal은 reachability를 실행하지만, Trivy DB 데이터가 아니라 **Go**를 위한 별도 `govulncheck` 분석기로 실행합니다([분석 유형 → Reachability](./analysis-types.md#reachability-detail) 참조). Go finding을 reachable / not-reachable / not-analysed로 표시하며, 다른 생태계의 finding은 분석되지 않고 "영향 가능"으로 표시됩니다.

## 트리아지에의 의미

위 매트릭스는 모든 분석가가 **자동으로** 받는 입력입니다. 다음 두 관행이 신호 대 잡음을 높입니다.

1. **CVSS 위에 EPSS를 겹쳐 보세요.** EPSS 백분위 `> 95`인 `medium`은 EPSS `< 5`인 `critical`보다 먼저 봐야 합니다. 컬럼 정렬을 쓰거나 `GATE_EPSS_THRESHOLD`로 게이트에 반영하세요. EPSS 값은 `EPSS_REFRESH_ENABLED=true`인 배포에만 있습니다(기본 꺼짐).
2. **KEV로 필터링하세요.** 취약점 탭은 KEV 필터를 제공합니다. CISA 카탈로그에 있는 것은 실환경 익스플로잇이 확인된 것이며, severity 단독 순위보다 먼저 패치해야 합니다.

사용자 흐름(drawer, VEX 상태 머신, suppression)은 [Vulnerabilities](../user-guide/vulnerabilities.md)를 참조하세요.

## 참고

- [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md) — 운영자 라이프사이클, air-gapped 미러, 트러블슈팅.
- [Vulnerabilities](../user-guide/vulnerabilities.md) — 분석가 흐름.
- [용어집](./glossary.md#취약점) — CVE, CWE, NVD, EPSS, KEV 정의.
- [아키텍처](./architecture.md) - Trivy가 v0.10.0부터 단일 엔진인 이유.
