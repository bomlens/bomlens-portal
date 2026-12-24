---
title: 우선순위 기능 켜기
description: 결과 우선순위, 서비스, 리스크 모델 v2의 설정, 켜는 순서, 각 기능의 비용을 설명합니다.
---

# 우선순위 기능 켜기

:::note 대상 독자
설치를 운영하는 슈퍼 관리자와 운영자를 위한 문서입니다. 사용자에게 보이는 모습은
[무엇부터 고칠지 정하기](../user-guide/prioritisation.md)에 있습니다.
:::

## 설정 {#settings}

| 설정 | Helm 값 | 기본값 | 켜면 달라지는 것 | 지원 시작 |
|---|---|---|---|---|
| `PRIORITY_STORAGE_ENABLED` | `env.priorityStorage` | `true` | 결과마다 등급과 근거 코드를 저장합니다. 결과 목록에서 우선순위 정렬과 필터를 쓸 수 있습니다. 0.31.1부터 기본값은 켜짐입니다 | 0.31.0 |
| `SERVICES_ENABLED` | `env.services` | `false` | [서비스 API](../reference/services-api.md)와 **서비스** 화면이 나타납니다 | 0.31.0 |
| `RISK_V2_ENABLED` | `env.riskV2` | `false` | 프로젝트 개요와 거버넌스 응답에 `risk_v2`가 실리고, 개요 탭에 표시됩니다 | 0.32.0 |

`true`, `1`, `yes`, `on`만 설정을 켭니다. 각 설정을 `.env`에 적고 `docker-compose up -d`를
실행하면 바뀐 컨테이너를 다시 만듭니다(`restart`는 이전 값을 유지합니다). Helm에서는 값을
바꾸고 릴리스를 업그레이드합니다. `PRIORITY_STORAGE_ENABLED`는 백엔드, 작업자, beat에 모두
전달해야 합니다.

세 기능은 모두 결과 관리 기능인 `SECURITY_FINDING_STATES_ENABLED`(기본값 켜짐)를 바탕으로
합니다. 이 설정을 끄면 결과 목록을 쓸 수 없고, 리스크 모델 v2의 검사별 축은 모두 알 수
없음이 됩니다.

<!-- docs-uat: id=prioritisation-services-off kind=api url=/v1/services expect=status:404 tier=nightly -->
기본 설정에서 `GET /v1/services`는 404를 돌려줍니다.

## 켜는 순서 {#order}

1. 포털을 업그레이드합니다. 마이그레이션은 표와 열만 더하고 아무것도 계산하지 않습니다
   ([업그레이드 안내](../installation/upgrade.md#priority-columns)).
2. `PRIORITY_STORAGE_ENABLED`는 0.31.1부터 기본으로 켜져 있습니다. 첫 값을 계산합니다([아래](#first-computation)).
   0.31.0의 `.env.example`에는 이 줄이 주석으로만 있어 그 파일로 만든 `.env`는 기본값을 따릅니다.
   `PRIORITY_STORAGE_ENABLED=false`를 직접 적어 둔 `.env`는 바꿀 때까지 꺼져 있습니다.
3. `SERVICES_ENABLED`를 켭니다. 그다음 팀 관리자가 서비스를 만들고 프로젝트를 연결하고
   노출과 환경을 선언합니다. 서비스 화면은 우선순위 저장이 켜져 있을 때만 결과를 보여
   줍니다.
4. `RISK_V2_ENABLED`를 켭니다. 대시보드는 이 설정과 `SERVICES_ENABLED`가 모두 켜져 있을
   때만 위험 순 서비스를 보여 줍니다.

## 첫 계산 {#first-computation}

설정을 켜기 전부터 있던 결과는 매일 03:35(UTC) 계산이 돌기 전까지 우선순위가 없습니다.
바로 계산하려면 같은 작업을 직접 보냅니다.

<!-- docs-uat: id=prioritisation-backfill kind=manual tier=manual -->
```bash
docker-compose exec worker-security-check \
  celery -A tasks.celery_app call trustedoss.finding_priority_backfill
```

이 작업은 SARIF 업로드와 같은 큐에서 돕니다. 60초가 지나면 새 프로젝트와 검사를 시작하지
않고 남은 몫을 다시 보내므로, 같은 큐에서 기다리는 업로드가 그 사이에 처리됩니다. 보관된
프로젝트는 건너뜁니다. 그 뒤에는 입력이 바뀔 때마다 포털이 우선순위를 다시 계산합니다
([우선순위를 계산하는 때](../user-guide/devsecops-findings.md#priority-storage)).

## 비용 {#cost}

아래 수치는 개발 장비 한 대와 로컬 PostgreSQL에서 잰 값입니다. 크기를 가늠하는 용도이며
다른 하드웨어에서의 성능을 보장하지 않습니다.

**우선순위 계산.** 결과 10,000건인 프로젝트와 검사 하나를 처음 계산할 때(모든 행이 바뀜)
0.80초, 바뀐 것이 없을 때 0.10초가 걸렸습니다. 계산하는 동안 그 프로젝트와 검사의 업로드는
기다립니다. 업로드나 상태 변경은 자기가 건드린 결과를 1,000건까지 같은 트랜잭션에서
계산합니다(1,000건에 약 0.1초). 그보다 많으면 저장한 뒤 작업으로 넘깁니다.

**리스크 모델 v2 조회.** 열린 결과가 10,000건인 프로젝트(데이터베이스 전체 210,000건)의
응답 시간 중앙값입니다.

| 요청 | 끔 | 켬 |
|---|---|---|
| 개요, PostgreSQL 16 | 8.7 ms | 39.2 ms |
| 거버넌스, PostgreSQL 16 | 14.9 ms | 42.0 ms |
| 개요, PostgreSQL 17 | 17.2 ms | 39.9 ms |
| 거버넌스, PostgreSQL 17 | 29.0 ms | 54.9 ms |

**대시보드.** 서비스 상자는 연결 프로젝트마다 요청을 하나씩, 동시에 4개까지 보냅니다.
서비스 8개, 서비스당 프로젝트 10개까지만 읽고 스스로 새로 고치지 않습니다.

## 기본값이 꺼짐인 이유 {#default-on}

지원을 시작하는 릴리스(위 표)까지는 설정을 꺼 둡니다. 리스크 모델 v2나 서비스를 기본으로
켜려면 먼저 없어져야 하는 한계가 하나 있습니다. 대시보드의 서비스 상자는 프로젝트를 하나씩
읽으므로 서비스 8개와 서비스당 프로젝트 10개까지만 보여 줍니다. 서비스 단위 합계를 서버에서
계산해야 합니다.

## 함께 보기

- [결과 관리 기능의 위협 모델](./findings-workflow-threat-model.md#prioritisation)
- [환경 변수](../reference/env-variables.md)
- [무엇부터 고칠지 정하기](../user-guide/prioritisation.md)
