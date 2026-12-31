---
id: architecture
title: 아키텍처
description: BomLens Portal 아키텍처 - 서비스와 네트워크, 엔진별 스캔 경로, 데이터 저장 위치, 외부로 나가는 연결, 게이트 판정 경로.
sidebar_label: 아키텍처
---

# 아키텍처

이 쪽은 BomLens Portal의 서비스가 어떻게 이어지는지, 스캔과 게이트 판정이 그 안에서 어떤 길로 흐르는지, 데이터를 어디에 두는지, 어떤 연결이 네트워크 밖으로 나가는지를 설명합니다. 포털을 확장하거나, 기존 플랫폼에 연동하거나, 사내 아키텍처 기준으로 검토하려는 경우에 먼저 읽는 쪽입니다.

:::note 대상 독자
아키텍트, 플랫폼 엔지니어, 보안 검토 담당자. FastAPI, PostgreSQL, Celery, Docker에 익숙하다고 가정합니다.
:::

<span id="서비스"></span>

## 서비스와 네트워크 {#services}

운영용 compose 구성은 서비스 12개를 네트워크 셋에서 실행합니다. `trustedoss`에는 소켓 프록시와 `worker-build`를 뺀 모든 서비스가 있습니다. `docker-api`는 바깥으로 나가는 경로가 없는 내부 네트워크이고, 엔진 작업자와 소켓 프록시만 여기에 있습니다. `trustedoss-scan-build`는 `worker-scan`과 `worker-build`만 연결합니다. <span id="network"></span><span id="네트워크"></span>이 밖에 `trustedoss-scan-egress`가 있습니다. 이 네트워크는 `install.sh`와 `upgrade.sh`가 만들며, BomLens 소스 스캔의 1단계와 이미지 스캔이 씁니다. 자세한 내용은 [스캔 엔진](../admin-guide/scan-engine.md)에 있습니다.

| 서비스 | 이미지 | 역할 |
|---|---|---|
| `traefik` | `traefik:v3.6.1` | 엣지 프록시. 포트(80, 443)를 공개하는 유일한 서비스. Let's Encrypt HTTP-01로 TLS를 처리하고 HTTP를 HTTPS로 넘깁니다. |
| `postgres` | `postgres:17.2-alpine` | 주 저장소. 모든 영구 상태. |
| `redis` | `redis:7.4-alpine` | Celery 브로커와 결과 저장소, WebSocket 발행과 구독, 게이트 재계산 요청을 잠시 합치는 데 씁니다. |
| `backend` | `ghcr.io/bomlens/bomlens-portal-backend:<tag>` | uvicorn 위의 FastAPI. Traefik이 `/v1`, `/auth`, `/ws`, `/health`로 연결합니다. |
| `frontend` | `ghcr.io/bomlens/bomlens-portal-frontend:<tag>` | Vite 빌드를 제공하는 nginx. Traefik이 `/`로 연결합니다. |
| `worker-scan` | `ghcr.io/bomlens/bomlens-portal-backend-worker:<tag>` | 큐 `trustedoss.scan`, `trustedoss.default`. 내장 엔진의 소스 스캔, 컨테이너 스캔, SBOM 업로드를 처리합니다. |
| `worker-build` | 같은 작업자 이미지 | 큐 없음. `worker-scan`이 보낸 소스로 빌드 준비, `cdxgen`, `govulncheck`를 실행하며 포털 설정은 하나도 받지 않습니다. 한 번에 빌드 하나를 처리합니다. [빌드 작업자](../admin-guide/scan-engine.md#build-worker)를 참고하세요. |
| `worker-default` | 같은 작업자 이미지 | 큐 `trustedoss.default`. 알림, 보존 정리, 카탈로그와 Trivy DB 갱신. |
| `worker-security-check` | 같은 작업자 이미지 | 큐 `trustedoss.security_check`. 업로드된 보안 검사 결과, 백업과 복원. 한 번에 하나씩 처리합니다. |
| `worker-engine` | 같은 작업자 이미지 | 큐 `trustedoss.engine`. BomLens 엔진 스캔. `docker-api`에 있는 유일한 작업자이며 내장 빌드 도구는 실행하지 않습니다. |
| `docker-socket-proxy` | 다이제스트로 고정 | 엔진 작업자가 Docker API의 좁은 일부만 호출하게 합니다. Docker 소켓을 마운트하는 서비스는 이것과, 경로를 찾으려고 읽기 전용으로 마운트하는 Traefik뿐입니다. |
| `beat` | 같은 작업자 이미지 | Celery Beat 스케줄러. Trivy DB 주간 갱신, 6시간마다 취약점 재매칭, 매일 백업, 그 밖의 정리 작업. |

이미지 태그는 고정되어 있으며 `:latest`를 쓰는 서비스는 없습니다. Helm 차트는 같은 서비스를 Deployment로 두고, PostgreSQL은 StatefulSet으로, 선택 사항인 네트워크 정책을 두며, 마이그레이션과 설정 점검은 Job으로 실행합니다. 자세한 내용은 [Helm 차트](../installation/helm.md)를 참고하세요.

```mermaid
flowchart TB
  user([Browser and CI jobs])
  user -->|"80 / 443"| traefik["traefik"]
  traefik --> frontend["frontend"]
  traefik --> backend["backend"]
  backend --> postgres[("postgres")]
  backend --> redis[("redis")]
  redis --> scanw["worker-scan"]
  redis --> defw["worker-default"]
  redis --> secw["worker-security-check"]
  redis --> engw["worker-engine"]
  beat["beat"] --> redis
  scanw -->|"trustedoss-scan-build"| buildw["worker-build"]
  scanw --> postgres
  defw --> postgres
  secw --> postgres
  engw --> postgres
  engw -->|"docker-api (internal)"| proxy["docker-socket-proxy"]
  proxy --> dockerd["Docker daemon"]
  dockerd -.->|"stage 1 and image scans"| egress["trustedoss-scan-egress"]
  scanw --- ws[("workspace volume")]
  engw --- ws
  backend --- ws
```

백엔드는 요청에 응답하고 작업을 큐에 넣을 뿐 스캐너를 실행하지 않습니다. 작업은 이름에 따라 큐로 보내지며(`apps/backend/tasks/celery_app.py`), 각 작업자는 `-Q` 목록에 있는 큐만 가져갑니다.

:::note
백엔드에는 `/metrics` 엔드포인트가 있습니다. 기본은 꺼져 있고 `METRICS_ENABLED`를 켜기 전에는 `404`로 응답하며, `METRICS_TOKEN`으로 보호할 수 있습니다. Helm 차트에는 이를 위한 `ServiceMonitor`와 Ingress 경로가 있습니다. [환경 변수](./env-variables.md)를 참고하세요.
:::

<span id="데이터-레이아웃"></span>

## 데이터를 두는 곳 {#data-layout}

화면에 보이는 모든 것의 기준 저장소는 PostgreSQL입니다. 표에 맞지 않는 파일은 이름 붙인 볼륨에 둡니다.

| 위치 | 담는 것 |
|---|---|
| PostgreSQL | 사용자와 접근(`users`, `groups`, `memberships`, `api_keys`), 프로젝트와 스캔, 컴포넌트와 라이선스, VEX 상태가 있는 `vulnerability_findings`, 의무사항과 승인, 보안 검사 실행과 결과, `gate_policies`와 `gate_verdicts`, `audit_logs`, 알림. 마이그레이션은 Alembic이며 앞으로만 진행합니다. |
| 볼륨 `workspace` | 스캔 작업 폴더(스캔이 끝난 뒤 정리 작업이 지웁니다), 프로젝트마다 가장 최근 성공한 스캔의 보존된 소스와 SBOM(`scan-sources/`, 0.31.1부터는 가장 최근 기본 브랜치 스캔의 것도), 업로드한 SBOM(`sbom-ingest/`), 서명한 SBOM(`sbom-signatures/`). 재매칭과 소스 트리 화면은 앞의 두 폴더를 읽습니다. |
| 볼륨 `trivy-cache` | Trivy 취약점 DB. 스캔 작업자와 엔진 작업자가 읽고, 백엔드는 읽기 전용으로 마운트합니다. |
| 볼륨 `security-checks-data` | 업로드된 보안 검사 문서. 백엔드와 보안 검사 작업자만 마운트합니다. |
| 볼륨 `backups-data` | 매일 실행하는 작업이 만든 백업과 화면에서 만든 백업. |
| 볼륨 `postgres-data`, `redis-data`, `traefik-acme` | 데이터베이스 파일, Redis append-only 파일, Let's Encrypt 인증서. |

`audit_logs`에는 추가만 가능합니다. 데이터베이스 트리거와 애플리케이션 역할의 권한이 모두 수정과 삭제를 거부합니다. 백업에 무엇이 들어 있는지는 [백업과 복원](../admin-guide/backup-and-restore.md)을 참고하세요.

<span id="스캔-파이프라인"></span>

## 스캔 경로 {#scan-pipeline}

스캔 요청이 백엔드에 오면 백엔드는 `queued` 상태의 `scans` 행을 쓰고 Celery 작업을 하나 보냅니다. 어떤 작업을 보낼지는 스캔 종류와, 그 순간 읽는 설정 둘이 정합니다. 소스 스캔은 `SCAN_ENGINE`, 컨테이너 스캔은 `SCAN_CONTAINER_ENGINE`이며 값은 `bomlens` 또는 `inprocess`입니다. compose와 Helm 설치의 기본은 `bomlens`이고, 오프라인 설치는 `inprocess`를 씁니다.

```mermaid
flowchart LR
  api["backend<br/>queues the scan"] --> pick{"scan kind and<br/>engine setting"}
  pick -->|"source, inprocess"| s1["worker-scan<br/>scan_source"]
  pick -->|"container, inprocess"| s2["worker-scan<br/>scan_container"]
  pick -->|"SBOM upload"| s3["worker-scan<br/>ingest_sbom"]
  pick -->|"source or container, bomlens"| e1["worker-engine<br/>scan_source_engine /<br/>scan_container_engine"]
  s1 --> db[("PostgreSQL")]
  s2 --> db
  s3 --> db
  e1 --> db
  e1 -->|"docker-socket-proxy"| ctr["engine containers<br/>plan, stage 1, stage 2"]
```

두 엔진 모두 같은 방식으로 끝납니다. 단계마다 결과를 PostgreSQL에 쓰고, 스캔이 종료 상태가 되며, `scan.<id>.progress` 프레임이 WebSocket으로 브라우저에 가고, 알림 트리거가 실행됩니다.

### 내장 엔진

단계는 `worker-scan` 안에서 실행됩니다(`tasks/scan_source.py`). `prep`과 `cdxgen`은 소스를 `worker-build`에 보내고 SBOM을 돌려받습니다.

```
1. bootstrap     workspace setup
2. fetch         git clone, fetch and checkout (or an uploaded archive)
3. prep          workspace layout and build preparation
4. cdxgen        CycloneDX SBOM and declared licences
5. sign          cosign signature of the SBOM
6. scancode      licences detected in first-party source (best effort)
7. approvals     conditional-licence components enter the approval queue
8. scanoss       off by default: identifies vendored open source
9. trivy         trivy sbom matches the SBOM against the local Trivy DB
10. finalize     marks the scan as succeeded
```

컨테이너 스캔은 `bootstrap`, `trivy`(OS와 언어 패키지 취약점), `persist`, `finalize`를 실행합니다. SBOM 업로드는 `bootstrap`, `conformance`, `components`, `trivy`, `finalize`를 실행하며, 소스 스캔과 뒷부분이 같습니다.

### BomLens 엔진

엔진 작업자는 소스를 가져온 뒤 소켓 프록시를 거쳐 컨테이너를 차례로 시작합니다. 소스를 읽기 전용으로 읽는 계획 단계, 의존성을 해석하는 1단계(`SCAN_BOMLENS_NETWORK`으로 네트워크를 씁니다), 라이선스를 탐지하고 작업자의 데이터베이스로 Trivy를 실행하는 2단계([소스 매칭](../admin-guide/source-matching.md)을 할 때만 네트워크를 씁니다)입니다. 작업자는 결과 매니페스트를 확인한 뒤 내장 엔진과 같은 코드로 SBOM과 Trivy 보고서를 저장하고, 서명, 승인 큐, 소스 보존은 그대로 맡습니다(`tasks/scan_source_bomlens.py`). 엔진의 컨테이너 스캔은 이미지 모드로 컨테이너 하나를 실행하며 레지스트리에서 이미지를 직접 읽습니다. 자세한 내용, 제한, 설정은 [스캔 엔진](../admin-guide/scan-engine.md)에 있습니다.

소스 스캔이 성공하면 별도 작업이 Go 프로젝트의 도달 가능성 정보를 더하고, 이후 6시간마다 실행되는 재매칭 작업이 보존된 SBOM을 더 새로운 Trivy 데이터베이스와 다시 대조합니다. 컨테이너 스캔은 재매칭하지 않습니다.

## 네트워크 밖으로 나가는 연결 {#outbound}

포털이 만드는 외부 연결은 다음과 같습니다. 설정이 적힌 항목은 끄거나 내부 미러로 바꿀 수 있습니다. [하드닝](../admin-guide/hardening.md#data-protection-and-egress)과 [오프라인 설치](../admin-guide/offline-install.md)를 참고하세요.

| 연결 | 출발 | 보내는 것 | 설정 |
|---|---|---|---|
| 소스 호스트(git)와 패키지 레지스트리 | 스캔 작업자 또는 엔진 작업자(소스), `worker-build` 또는 1단계(패키지) | 저장소 주소와 빌드가 하는 패키지 요청 | 1단계는 `SCAN_BOMLENS_NETWORK`, 프록시 변수 |
| 컨테이너 레지스트리 | 스캔 작업자 또는 엔진 컨테이너 | 이미지 참조, 내장 엔진은 저장해 둔 자격 증명도 | `CONTAINER_SCAN_ALLOWED_REGISTRIES` |
| Trivy 데이터베이스 레지스트리 | 시작할 때의 작업자, 매주 기본 큐의 작업자 | 내려받기 요청 | `TRIVY_DB_REPOSITORY`(내부 미러 가능) |
| CISA KEV 피드 | 기본 큐의 작업자 | 내려받기 요청, 하루 한 번 | `KEV_REFRESH_ENABLED`(기본 켜짐), `KEV_FEED_URL` |
| EPSS, 지원 종료, 악성 패키지 피드 | 기본 큐의 작업자 | 내려받기 요청 | `EPSS_REFRESH_ENABLED`, `EOL_REFRESH_ENABLED`, `MALICIOUS_REFRESH_ENABLED`(기본 꺼짐) |
| 패키지 레지스트리의 라이선스 조회, deps.dev 검색 | 스캔 작업자, 엔진 작업자, 백엔드 | 패키지 식별자 | `LICENSE_FETCH_ENABLED`, `EXTERNAL_PACKAGE_LOOKUP_ENABLED`(기본 켜짐) |
| BomLens 엔진 이미지(`ghcr.io`) | 엔진 작업자(Docker 데몬을 통해) | 이미지 내려받기 요청 | `SCAN_BOMLENS_*` 이미지 설정. 오프라인 설치는 내장 엔진을 씁니다 |
| 감사 로그 내보내기 | 기본 큐의 작업자 | 수집기로 보내는 감사 로그 항목 | `AUDIT_EXPORT_URL`(비어 있으면 내보내지 않음) |
| 외부 로그인 제공자 | 백엔드 | GitHub, Google 또는 사내 OIDC 제공자와 주고받는 로그인 교환 | `GITHUB_CLIENT_ID`, `GOOGLE_CLIENT_ID`, `OIDC_ISSUER`(비어 있으면 꺼짐) |
| Sigstore(Fulcio, Rekor) | SBOM에 서명하는 작업자 | 서명 요청 | `COSIGN_KEYLESS`, 또는 Rekor만 쓰는 `COSIGN_KEY_REKOR_UPLOAD_ENABLED`(둘 다 기본 꺼짐) |
| Let's Encrypt | `traefik` | 인증서 발급 요청 | Traefik 인증서 설정 |
| SCANOSS | 스캔 작업자 | 소스 파일의 지문 | `SCANOSS_ENABLED`(기본 꺼짐) |
| 코드 호스트 API | 백엔드와 작업자 | 커밋 상태, 풀 리퀘스트 코멘트, 개선 풀 리퀘스트 | VCS 연결과 이를 쓰는 기능 |
| 알림과 티켓 시스템 | 기본 큐의 작업자, 티켓 상태 조회는 백엔드 | 이메일, Slack, Teams, 티켓 시스템으로 보내는 메시지 | 채널별 설정 |

## 게이트 경로 {#gate-path}

게이트는 포털이 가진 결과로 커밋 하나를 판정합니다. 두 경로가 같은 결과를 읽습니다.

```mermaid
sequenceDiagram
  participant CI as CI job
  participant API as backend
  participant W as worker-security-check
  participant DB as PostgreSQL
  participant Host as Code host
  CI->>API: upload security check results
  API->>DB: store the document
  API-)W: queue ingest
  W->>DB: write findings
  CI->>API: GET gate-result
  API->>DB: evaluate the build gate
  API-->>CI: gate true or false (exit code)
  CI->>API: POST gate-verdicts for a commit
  API->>DB: per-gate checks, store the verdict
  API->>Host: post the commit status
  API->>DB: record whether it was delivered
```

- 종료 코드 경로는 `GET /v1/projects/{id}/gate-result`입니다(`api/v1/policy_gate.py`). 마지막 성공 스캔을 판정하고 바로 응답합니다. CI 템플릿이 기본으로 쓰는 경로입니다.
- 판정 경로는 `POST /v1/projects/{id}/gate-verdicts`이며(`api/v1/gate_verdicts.py`) `GATE_VERDICTS_ENABLED`로 켭니다. 커밋의 판정 행을 먼저 쓰고, 프로젝트의 코드 호스트 연결로 커밋 상태를 게시합니다. 프로젝트, 커밋, 상태 이름마다 잠금을 걸어 두 번의 쓰기가 쓴 순서대로 게시되게 합니다. 실패했거나 결과를 알 수 없는 게시는 정기 작업이 다시 게시합니다.
- 판정을 바꿀 수 있는 변경(예외 승인이나 종료, 정책 변경, 결과의 판정, 재매칭)이 있으면 영향받는 프로젝트의 열린 판정을 다시 계산하도록 요청합니다. 요청은 Redis에서 잠시 합쳐지므로 변경이 몰려도 작업은 하나만 큐에 들어갑니다.

[병합 게이트와 게이트 판정](../user-guide/merge-gates.md)과 [병합 게이트 운영](../admin-guide/merge-gate-operations.md)을 참고하세요.

## 라이선스 단계 분류 {#ort-rules}

:::note 기본 분류의 출처
내장 기본 단계(`forbidden` / `conditional` / `allowed` / `unknown`)는
`apps/backend/tasks/scan_source.py`의 `_LICENSE_CATEGORY_DEFAULTS` 사전에서
옵니다. 수정할 룰 파일은 없습니다. 팀이나 조직은 [라이선스 정책](./license-policies.md)으로
실행 중에 단계를 바꿀 수 있습니다.
:::

분류기는 SPDX ID를 단계로 다음과 같이 매핑합니다(대표적 부분 집합
— 표준 목록은 `_LICENSE_CATEGORY_DEFAULTS` 참고):

```python
_LICENSE_CATEGORY_DEFAULTS: dict[str, str] = {
    # forbidden
    "AGPL-3.0-only": "forbidden",
    "AGPL-3.0-or-later": "forbidden",
    "GPL-2.0-only":  "forbidden",
    "GPL-2.0-or-later": "forbidden",
    "GPL-3.0-only":  "forbidden",
    "GPL-3.0-or-later": "forbidden",
    "SSPL-1.0": "forbidden",
    "BUSL-1.1": "forbidden",
    # conditional
    "LGPL-2.1-only": "conditional",
    "LGPL-2.1-or-later": "conditional",
    "LGPL-3.0-only": "conditional",
    "LGPL-3.0-or-later": "conditional",
    "MPL-2.0": "conditional",
    "EPL-1.0": "conditional",
    "EPL-2.0": "conditional",
    "CDDL-1.0": "conditional",
    # ... permissive 항목 생략
}
# 조회는 정확 일치; 키가 없으면(접미사 없는 변형 "LGPL-3.0" 포함)
# "unknown" 으로 떨어지며 사람의 검토가 필요합니다.
```

이 사전은 기본값일 뿐입니다. 팀과 조직은 재빌드 없이 실행 중에 라이선스의 단계를 바꿀 수 있습니다. [라이선스 정책](./license-policies.md)을 참고하세요.

포털은 과거 스캔을 자동 재분류하지 않습니다 — 과거 기록은 스캔 시점에 유효했던 분류와 함께 보존됩니다.

## 취약점 매칭 (Trivy) {#trivy}

CVE 매칭은 Trivy를 직접 사용합니다 — 외부 엔진 없음. 워커 이미지에 `trivy` 바이너리가 포함되어 있고, Trivy DB(NVD, OSV, GHSA 권고. EPSS 점수와 CISA KEV 카탈로그는 따로 동기화하며 [데이터 출처](./data-sources.md) 참고)는 영속 볼륨의 `/var/lib/trivy/db/`에 존재합니다.

- **부팅 시 DB 다운로드** — Celery가 태스크를 받기 전에 `trivy --download-db-only`를 1회 실행.
- **주간 DB refresh** — Celery Beat 태스크가 일요일 03:00에 최신 번들을 pull. `TRIVY_DB_REFRESH_HOURS`(기본 `168`)는 일정이 아니라, BomLens 엔진 스캔이 허용하는 데이터베이스의 최대 나이를 정하는 값입니다.
- **자동 재매칭** — 6시간마다 beat 태스크가 소스 스캔과 업로드한 SBOM의 저장된 SBOM을 다시 비교해 새 `vulnerability_findings` 행을 작성. 컨테이너 스캔은 재매칭하지 않음.
- **Air-gapped 운영** — `TRIVY_DB_REPOSITORY`로 업스트림 OCI 레지스트리를 사내 미러로 교체. 스캔별 매칭은 완전 오프라인.

운영자 라이프사이클은 [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md), 출처별 매트릭스는 [데이터 출처](./data-sources.md) 참조.

## 인증 & 세션

- **비밀번호** — bcrypt cost 12, NIST 800-63B 차단 사전, 사용자는 8자 이상(첫 관리자 계정은 12자 이상).
- **Access token** — JWT, 30분 수명, `HS256` 서명(대칭, `SECRET_KEY`), 인앱 메모리 전용.
- **Refresh token** — 7일 수명, **회전 + 재사용 탐지**. HttpOnly + SameSite=Lax 쿠키이며, `APP_ENV`가 `prod`이면 `Secure` 속성이 붙습니다.
- **API 키** — `tos_<prefix>_<secret>`은 `Authorization: Bearer …`로 허용. `API_KEY_HMAC_SECRET`을 키로 쓰는 HMAC-SHA256 값으로 저장(bcrypt는 그 이전에 발급한 키에만 남음). 전체 Key는 생성 시 1회 표시.
- **CSRF 자세** — SPA는 bearer 토큰을 사용(구조상 CSRF 면역). refresh 쿠키는 HttpOnly + SameSite=Lax(`prod`에서는 Secure도)로 별도의 CSRF 토큰 없이 cross-site POST 공격 클래스를 차단합니다. 이 릴리스에는 별도 CSRF 토큰 엔드포인트가 없습니다.
- **레이트 리밋** — 로그인과 forgot-password에 IP 키 5/분, 429 + `Retry-After`. 비밀번호 재설정 이메일에는 주소별 쿨다운.

## 권한 (RBAC)

`super_admin`(조직), 팀 관리자(`group_admin`, 팀별), `developer`(팀별), `viewer`(팀별, 읽기 전용). [사용자 및 팀 → 역할](../admin-guide/users-and-teams.md#roles) 참고.

요청의 effective role은 `(user, target_team)`에서 도출됩니다. 다른 팀의 자원을 대상으로 한 호출은 403으로, 존재를 숨겨야 하는 자원은 404로 답합니다.

Admin 엔드포인트는 추가로 **404-existence-hide** 패턴(존재 은닉)을 사용합니다 — `developer`가 admin URL에 접근하면 403이 아닌 404를 받아 URL 표면을 열거할 수 없습니다.

## 오류 — RFC 7807

모든 4xx · 5xx 응답은 `application/problem+json`을 사용합니다.

```json
{
  "type":     "about:blank",
  "title":    "Last Super Admin Protected",
  "status":   422,
  "detail":   "At least one super_admin must remain in the organization.",
  "instance": "/v1/admin/users/01H…/role",
  "last_super_admin_protected": true
}
```

도메인 특화 확장은 `snake_case`이며 OpenAPI에 모델링됩니다. 많은 오류의 `type`이 `about:blank`입니다. [API 개요](./api-overview.md#오류--rfc-7807)를 참고하세요.

## 로깅

`structlog` JSON 라인, 한 라인 한 이벤트. 미들웨어가 `request_id`(`X-Request-ID` 또는 생성한 UUIDv4), `user_id`, `team_id`, (Celery에서) `task_id`를 시드합니다. PII는 emit 전 `mask_pii` 헬퍼로 마스킹됩니다 — 비밀번호·토큰·API 키·전체 이메일 주소는 절대 로그에 나타나지 않습니다.

## 관측성

기본 제공:

- **로그** — `docker-compose logs <service>`(구조화 JSON, `structlog`).
- **Health** — `/health`(backend), `/healthz`(frontend 컨테이너), 운영자 대시보드용 `/admin/health` UI.
- **Metrics** — `METRICS_ENABLED`를 켜면 백엔드가 Prometheus `/metrics` 엔드포인트를 제공합니다(기본 꺼짐). [경보 규칙 예시](../admin-guide/alerting.md)가 있습니다. Traefik도 액세스 로그를 남깁니다.

OpenTelemetry 추적은 이 릴리스에 없습니다.

## 배포 토폴로지

표준 배포는 **단일 호스트 docker-compose** 설치입니다. 변형:

- **단일 호스트 (기본)** — 위 서비스. Trivy DB는 워커 부팅 시 다운로드.
- **Air-gapped** — `TRIVY_DB_REPOSITORY`를 사내 OCI 미러로 지정해 워커가 공개 레지스트리에 절대 접근하지 않도록 함. [취약점 데이터 — Air-gapped 운영](../admin-guide/vulnerability-data.md#air-gapped) 참조.

**Helm chart**는 릴리스마다 제공되며 차트 버전은 릴리스를 따릅니다. 다음을 추가합니다.

- 스캔 worker의 선택적 자동 확장(기본 꺼짐). CPU 기준이며, 클러스터에 KEDA가 있으면 큐 기준으로도 켤 수 있습니다.
- PVC가 있는 PostgreSQL StatefulSet.
- Prometheus operator용 ServiceMonitor.
- TLS용 Ingress + cert-manager.

다중 호스트 docker-compose(예: 별도 머신의 worker)는 기술적으로는 가능하지만 지원 경로가 아닙니다 — 그 규모에는 Helm chart를 사용하세요.

## 백업 모델

데이터베이스는 `pg_dump --clean --if-exists | gzip`, workspace와 업로드된 보안 검사 문서는 `tar.gz`(`security-checks.tar.gz`), 그리고 Alembic head를 담은 manifest. 전체 절차는 [백업·복원](../admin-guide/backup-and-restore.md) 참고.

## 보안 자세 요약

- Apache-2.0 라이선스. GA 시점에 SBOM 발행.
- OWASP Top 10 리뷰(보안 검토와 수동 감사).
- 의존성은 `pip-tools`(backend)와 `package-lock.json`(frontend)으로 핀. CI에서 `pip-audit`와 `npm audit` 실행.
- 모든 이미지 빌드에 Trivy 스캔.
- 프로덕션 TLS 전용(Traefik이 HTTPS 강제).
- 비밀값은 절대 로그에 남기지 않음. `mask_pii`는 테스트 fixture로 강제.

## 함께 보기

- [환경 변수](./env-variables.md)
- [API 개요](./api-overview.md)
- [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md)
- [데이터 출처](./data-sources.md)
- [용어집](./glossary.md)
