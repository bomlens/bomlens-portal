---
id: disk-and-health
title: 디스크와 시스템 상태
description: 시스템 상태 대시보드 읽기, 디스크 압박 가드 설정, 스캔이 실패하기 전 조기 경고에 대응합니다.
sidebar_label: 디스크와 상태
---

# 디스크와 시스템 상태

포털은 두 운영자 대시보드를 `/admin` 아래 노출합니다.

- **/admin/health** — 모든 컨테이너 서비스의 현재 상태와 데이터 피드(Trivy DB 신선도 포함) 상자.
- **/admin/disk** — 작업 공간과 데이터베이스 저장소 사용량(설정 가능한 hard limit 포함).

이 둘이 함께 사용자가 알아채기 전에 문제를 잡습니다.

![Admin 시스템 Health: 데이터 피드와 상태 상자, 그 아래 PostgreSQL, Redis, Celery 작업자, 디스크, 진행 중인 스캔, 오류, CVE 재매칭의 상태 카드](/img/screenshots/admin-health-cards.png)

![Admin 디스크 사용량 — workspace·db 카드와 사용률 게이지](/img/screenshots/admin-disk-list.png)

:::note 대상 독자
호스트를 운영하는 `super_admin`. `docker-compose ps`와 기본 셸에 익숙해야 합니다.
:::

## 시스템 상태 대시보드 {#health}

<!-- docs-uat: id=health-api kind=api auth=admin url=/v1/admin/health expect=status:200 tier=nightly -->
**/admin/health** 페이지는 포털이 의존하는 모든 컴포넌트를 나열합니다. 각 행:

- **컴포넌트**: `postgres`, `redis`, `celery`, `beat`, `disk`, `active_scans`, `last_24h_errors`, `vulnerability_rematch`, `backup`, `migrations`, `queues`, `worker_build`가 있습니다. BomLens 엔진으로 스캔하는 설치에는 `engine`, `AUDIT_EXPORT_URL`을 설정하면 `audit_export`, `GATE_VERDICTS_ENABLED`가 켜져 있으면 `gate_verdict_repost`가 더 보입니다. `down` 카드가 맨 앞, 그다음이 `degraded`이며, 카드에는 더 살펴볼 화면으로 가는 링크가 있습니다. `postgres`, `redis`, `migrations`에는 해당하는 화면이 없어 링크가 없습니다. Trivy DB 신선도는 같은 페이지의 **데이터 피드** 상자에 표시됩니다([취약점 데이터](vulnerability-data.md) 참고).
- **상태** — `ok`(녹색), `degraded`(노랑), `down`(빨강). UI 라벨은 로케일에 따라 다르나(EN 로케일은 "OK / Degraded / Down" 표시) API 계약은 위 소문자 enum을 발신합니다.
- **상세**: 오류 메시지 또는 상태 요약입니다. 읽지 못한 항목은 값 없이 `degraded`로 표시하며, 0이나 정상으로 보이지 않습니다.

모든 프로브는 페이지(또는 API)가 요청하는 시점에 동기로 실행됩니다. 따라서 행마다 "마지막 점검" 시각이 따로 있는 것이 아니라 페이지 헤더에 **마지막 갱신** 타임스탬프 하나가 표시되며, 페이지의 모든 카드는 같은 프로브 실행 결과를 반영합니다. 여러 관리자가 동시에 요청하면 한 번의 실행 결과를 함께 받습니다.

모든 프로브에는 시간 제한이 있습니다. PostgreSQL이나 Redis가 연결만 받고 응답하지 않아도 약 20초 안에 그 상태를 표시합니다. 다만 프로브보다 앞선 단계에는 이 제한이 없습니다. 포털은 먼저 PostgreSQL에서 사용자 계정을 조회하므로, PostgreSQL이 응답하지 않는 동안에는 페이지가 그 단계에서 계속 기다릴 수 있습니다. 이때는 호스트에서 PostgreSQL을 확인하십시오.

대시보드는 React Query 폴링으로 자동 갱신됩니다(기본 30초; 사용자는 페이지 헤더에서 폴링을 일시 정지 가능). WebSocket 스트림이 아닙니다 — 벽 디스플레이를 원하는 운영자는 탭을 열어 두면 폴링 갱신에 의존할 수 있습니다.

### Health 프로브

각 행은 `services/admin_health_service.py`의 실제 프로브에 매핑됩니다.

| 컴포넌트 | 프로브 |
|---|---|
| `postgres` | 애플리케이션의 풀이 아니라 이 확인을 위해 새로 연 연결로 `SELECT 1`을 실행합니다. 실패하거나 5초 안에 응답하지 않으면 `down`입니다. |
| `redis` | 동기 redis 클라이언트로 보내는 `PING`. |
| `celery` | 2초 안에 응답한 워커가 어떤 큐(`scan`, `default`, `security_check`)를 처리하는지 확인합니다. 응답한 워커 가운데 처리하는 워커가 없는 큐가 있거나 어떤 워커도 응답하지 않으면 `degraded`입니다. 바쁜 워커는 제때 응답하지 못할 수 있어 무응답만으로는 `down`으로 보지 않습니다. 응답한 워커가 없고 다른 근거가 함께 있으면 `down`입니다. 이 큐에 메시지가 대기하고 있거나, beat가 15분 넘게 작업을 보내고 있는데 최근 15분 동안 시작된 작업이 없는 경우입니다. 엔진 워커는 제어 명령에 응답하지 않으므로 묻지 않습니다. 스캔 워커를 0개까지 줄이는 설정이라면 스캔이 없는 동안 `scan`이 처리하는 워커가 없는 큐로 표시됩니다. |
| `disk` | 작업 공간, Trivy 데이터베이스 볼륨, 컨테이너의 루트 파일 시스템, Redis 메모리(`maxmemory`를 설정한 경우)를 warn / critical 임계와 비교해 가장 나쁜 것을 표시합니다. |
| `active_scans` | 현재 `queued` 또는 `running` 상태인 스캔 수. 정보성입니다. 50개부터 `degraded`, 200개부터 `down`입니다(`HEALTH_ACTIVE_SCANS_WARN`, `HEALTH_ACTIVE_SCANS_CRIT`). 이만큼 쌓였다면 대개 멈춘 스캔이 있는 것입니다. |
| `last_24h_errors` | 최근 24시간 안에 실패한 스캔 수. 종료 시각을 기준으로 세고, 큐에 넣지 못해 실패한 스캔은 생성 시각을 기준으로 셉니다. 정보성입니다. 이름은 과거 명칭이라 세는 대상과 맞지 않습니다. |
| `vulnerability_rematch` | 소스 스캔과 업로드한 SBOM의 현재 결과를 [자동 재매칭](./vulnerability-data.md#re-detection)이 제때 처리하는지 보여 줍니다. 차례를 너무 오래 기다리는 스캔이 있으면 `degraded`입니다. 새 취약점 데이터베이스가 도착한 지 72시간이 지나도 그 데이터베이스와 비교하지 못했거나, 마지막 비교가 데이터베이스보다 오래됐고 96시간(`TRIVY_DB_BOOTSTRAP_ON_START=false`이면 72시간에 `TRIVY_DB_REFRESH_HOURS`를 더한 시간)도 지난 경우입니다. 데이터베이스가 도착한 시각을 알 수 없으면 마지막 비교 뒤 지난 시간으로만 판단합니다. 시도했지만 결과가 없는 스캔은 "재매칭하지 못함"으로 따로 보이며, 두 개 이상이면서 전체의 절반 이상일 때만 `degraded`가 됩니다. `VULN_REMATCH_INTERVAL_HOURS`가 48보다 크면 72시간 대신 그 값에 24를 더한 시간을 씁니다. [대처 방법](#cve-re-matching)을 참고하십시오. |
| `beat` | 스케줄러가 마지막으로 작업을 보낸 시각입니다. [예약 작업](./scheduled-tasks.md) 화면 위쪽과 같은 기준으로 판단합니다. 15분 동안 보낸 것이 없거나, 시작한 뒤 가장 짧은 주기가 지나도록 보낸 것이 없으면 `down`입니다. 방금 시작한 beat는 `ok`이고, 기록이 아예 없으면(새 설치, Redis를 비운 뒤) `down`이 아니라 `degraded`입니다. |
| `gate_verdict_repost` | [게이트 판정 재게시](../reference/gate-verdicts-api.md#reevaluation) beat가 마지막으로 실행을 마친 뒤 지난 분 수로, Redis에서 읽습니다. 마지막 실행이 15분 이상 지났거나 최근 하루 동안 실행 기록이 없으면 `degraded`입니다. 그동안 제한 시간을 넘기거나 실패한 커밋 상태는 다시 게시되지 않습니다. `GATE_VERDICTS_ENABLED`가 켜져 있을 때만 보입니다. |
| `backup` | 마지막으로 끝난 **자동** 백업을 감사 로그에서 확인합니다. 직접 실행한 백업은 세지 않습니다. 최근 예약 실행이 6시간 지나도록 완료되지 않았거나, 마지막 성공 뒤에 실패가 있거나, 기록이 없으면 `degraded`입니다. 새 설치의 첫 백업 시각 전과, 복원(앱 또는 `scripts/restore.sh`) 뒤 다음 백업 시각 전에는 알리지 않습니다. 앱에서 데이터베이스를 바꾼 다음 파일을 풀다가 실패한 복원도 복원으로 봅니다. |
| `audit_export` | 설정된 목적지에 대한 [감사 로그 내보내기](./audit-log.md)의 위치를 봅니다. 보낼 행이 있거나 작업이 실행되지 않아 15분 동안 전달하지 못했거나, 보낼 행이 있는데 위치가 그대로면 `degraded`입니다. 목적지가 거절하는 경우와 작업이 실행되지 않는 경우는 이 행에서 똑같이 보이므로 [예약 작업](./scheduled-tasks.md)에서 실행 기록과 오류를 확인하십시오. 목적지 주소는 표시하지 않습니다. |
| `migrations` | 데이터베이스 리비전이 이 릴리스가 요구하는 리비전과 같은지 확인합니다. 다르면 `down`입니다. 데이터베이스가 뒤처졌으면 `alembic upgrade head`를 실행합니다. 이미지를 이전 버전으로 되돌린 뒤처럼 이 릴리스가 모르는 리비전이면, 데이터베이스를 업그레이드한 릴리스를 실행하거나 업그레이드 전에 받은 백업을 복원합니다. 다운그레이드는 없습니다. |
| `queues` | `scan`, `default`, `security_check` 큐에서 대기하는 메시지 수를 `QUEUE_BACKLOG_ALERT_*_THRESHOLD` 값과 비교합니다. 한 번 읽은 값으로 판단하므로 줄어드는 중인 긴 큐도 표시됩니다. |
| `engine` | 엔진 워커에는 물어볼 수 없으므로 엔진 큐에서 대기하는 스캔을 봅니다. 대기하는 스캔 수가 스캔 임계값에 이르거나, 어떤 스캔이 스캔 제한 시간보다 오래 기다렸는데 그동안 시작된 엔진 스캔이 없으면 `degraded`입니다. beat가 5분마다 엔진 워커에 정리 메시지를 보내므로, 그만큼 오래 큐가 처리되지 않아도 `degraded`입니다. 다른 스캔 뒤에서 오래 기다리는 것만으로는 표시하지 않습니다. |
| `worker_build` | 기존 방식 소스 스캔의 빌드 도구와 Go 도달 가능성 분석을 실행하는 [`worker-build`](./scan-engine.md#build-worker)에 `worker-scan`이 연결되는지 보여 줍니다. `worker-scan`이 1분마다 확인하고, 이 행은 응답한 개수를 보여 줍니다. 하나도 응답하지 않으면 `SCAN_ENGINE=inprocess`에서는 소스 스캔이 실패하므로 `down`, BomLens 엔진에서는 `degraded`입니다. 5분 동안 보고한 `worker-scan`이 없을 때도 `degraded`입니다. |

포털은 `backend`, `frontend`, `traefik`을 따로 확인하지 않습니다. 대시보드가 화면에 나오면 동작 중인 것입니다. 워커는 컨테이너별이 아니라 처리하는 큐로 판단합니다. `worker-build`는 처리하는 큐가 없으므로 `worker-scan`이 보고한 내용을 표시합니다.

### CVE 재매칭 행 {#cve-re-matching}

- **밀린 스캔이 계속 남아 있을 때**: beat와 작업자가 실행 중인지 확인하십시오. 실행 중이면 처리할 수 있는 수(기본값으로 72시간에 약 600개)보다 스캔이 많은 것입니다. `VULN_REMATCH_BATCH_SIZE`를 올리고 작업자 컨테이너를 다시 만드십시오.
- **저장된 SBOM이 없는 스캔**의 수도 함께 보입니다. 압축 파일은 프로젝트마다 가장 최근 스캔의 것과, 0.31.1부터는 (다른 스캔이라면) 가장 최근 기본 브랜치 스캔의 것까지만 보관하므로 일부가 없는 것은 정상입니다. 둘을 합쳐 `SCAN_SOURCE_PROJECT_QUOTA_BYTES`(기본값 1 GiB)에 이르면 두 번째 것은 지웁니다. 재매칭할 수 있는 스캔이 하나도 남지 않았고 저장되어 있어야 할 SBOM이 없으면 `degraded`입니다. 작업 공간 볼륨이 마운트되어 있는지, 데이터베이스와 함께 복원했는지 확인하십시오. `SCAN_SOURCE_RETENTION=none`이면 이 판단에서 소스 스캔을 제외합니다.
- **컨테이너 스캔**은 재매칭하지 않으며 세지도 않습니다.
- **업로드 원본이 없어졌을 때**: 어떤 브랜치의 최신 SBOM 업로드에 저장된 파일이 없는 경우입니다. 업로드 원본은 스캔을 삭제할 때까지 보관하므로 작업 공간 볼륨을 확인하거나 SBOM을 다시 업로드하십시오. 그 스캔의 다음 재매칭 차례에 발견됩니다.
- beat가 멈춘 것은 이 행이 아니라 `beat` 행에 나타납니다.

### endoflife.date 스냅샷 행 {#eol-panel}

<!-- docs-uat: id=eol-health-api kind=api auth=admin url=/v1/admin/eol/health expect=status:200 tier=nightly -->
**데이터 피드** 상자의 Trivy DB·KEV 피드 행 아래에 있는 **endoflife.date 스냅샷** 행은 컴포넌트 탭
[EOL 배지](../user-guide/components-and-licenses.md#end-of-life-flagging)의
데이터셋 상태를 보여줍니다.

- **스냅샷 날짜** — 유효 데이터셋의 생성일(릴리스에 포함된 스냅샷과,
  `EOL_REFRESH_ENABLED=true` 인 경우 마지막으로 수집한 스냅샷 중 더 최신).
  180일이 지나면 주황색 **오래됨** 배지로 격상됩니다 — 릴리스를
  업그레이드하거나 `python3 scripts/refresh_eol_snapshot.py`로 스냅샷을
  다시 만드십시오.
- **지원 종료 컴포넌트** — 지원 종료를 지난 카탈로그 컴포넌트 버전의 실시간
  개수.
- **최근 기록 / 해제** — 주간 beat의 재기록 패스가 마지막 실행에서 한 일.
  재기록은 실시간 수집이 꺼져 있어도 실행됩니다 — 순수 로컬 패스로, 더 새
  벤더 스냅샷을 기존 행에 반영하고 목록에서 빠진 제품의 기록을 지웁니다.
- **다음 실행** — 라이브 Celery beat 스케줄에서 유도(기본 일요일 02:15 UTC).

피드 이름 아래 줄에는 데이터셋 출처(저장소 포함/피드 수집), 제품 수, 실시간 갱신 여부가 표시됩니다.
실시간 갱신은 **기본 꺼짐**입니다 — [환경변수](../reference/env-variables.md)의
`EOL_REFRESH_ENABLED`를 참고하십시오.

### 결과 기록으로 옮긴 취약점 판정 {#sca-verdict-cutover-panel}

<!-- docs-uat: id=health-sca-verdict-cutover-api kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
이 패널의 화면 이름은 "결과 층으로 옮긴 취약점 판정"이고, 이 문서는 같은 것을 결과 기록이라고 부릅니다([결과 기록이란](../user-guide/triage.md#finding-layer)).
**/admin/health**의 익명화 대기 목록 아래에는 프로젝트마다 `sca`·`container` 검사의
취약점 판정이 어디에 있는지 나옵니다([취약점 판정 옮기기](../installation/upgrade.md#sca-verdict-cutover-removal)).
`GET /v1/admin/sca-verdict-cutover`를 읽고 1분마다 다시 읽습니다.
0.31.0부터는 모든 프로젝트와 검사가 결과 기록에서 판정을 읽으므로 건수는 모두 옮긴
것으로 나옵니다. 0.30.x의 전환 beat가 없어졌으므로 이 패널에서 켜거나 시작할 것은
없습니다.

- **결과 기록으로 옮긴 취약점 판정**: 프로젝트·검사의 상태마다 건수 행이 하나씩
  있습니다(`cut_over`는 **옮김**, 나머지는 옮기지 못한 이유). `bomlens_portal_sca_verdict_pairs`
  지표와 전환 스크립트 `--check`와 같은 수입니다. 부제에 남은 수가 나옵니다.
  마지막 행 **그중 마감함**은 옮긴 것 가운데
  [마감한](../installation/upgrade.md#sca-verdict-finalize) 수입니다.
  `SECURITY_FINDING_STATES_ENABLED`가 꺼져 있으면 상자 아래에 그 안내가 나옵니다.
- **기본 브랜치 설정이 필요한 프로젝트**: 기본 브랜치 스캔이 없거나 기본 브랜치 스캔이
  오래된(`stale_baseline_scan`) 프로젝트와 검사입니다. 행을 누르면 그 프로젝트의
  **설정**이 열립니다. 스캔에 쓰는 브랜치를 기본 브랜치로 설정하거나 다시 스캔하세요.
  프로젝트의 **개요**에도 같은 안내가 나옵니다. 업로드한 압축 파일로만 스캔한
  프로젝트는 여기에 나오지 않습니다.
- **매일 정합 점검**: 마지막 점검 시각, 결함 종류마다 건수 행(정상 설치에서는 모두 0),
  결함이 있는 프로젝트가 나옵니다. 최근 사흘 동안 점검이 돌지 않았으면 그렇게
  알려 줍니다.

정적 데모에는 이 패널이 없습니다.

## 데이터베이스 진단 {#database}

<!-- docs-uat: id=database-diagnostics-api kind=api auth=admin url=/v1/admin/database expect=status:200 tier=nightly -->
**/admin/health/database**는 데이터베이스가 지금 하고 있는 일을 보여 줍니다. 포털이 느리거나 멈춘 것처럼 보일 때 데이터베이스가 원인인지 가릴 수 있습니다. PostgreSQL 카드의 **데이터베이스 진단** 링크로 엽니다. 읽기만 하며, 이 화면에서는 세션을 끝내거나 데이터를 바꿀 수 없습니다. 범위는 포털이 쓰는 데이터베이스이고, 데모에는 없는 화면입니다.

화면은 열 때 한 번 읽고, **새로 고침**을 누를 때 다시 읽습니다. 표마다 몇 초의 제한 시간을 두고 따로 읽으며, 화면 전체에는 약 10초의 제한 시간이 있습니다. 시간 안에 읽지 못한 표는 그렇다고 표시하고 나머지는 그대로 보여 줍니다. 포털에 남은 데이터베이스 연결이 없으면 그 시간까지만 기다린 뒤 모든 표를 읽지 못했다고 표시합니다. 로그인 확인은 그 전에 데이터베이스를 읽으며 이 제한 시간에 들어가지 않습니다. 복원이나 마이그레이션이 `users` 테이블을 잠그고 있으면 잠금이 풀릴 때까지 화면이 열리지 않습니다.

쿼리 본문, 접속 주소, 애플리케이션 이름, 계정 이름, 다른 데이터베이스의 이름은 표시하지 않습니다.

### 표를 읽는 방법

| 표 | 보여 주는 것 | 비어 있다면 |
|---|---|---|
| **연결** | 문장을 실행 중인 세션, 대기 중인 세션, 트랜잭션을 연 채 대기하는 세션, 이 데이터베이스와 다른 데이터베이스의 전체 세션, 서버의 `max_connections`, 권한 있는 계정용 예약 수 | 해당 없음 |
| **오래 열린 트랜잭션** | 30초 넘게 열려 있는 트랜잭션을 오래된 순으로 보여 줍니다. 프로세스 ID, 상태, 트랜잭션과 현재 문장의 경과 시간, 대기 종류, 포털 계정인지 여부 | 그만큼 오래 열린 것이 없습니다. |
| **잠금 대기** | 기다리는 프로세스, 막고 있는 프로세스, 테이블, 잠금 종류, 기다린 시간. 행을 기다리는 경우는 `transactionid` 잠금으로 나옵니다. 막고 있는 쪽이 **준비된 트랜잭션**(프로세스 0)이면 프로세스가 없으므로 `COMMIT PREPARED`나 `ROLLBACK PREPARED`로 끝냅니다. | 기다리는 세션이 없습니다. |
| **큰 테이블** | 전체 크기가 큰 20개의 색인 크기, 추정 행 수, 죽은 행 수, 마지막 자동 정리와 통계 갱신 시각. 마이그레이션처럼 배타 잠금이 걸린 테이블이 있으면 잠금이 풀릴 때까지 이 목록을 읽지 못합니다. | 새 데이터베이스입니다. |

### 오래 열려 있는 트랜잭션 {#database-long-transaction}

:::warning 백업, 복원, 마이그레이션은 오래 열려 있는 것이 정상입니다
백업(`pg_dump`), 복원(`psql`), 업그레이드의 마이그레이션은 실행되는 동안 트랜잭션 하나를 계속 열어 둡니다. 데이터베이스가 크면 수십 분이 걸리기도 합니다. 끊지 마세요. 백업을 끊으면 그 백업이 남지 않고, 복원이나 마이그레이션을 끊으면 작업이 끝나지 않은 채 남습니다.
:::

트랜잭션이 열려 있는 동안에는 잠금이 유지되고 자동 정리가 죽은 행을 지우지 못합니다. 끊기 전에 다음 순서로 확인합니다.

1. 백업, 복원, 업그레이드가 실행 중인지 확인합니다. **/admin/backup**을 보고, 업그레이드를 맡은 사람에게 묻습니다. 자동 백업은 밤에 시작합니다.
2. **잠금 대기** 표에서 막히는 세션이 있는지 확인합니다. 기다리는 세션이 없으면 대개 그대로 두고 나중에 다시 보면 됩니다.
3. 무슨 세션인지 확인합니다. 데이터베이스 서버에서 프로세스 ID로 조회합니다. `application_name`이 백업이면 `pg_dump`, 복원이나 사람이 직접 연 세션이면 `psql`입니다. 마이그레이션은 이름을 따로 남기지 않으므로, 업그레이드가 진행 중인지 확인합니다.

<!-- docs-uat: id=database-find-session kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
SELECT pid, usename, application_name, state, query FROM pg_stat_activity WHERE pid = 12345;
```

결과에는 쿼리 본문이 들어 있으므로 주의해서 다룹니다.

4. 위의 어느 것도 아니고 작업이 취소되어도 괜찮을 때에만 끊습니다. `pg_cancel_backend`는 실행 중인 문장만 멈추므로 먼저 씁니다. 트랜잭션을 연 채 대기하는 세션은 멈출 문장이 없어 `pg_terminate_backend`가 필요합니다. 이 함수는 세션을 닫고 트랜잭션을 취소합니다.

<!-- docs-uat: id=database-end-session kind=sql ctx=postgres tier=nightly waiver=ends-a-live-session -->
```sql
SELECT pg_cancel_backend(12345);
SELECT pg_terminate_backend(12345);
```

위의 어느 것도 아닌데 포털의 트랜잭션이 오래 열려 있으면 대개 요청이나 작업이 멈춘 것입니다. 같은 시간대의 백엔드와 작업자 로그를 확인합니다.

### 연결이 모자랄 때

**이 데이터베이스의 전체 세션**과 **다른 데이터베이스의 전체 세션**의 합을 서버 한도에서 예약 수를 뺀 값과 비교합니다. 가까우면 새 요청이 실패하거나 기다리게 됩니다. 연결 풀 크기(`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_SYNC_POOL_SIZE`, `DB_SYNC_MAX_OVERFLOW`)를 줄이거나 `max_connections`를 늘립니다. 계산식은 [PostgreSQL 튜닝](./postgres-tuning.md)에 있습니다. 포털이 다른 계정의 세션을 볼 수 없는 설치에서는 이 두 수에 그 계정의 병렬 질의 작업자가 포함될 수 있습니다. 병렬 작업자는 연결 한도를 차지하지 않으므로 실제 사용량은 더 적을 수 있습니다. 트랜잭션을 연 채 대기하는 세션이 많은 것은 다른 문제이므로 위 절을 참고합니다.

### 죽은 행이 많은 테이블

갱신하거나 삭제한 행은 자동 정리가 지울 때까지 테이블에 남습니다. 죽은 행 수가 추정 행 수에 비해 많고 **마지막 자동 정리**가 오래됐다면 살펴봅니다. 먼저 정리를 막는 오래 열린 트랜잭션이 있는지 확인합니다. 그다음 직접 정리할 수 있습니다.

<!-- docs-uat: id=database-vacuum kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
VACUUM (ANALYZE) scan_components;
```

### 포털이 볼 수 없는 것 {#database-visibility}

포털을 권한이 좁은 별도 계정(`DATABASE_URL_APP`)으로 실행하는 설치에서는 다른 계정 세션의 상태와 시간을 볼 수 없습니다. 이때 화면은 0 대신 **볼 수 없음**이나 **이상**으로 표시합니다. 다른 계정의 병렬 질의 작업자와 세션을 구분할 수도 없으므로, 세션 수와 시간을 볼 수 없는 트랜잭션 수에 병렬 작업자가 포함될 수 있습니다. 잠금 대기와 테이블 크기는 어느 계정에서나 모두 보입니다.

계정 이름은 따로 정하지 않았다면 `trustedoss_app`입니다(compose는 `POSTGRES_APP_USER`, Helm은 `postgres.auth.appUsername`, 외부 데이터베이스는 `DATABASE_URL_APP`의 사용자). 로그인할 수 있는 계정마다 무엇을 읽을 수 있는지는 다음 쿼리로 확인합니다.

<!-- docs-uat: id=database-visibility-check kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
SELECT rolname, pg_has_role(rolname, 'pg_read_all_stats', 'USAGE') AS reads_all_stats FROM pg_roles WHERE rolcanlogin ORDER BY rolname;
```

포털 계정이 볼 수 있게 하려면 PostgreSQL 기본 역할인 `pg_read_all_stats`를 부여합니다. 아래 명령의 `trustedoss_app`은 실제 계정 이름으로, `trustedoss` 사용자와 데이터베이스는 바꿨다면 바꾼 이름으로 넣습니다.

compose 설치에서는 다음과 같이 합니다.

<!-- docs-uat: id=database-grant-stats kind=shell ctx=host tier=nightly waiver=needs-a-role-separated-install -->
```bash
docker-compose -f docker-compose.yml exec postgres psql -U trustedoss -d trustedoss \
  -c "GRANT pg_read_all_stats TO trustedoss_app;"
```

Helm으로 설치하고 함께 배포되는 PostgreSQL을 쓰는 경우입니다(이름은 `kubectl get statefulset`으로 확인합니다).

<!-- docs-uat: id=database-grant-stats-helm kind=shell ctx=host tier=nightly waiver=needs-a-kubernetes-cluster -->
```bash
kubectl exec -n <namespace> statefulset/<postgres-statefulset> -- \
  psql -U trustedoss -d trustedoss -c "GRANT pg_read_all_stats TO trustedoss_app;"
```

외부 데이터베이스라면 슈퍼유저나 `pg_read_all_stats`를 관리 옵션(admin option)과 함께 가진 계정(관리형 서비스의 관리자 계정은 대개 가지고 있습니다)으로 접속해 실행합니다.

<!-- docs-uat: id=database-grant-stats-external kind=sql ctx=postgres tier=nightly waiver=needs-an-external-database -->
```sql
GRANT pg_read_all_stats TO trustedoss_app;
```

:::caution 부여하면 허용되는 것
이 계정은 통계 뷰를 모두 읽을 수 있게 되며, 같은 PostgreSQL 서버의 모든 세션(다른 데이터베이스 포함)의 쿼리 본문도 읽을 수 있습니다. 이 화면은 쿼리 본문을 표시하지 않지만, 계정 비밀번호를 얻은 사람은 읽을 수 있습니다. 서버를 다른 서비스와 함께 쓰고 있어 이를 허용할 수 없다면 부여하지 않습니다.
:::

되돌리려면 같은 명령에 `REVOKE pg_read_all_stats FROM trustedoss_app;`를 넣어 실행합니다.

`track_activities`가 꺼진 서버는 어느 계정에서도 세션 상태와 트랜잭션이 열린 시간을 기록하지 않습니다. 화면이 그렇다고 알려 주며, 권한을 부여해도 달라지지 않습니다.

## 진단 자료 {#diagnostics}

**/admin/health**의 **진단 자료 내려받기**는 설치의 상태를 JSON 파일 하나로 만듭니다. 문제를 함께 찾는 사람에게 건네는 용도입니다. Super Admin만 만들 수 있고, 만들기 전에 들어가는 내용을 창에서 알려 줍니다.

| 들어가는 내용 | 들어가지 않는 내용 |
|---|---|
| 제품, 데이터베이스 스키마, PostgreSQL, Redis, Python의 버전 | 비밀번호, 토큰, 키, 주소, 호스트 이름, 경로 |
| 컴포넌트별 상태와 상태 코드 | 컴포넌트 옆에 나오는 설명과 그 밖의 모든 오류 메시지 |
| 취약점 데이터베이스가 갱신된 시각, 큐 길이, 응답한 워커 수, 디스크 사용량 | 워커 이름, 볼륨 경로, 취약점 데이터베이스를 받는 주소 |
| 예약 작업별 상태, 마지막 실행 시각과 결과, 정해진 목록에 있는 건너뛴 이유 | 작업이 프로젝트에 대해 남긴 내용과 오류 메시지 |
| 대기, 실행, 완료된 스캔 수와 중간에 그친 스캔 단계 수 | 사람, 팀, 프로젝트, 저장소, 컴포넌트의 이름과 이메일 주소 |
| backend 컨테이너가 읽은 주요 설정. 선택, 숫자, 켜고 끄는 설정은 값도 표시 | 주소, 이름, 비밀값의 내용. 설정했는지만 표시 |
| 주요 테이블의 크기(자릿수만) | 정확한 행 수 |

파일에는 모든 설정이 아니라 포털이 정한 목록에 있는 설정만 들어갑니다. 파일에 이름이 없는 설정도 값이 있을 수 있습니다. `NPM_CONFIG_USERCONFIG`처럼 워커에만 전달하는 설정도 마찬가지입니다. 이런 설정은 `.env`나 차트의 values에서 확인하세요.

값을 표시하는 설정에는 상태도 함께 적힙니다.

| 상태 | 뜻 |
|---|---|
| `default` | 적용된 값이 코드의 기본값과 같음 |
| `set` | 기본값과 다른 값이 적용됨. `.env`를 고치지 않았더라도 `docker-compose.yml`이나 Helm 차트가 넣은 값이면 `set` |
| `overridden` | 올바른 값이지만 다른 설정 때문에 적용되지 않음. 대신 실제로 적용되는 값을 표시하며, 켜고 끄는 설정은 `false`, 쓰이는 값이 없는 설정은 빈 값 |
| `invalid`, `out_of_range` | 포털이 쓸 수 없는 값이거나 파일에 표시하는 범위를 벗어난 값. 입력한 값은 표시하지 않음 |
| `not_shown` | 한도를 두 개 적은 경우처럼 파일에 풀어 쓰지 않는 형식의 요청 한도 |

다음 설정은 다른 설정과 함께일 때만 쓰입니다. 조건이 맞지 않으면 아무도 바꾸지 않은 기본값이라도 `overridden`으로 나옵니다. 그래서 어느 파일에나 몇 개는 있는 것이 정상입니다.

| 설정 | 함께 필요한 설정 |
|---|---|
| `COMMIT_STATUS_PENDING_ENABLED`, `COMMIT_STATUS_FORGERY_CHECK_ENABLED` | `GATE_VERDICTS_ENABLED` |
| `DEPLOYMENT_RECORDS_ENABLED` | `SERVICES_ENABLED` |
| `EOL_REFRESH_ENABLED` | `EOL_ENABLED` |
| `MALICIOUS_REFRESH_ENABLED` | `MALICIOUS_ENABLED` |
| `LOGIN_THROTTLE_FAILURES` | `LOGIN_THROTTLE_ENABLED` |
| `QUEUE_BACKLOG_ALERT_ENABLED`, `SCAN_QUEUE_SLOT_COUNT` | `QUEUE_BACKLOG_METRICS_ENABLED` |
| `REACHABILITY_ENABLED` | `SCAN_SOURCE_RETENTION=latest` |
| `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED` | `SCAN_SCOPE_FILTER_ENABLED` |
| `SCAN_SCOPE_FILTER_MAVEN_ENABLED`, `SCAN_SCOPE_FILTER_NODE_ENABLED` | `SCAN_SCOPE_FILTER_ENABLED`와 `SCAN_ENGINE=inprocess` |
| `SCAN_EXECUTOR`, `SCANOSS_ENABLED` | `SCAN_ENGINE=inprocess` |
| `SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT` | `SCAN_ENGINE=bomlens` |

`SCAN_SOFT_TIME_LIMIT_SECONDS` 때문에 `SCAN_HARD_TIME_LIMIT_SECONDS`가 늘어난 경우에도 `overridden`이며, 이때는 늘어난 숫자를 표시합니다. `RATELIMIT_DISABLED`를 켜면 요청 한도가 모두 `overridden`으로 나옵니다.

주소, 이름, 비밀값은 `configured`만 나옵니다. 변수에 값이 있는지를 뜻하며 `docker-compose.yml`이 넣은 값도 포함합니다. 백분율은 소수점 한 자리로 반올림합니다. 포털이 정한 목록에 없는 값은 `other`로 나옵니다. 테이블 크기는 PostgreSQL이 통계를 모으기 전에는 `unknown`이며, 작거나 새로 만든 설치에서 흔합니다.

**건네기 전에 파일을 열어 내용을 확인하고, 믿을 수 있는 사람에게만 건네세요.** 파일에는 보안 설정의 상태와 정확한 버전이 들어 있습니다. 파일은 그대로 읽을 수 있는 JSON입니다. 짧은 값은 그대로 나오므로, 숫자로만 된 비밀값을 숫자 설정에 잘못 넣었고 그 값이 설정의 범위 안에 있으면 파일에 보일 수 있습니다.

제한 시간 안에 읽지 못한 항목이 있어도 파일은 만들어집니다. `incomplete_sections`에 그 항목의 이름이 있고, 항목에는 `timeout`, `busy`, `error` 중 하나가 적힙니다. PostgreSQL과 Redis 컴포넌트에는 `refused`와 `auth_failed`, 그리고 호스트 이름을 찾지 못했다는 뜻의 `unresolved`도 쓰입니다. Docker Compose에서 `unresolved`는 대개 그 컨테이너가 실행 중이 아니라는 뜻입니다. 취약점 데이터베이스의 `metadata.json`이 손상되면 `error`가 적히고, 받은 적이 없으면 `freshness`가 `unknown`입니다. 화면도 내려받은 뒤 해당 항목을 알려 줍니다. 서버 프로세스 하나는 파일을 한 번에 하나만 만들며, 그 사이의 두 번째 요청에는 `Retry-After`와 함께 `429`로 응답합니다.

화면에서 파일을 만들면 보내기 전에 감사 로그에 `diagnostics.exported` 행을 남깁니다. 이 행을 쓰지 못하면 파일을 보내지 않습니다. 이 행은 파일을 내보냈다는 기록이며, 상대가 받았는지는 알 수 없습니다. `503`으로 응답한 경우에도 이 행이 남을 수 있습니다.

### 서버에서 만들기 {#diagnostics-command}

PostgreSQL이 멈추면 로그인 확인과 감사 기록을 할 수 없어 화면에서는 파일을 받을 수 없습니다. 이때는 서버에서 같은 파일을 만듭니다. PostgreSQL이나 Redis가 멈춰 있어도 동작합니다.

<!-- docs-uat: id=diagnostics-command kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose: docker-compose.yml이 있는 디렉터리에서 실행
docker-compose -f docker-compose.yml exec -T backend python -m scripts.diagnostics > diagnostics.json
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.diagnostics > diagnostics.json
```

backend 컨테이너가 계속 종료되면 이 명령만 실행할 컨테이너를 띄웁니다. `docker-compose -f docker-compose.yml run --rm --no-deps -T --entrypoint python backend -m scripts.diagnostics > diagnostics.json`

이 명령은 감사 로그에 행을 남기지 않습니다. 실행하는 사람이 이미 서버에 접근할 수 있기 때문입니다. 읽지 못한 항목은 파일과 별도로 터미널에 표시합니다.

### 로그도 필요한 경우

파일에는 실패했다는 사실과 실패의 종류만 있고 메시지는 없습니다. 스캔이 실패하거나, 작업이 `failed`로 끝나거나, 컴포넌트가 `error`로 나오면 해당 컨테이너의 로그도 확인하세요([로그](./logs.md) 참고). 로그에는 이름, 경로, 주소가 들어 있으므로 건네기 전에 따로 확인해야 합니다.

## 디스크 대시보드 {#disk}

<!-- docs-uat: id=disk-api kind=api auth=admin url=/v1/admin/disk expect=status:200 tier=nightly -->
**/admin/disk**는 포털이 확인하는 파일시스템마다 카드 하나를 렌더합니다. 이 릴리스의 카드는 **workspace**, **trivy_db**, **root_fs**(backend 컨테이너의 루트 파일시스템), **postgres**, **redis** 입니다(API가 `items: AdminDiskItem[]`으로 반환하고 페이지가 항목당 카드 하나를 렌더). 이전 **dt_volume** 카드는 Dependency-Track 폐기와 함께 제거되었습니다.

각 카드는 warn 임계와 critical 임계가 있습니다.

| 임계 | 기본 | 효과 |
|---|---|---|
| **Warn** | 80% | 노란 카드. 15분 동안 이어지면 [슈퍼 관리자에게 알립니다](./alerting.md#operator-alerts). |
| **Critical** | 90% | 빨간 카드. 이 수준이 15분 동안 이어지면 주의를 이미 알렸더라도 알립니다([알림 트리거](#알림-트리거)). |

`.env`에서 변경(compose 파일이 두 값을 전달합니다):

<!-- docs-uat: id=disk-threshold-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
DISK_THRESHOLD_WARNING_PCT=80
DISK_THRESHOLD_CRITICAL_PCT=90
```

별개로 **스캔 디스크 가드**는 단일 `DISK_HARD_LIMIT_PCT`(기본 `95`)를 사용해 작업 공간 볼륨이 그 값을 넘으면 **신규 스캔을 차단**합니다. 둘을 나눈 것은 의도입니다. 대시보드는 더 이르게(80% / 90%) 경고하고, 스캔 가드는 더 늦게(95%) 동작해 볼륨이 완전히 차는 것을 막습니다.

0.31.1부터는 `.env`에 설정합니다. 0.31.0에서는 [override 파일](../reference/env-variables.md#읽기-순서)에서 `backend`, `worker-default`, `worker-scan`에 설정합니다. 그런 다음 컨테이너를 다시 만드십시오. `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`([`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes) 참고). Helm에서는 `env.extraEnv`에 넣습니다.

<!-- docs-uat: id=disk-hard-limit-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
# .env
DISK_HARD_LIMIT_PCT=95
```

허용 범위는 `50`부터 `100`까지입니다. 50 미만이면 대부분 비어 있는 볼륨에서도 모든 스캔을 거부하게 되어 임계값이라기보다 "아무것도 스캔되지 않는" 상태로 보이고, 100은 가드를 사실상 끄는 값입니다. 범위를 벗어난 값은 가까운 경계로 조정하고, 숫자가 아닌 값은 `95.0`으로 되돌립니다. 두 경우 모두 변수 이름을 담은 WARNING 로그를 남기므로 `docker-compose logs backend | grep DISK_HARD_LIMIT_PCT`로 적어 둔 값이 그대로 적용됐는지 확인할 수 있습니다.

### "스캔 차단"의 의미

`DISK_HARD_LIMIT_PCT`를 넘으면 `POST /v1/projects/{id}/scans`가 다음을 반환합니다.

```json
{
  "type": "about:blank",
  "title": "Workspace Disk Full",
  "status": 503,
  "detail": "Workspace is at 96% (hard limit 95%). Free space and try again.",
  "instance": "/v1/projects/01H…/scans"
}
```

진행 중 스캔은 **종료되지 않습니다**; 새 제출만 거부됩니다. 작업 손실을 피하면서 볼륨이 더 늘지 않게 합니다.

## 디스크가 가득 찼을 때 할 일

### 1. 원인 식별

스캔 작업 공간은 `workspace` 볼륨이며 컨테이너의 `/workspace`에 마운트됩니다. 프로덕션 compose(`docker-compose.yml`)가 이 경로를 고정하므로 `.env`의 `WORKSPACE_HOST_PATH`로는 옮겨지지 않습니다. 스캔은 `/workspace/<scan_id>/` 디렉터리에서 작업합니다. 스캔이 끝나면 [로그 내려받기](../user-guide/scans.md#scan-log-download)에 쓰는 `scan.log`만 남기고 비웁니다. 30분마다 도는 정리 작업이, 끝난 스캔의 디렉터리가 `WORKSPACE_ORPHAN_MAX_AGE_SECONDS`(기본값 900초)보다 오래되면 지우고, 스캔이 데이터베이스에 없는 디렉터리는 그 두 배가 지나면 지웁니다. 대기 중이거나 실행 중인 스캔의 디렉터리는 지우지 않습니다. 스캔이 끝났는데 `scan.log` 말고 다른 파일도 있으면 작업자가 갑자기 멈춘 경우이며, 같은 정리 작업이 지웁니다. 계속 남는 것은 최상위 디렉터리 `scan-sources/`(프로젝트마다 가장 최근 스캔의 보관 소스와 SBOM, 0.31.1부터는 가장 최근 기본 브랜치 스캔의 것도), `sbom-ingest/`(업로드한 SBOM), `sbom-signatures/`(서명한 SBOM), `archives/`(업로드한 소스 압축 파일)입니다.

<!-- docs-uat: id=disk-identify-offender kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose -f docker-compose.yml exec backend \
  sh -c 'du -sh /workspace/* | sort -h | tail -20'
```

대개 `scan-sources/`나 `archives/`가 작업 공간의 대부분을 차지합니다.

업로드한 SBOM도 `sbom-ingest/<project_id>/`에 하나당 최대 32 MiB(`SBOM_INGEST_MAX_BYTES`)까지 남습니다. [자동 재매칭](./vulnerability-data.md#re-detection)이 이 파일을 읽으므로 직접 지우지 마십시오. [스캔 보존 정책](../reference/env-variables.md)이 스캔을 지우면 6시간마다 도는 정리 작업이 24시간이 지난 파일을 지우고, 릴리스 라벨이 붙은 스캔은 계속 보존됩니다. 이 디렉터리는 작업 공간에 있으므로 작업 공간 백업도 그만큼 커집니다.

### 2. 공간 확보

`/workspace`의 파일을 기간으로 삭제하지 마십시오. 위의 네 디렉터리는 포털이 아직 쓰는 데이터입니다. `scan-sources/`나 `sbom-ingest/`를 지우면 [자동 재매칭](./vulnerability-data.md#re-detection)이 쓰는 보관 SBOM이 없어져 그 스캔의 재매칭이 멈추고(`no_stored_sbom`) 소스 보기도 잃습니다. `sbom-signatures/`를 지우면 서명한 SBOM을 내려받을 수 없습니다. 대신 큰 부분을 근원에서 줄입니다.

- [스캔 보존](./scan-retention.md) 기간을 줄여 오래된 스캔과 보관 소스를 정리 작업이 지우게 합니다.
- `SCAN_SOURCE_PROJECT_QUOTA_BYTES`(프로젝트별 보관 소스 상한, 기본 1 GiB)를 낮추거나 `SCAN_SOURCE_RETENTION=sbom-only`로 설정해 SBOM만 남깁니다.
- `archives/`는 `SOURCE_ARCHIVE_RETENTION_HOURS`(기본 24)를 낮춥니다.

바꾼 값은 컨테이너를 다시 만들어(`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`) 적용합니다. 그래야 `worker-engine`도 읽습니다.

끝난 스캔의 `/workspace/<scan_id>/` 디렉터리는 정리 작업이 알아서 지웁니다. 공간을 더 빨리 확보하려면 더 이상 실행 중이지 않은 스캔(**/admin/scans**에서 확인)의 디렉터리를 직접 지웁니다. 지운 뒤에는 그 스캔의 로그를 내려받을 수 없습니다.

<!-- docs-uat: id=disk-free-space kind=shell ctx=host tier=nightly waiver=destructive-prune-on-production-compose -->
```bash
docker-compose -f docker-compose.yml exec backend rm -rf /workspace/<scan-id>/
```

### 3. 검증

정리 후 **/admin/disk**가 ~10초 이내에 갱신됩니다. Hard 임계 아래로 내려가면 스캔이 자동으로 다시 수락됩니다 — 서비스 재시작 불필요.

### 4. 장기 대응

- 작업 공간을 더 큰 디스크로 옮깁니다. [작업 공간을 호스트 디렉터리에 두기](#workspace-host-directory)를 참고하세요.
- 로컬 백업이 공간을 많이 차지하면 `scripts/backup.sh`가 만드는 백업은 `BACKUP_RETENTION_DAYS`를 줄이고, 더 필요 없는 수동 백업은 **/admin/backup**에서 삭제합니다. 매일 밤 도는 자동 백업은 7일 고정으로 보관하며 `BACKUP_RETENTION_DAYS`를 읽지 않습니다.
- 백업을 호스트 외부(S3, NFS)로 이동하고 로컬 정리 생략.

### 작업 공간을 호스트 디렉터리에 두기 {#workspace-host-directory}

`workspace` 볼륨이 그 디렉터리를 가리키도록 정의합니다. 서비스에 디렉터리를 바로
마운트하지 마세요(`- /data/bomlens/workspace:/workspace`). compose의 기본 엔진인
BomLens 엔진은 작업 공간을 볼륨 이름으로 마운트하므로, 디렉터리를 바로 마운트하면
스캔이 "the engine image could not be started"로 실패합니다.

1. 디렉터리를 만듭니다. 컨테이너는 uid 1000으로 실행되며 이 디렉터리에 쓸 수 있어야
   합니다. 쓸 수 없으면 SBOM 업로드가 `500`을 반환하고 스캔은 `Permission denied`로
   실패합니다.

   ```bash
   sudo mkdir -p /data/bomlens/workspace
   sudo chown 1000:1000 /data/bomlens/workspace
   ```

2. `docker-compose.yml` 옆의 override 파일에 볼륨을 정의합니다. Docker는 이미 있는
   볼륨을 바꾸지 않으므로 새 이름을 씁니다.

   ```yaml
   # docker-compose.override.yml
   volumes:
     workspace:
       name: bomlens-portal_workspace_host
       driver: local
       driver_opts:
         type: none
         o: bind
         device: /data/bomlens/workspace
   ```

3. 엔진도 같은 볼륨을 마운트하도록 `.env`에 이름을 적습니다.

   ```bash
   SCAN_WORKSPACE_VOLUME=bomlens-portal_workspace_host
   ```

4. 새 디렉터리는 비어 있습니다. 기존 스캔 파일을 유지하려면 2단계와 3단계 전에
   `bash scripts/backup.sh`를 실행하고, 그 백업을 `scripts/restore.sh`로 복원합니다.
   복원 스크립트가 컨테이너도 다시 만듭니다. [백업과 복원](./backup-and-restore.md)을
   참고하세요.

## 알림 트리거

볼륨 사용률이 `DISK_THRESHOLD_WARNING_PCT`나 `DISK_THRESHOLD_CRITICAL_PCT` 이상인 상태, 또는 볼륨을 읽을 수 없거나 볼륨이 응답하지 않는 상태가 15분 동안 이어지면 활성 상태인 모든 슈퍼 관리자에게 알립니다. 디스크 화면의 PostgreSQL과 Redis 행은 대상이 아니고, Kubernetes에서는 루트 파일시스템도 대상이 아닙니다. [포털이 직접 보내는 알림](./alerting.md#operator-alerts)을 참고하세요.

## /admin/scans — 스캔 큐와 워커 모니터링

`/admin/scans` 페이지(슈퍼 관리자 전용)는 조직 전체의 실행 중·대기·성공·실패 스캔을 나열합니다. 운영자는 다음을 수행할 수 있습니다.

- 임의 태스크의 전체 progress 페이로드 + 마지막 로그 프레임 검사.
- 멈춘 스캔 강제 취소(`POST /v1/admin/scans/{scan_id}/cancel`).
- 상태·종류·프로젝트 이름으로 필터링. (워커별 필터는 없습니다 — 스캔은 어느 워커가 집어 갔는지 기록하지 않습니다.)

백엔드: `apps/backend/api/v1/admin/scans.py`. UI: `apps/frontend/src/features/admin/scans/AdminScansPage.tsx`.

## 지표 수집 {#metrics}

기본값은 꺼짐입니다. `METRICS_ENABLED=true`로 두면 `/metrics`에서 Prometheus
텍스트 형식을 제공합니다.

꺼짐은 403이 아니라 404입니다. "권한 없음"이라고 답하는 모니터링 엔드포인트는
물어본 사람에게 이 호스트가 무엇이고 누가 운영하는지를 알려 줍니다. 수집
대상을 두지 않기로 한 배포는 그 기능이 없는 배포처럼 보여야 합니다. 토큰이
틀렸을 때도 같은 이유로 404입니다.

<!-- docs-uat: id=metrics-off-by-default kind=api url=/metrics expect=status:404 tier=nightly -->
공개하는 항목은 고정된 집계 목록입니다.

| 계열 | 레이블 | 세는 것 |
|---|---|---|
| `bomlens_portal_projects_total` | | 보관된 것을 포함한 프로젝트 수 |
| `bomlens_portal_scans_total` | `status` | 상태별 스캔 수. 대기·실행 중이 지켜볼 값입니다 |
| `bomlens_portal_vulnerability_findings_open` | `severity` | 열린 발견 수. CVE가 아니라 프로젝트별로 셉니다 |
| `bomlens_portal_component_approvals_pending` | | 처리를 기다리는 승인 수 |
| `bomlens_portal_users_active` | | 로그인할 수 있는 계정 수 |
| `bomlens_portal_service_accounts_active` | | 아직 인증되는 자동화 주체 수 |
| `bomlens_portal_workspace_disk_used_ratio` | | 작업 공간 볼륨 사용률, 0에서 1 |
| `bomlens_portal_build_info` | `version`, `commit`, `built_at` | 실행 중인 이미지. 값은 항상 1이고 라벨이 정보를 담습니다 |
| `bomlens_portal_build_time_seconds` | | 실행 중인 이미지를 만든 유닉스 시각. 모르면 `0` |
| `bomlens_portal_broker_queue_backlog` | `queue` | Celery 큐마다 브로커에서 읽은 대기 메시지 수. `QUEUE_BACKLOG_METRICS_ENABLED=true`일 때만 나옵니다. `trustedoss.engine` 큐는 세지 않습니다 |
| `bomlens_portal_scan_queue_wait_seconds` | | 아직 큐에 있는 가장 오래된 스캔의 대기 시간(초), 없으면 `0`. `QUEUE_BACKLOG_METRICS_ENABLED=true`일 때만 나옵니다 |
| `bomlens_portal_task_runs_24h` | `task`, `outcome` | 최근 하루 동안의 배경 작업 실행 수. `outcome=running`은 시작한 뒤 종료를 보고하지 않은 실행입니다. 나머지 값은 [실행이 끝난 방식](#task-run-outcomes)에서 설명합니다 |
| `bomlens_portal_task_run_duration_seconds_p50_24h` | `task` | 최근 하루 동안 끝난 실행의 소요 시간 중앙값 |
| `bomlens_portal_task_run_duration_seconds_p95_24h` | `task` | 같은 값의 95 백분위수 |
| `bomlens_portal_vuln_db_last_update_timestamp_seconds` | | 취약점 데이터베이스가 업스트림에서 마지막으로 갱신된 유닉스 시각. 내려받은 적이 없으면 `0` |
| `bomlens_portal_vuln_db_refresh_interval_hours` | | 설정된 갱신 시도 간격(시간) |
| `bomlens_portal_task_runs_last_recorded_timestamp_seconds` | | 가장 최근 작업 이력 행의 유닉스 시각. 테이블이 비어 있으면 `0` |
| `bomlens_portal_scans_finished_24h` | `status` | 최근 하루 동안 `succeeded`, `failed`, `cancelled`로 끝난 스캔 수. 아래 세 계열의 분모 |
| `bomlens_portal_scan_stages_degraded_24h` | `stage`, `reason` | 최근 하루 동안 끝난 스캔 가운데 선택 단계가 열화된 스캔 수. 프로젝트 개요 탭에 나오는 목록과 같습니다. 단계와 사유 조합은 창 안의 스캔이 기록해야 나타납니다 |
| `bomlens_portal_scan_scancode_skipped_24h` | `reason` | 최근 하루 동안 끝난 스캔 가운데 프로젝트 자체 파일의 라이선스 탐지가 실행되지 않은 스캔 수. 관리자가 일부러 끈 경우는 세지 않습니다 |
| `bomlens_portal_scan_license_lookups_skipped_24h` | `reason` | 최근 하루 동안 끝난 스캔이 하지 못한 라이선스 조회 수의 합. 조회 300건을 건너뛴 스캔 하나는 300으로 셉니다 |
| `bomlens_portal_rematch_scans` | `state` | [자동 재매칭](./vulnerability-data.md#re-detection) 상태별 현재 스캔 결과 수: `current`(최신), `overdue`(너무 오래 기다림, 기준은 [`vulnerability_rematch` 점검](#health)과 같음), `failing`(똑같이 늦었지만 마지막 비교 뒤에 시도했고 결과가 없음), `no_sbom`(SBOM이 저장되어 있지 않아 비교할 수 없음), `container`(재매칭하지 않음). `VULN_REMATCH_BATCH_SIZE`가 기본값 50이면 72시간 동안 약 600개를 처리합니다. `overdue`가 계속 남아 있으면 beat가 멈췄거나 스캔이 그보다 많다는 뜻입니다. beat를 확인한 뒤 값을 올리십시오 |
| `bomlens_portal_sca_verdict_pairs` | `state` | 프로젝트와 패키지 게이트(SCA, 컨테이너)의 쌍 수를 취약점 판정이 어디에 있는지로 나눈 값. `cut_over`는 결과 기록으로 옮겨진 쌍이고, 나머지는 아직 스캔 행에 남은 쌍과 그 이유입니다. `pending`은 다음 실행에서 옮겨지고, `unlinked_rows`는 연결 채움을 기다리며, `no_baseline_scan`은 기본 브랜치 스캔이 아직 없으므로 기본 브랜치를 정해야 하고, `stale_baseline_scan`은 기본 브랜치 스캔이 `SECURITY_CHECK_TARGET_RETIRE_DAYS`보다 오래되었고 그 뒤 스캔은 다른 브랜치의 것이므로 기본 브랜치를 확인해야 하며, `upload_only`는 업로드한 소스 압축 파일만 있어 기본 브랜치를 정해도 풀리지 않고, `no_unit_target`은 무엇을 스캔했는지 알 수 있는 기본 브랜치 스캔이 없으며, `units_held`는 모든 이미지나 SBOM 주제의 가장 최근 기본 브랜치 스캔이 결과를 한꺼번에 너무 많이 잃었다는 뜻이고, `states_disabled`는 결과 워크플로가 꺼져 있다는 뜻입니다. `unit_already_judged`는 옮기기 전에 그 쌍의 스캔 하나가 이미 판정 단위로 판정되어, 그 단위에 무엇이 있는지 알 수 없어 옮기지 않은 쌍입니다. 정상적으로는 생기지 않으므로 발견하면 보고해 주세요 |
| `bomlens_portal_sca_verdict_consistency_defects` | `check_type`, `kind` | 취약점 판정의 일일 정합 점검이 찾은 결함 수를 프로젝트 전체로 합한 값입니다. 정상 설치에서는 모두 0입니다. `unlinked_rows`는 옮겨진 쌍에서 어느 결과에도 연결되지 않은 스캔 행, `identity_verdict_not_cut_over`는 옮기지 않았거나 되돌린 쌍의 결과에 사람 판정이 남은 경우, `open_conflicts`는 식별 채움이 합치지 못한 결과, `old_kind_pending_approvals`는 옮겨진 쌍의 스캔 행에 아직 대기 중인 요청, `unjudged_scans`는 옮겨진 쌍에서 판정되지 않은 기본 브랜치 스캔, `untargeted_rows`는 단위의 현재 스캔이 보이는데 판정이 기록하지 않은 결과입니다. 점검이 한 번 돌기 전에는 값이 없고, 관리자 상태(`GET /v1/admin/sca-verdict-cutover`의 `consistency`)에 쌍 목록이 나옵니다 |
| `bomlens_portal_sca_verdict_consistency_checked_timestamp_seconds` | 없음 | 그 점검이 마지막으로 돈 시각입니다. 점검이 돌기 전이나 결과가 사흘보다 오래되면 값이 없습니다 |
| `bomlens_portal_sca_verdict_time_budget_pairs` | `repeated` | 0.30.x의 cutover beat가 시간 예산을 넘겨 되돌린 프로젝트와 패키지 검사를 세던 시리즈의 잔여물입니다. 0.31.0부터는 cutover를 실행하는 beat가 없어 이 시리즈를 갱신하는 것이 없고 값이 바뀌지 않습니다. 남은 쌍은 cutover 스크립트로 옮깁니다([취약점 판정 이전](../installation/upgrade.md#sca-verdict-cutover-removal)).
| `bomlens_portal_beat_last_published_timestamp_seconds` | | beat가 마지막으로 예약 작업을 큐에 넣은 Unix 시각 |
| `bomlens_portal_beat_started_timestamp_seconds` | | 실행 중인 beat가 시작한 Unix 시각 |
| `bomlens_portal_installed_timestamp_seconds` | | 이 설치를 처음 구성한 Unix 시각 |
| `bomlens_portal_backup_auto_last_completed_timestamp_seconds` | | 마지막 자동 백업이 끝난 Unix 시각. 수동 백업은 세지 않습니다 |
| `bomlens_portal_backup_last_restored_timestamp_seconds` | | 포털이나 `scripts/restore.sh`로 마지막으로 백업을 복원한 Unix 시각. 포털에서 데이터베이스를 바꾼 다음 파일을 풀다가 실패한 복원도 포함합니다 |
| `bomlens_portal_audit_export_last_run_timestamp_seconds` | | 마지막으로 끝까지 간 [감사 로그 내보내기](./audit-log.md) 실행의 Unix 시각. 한 번도 없으면 `0`. `AUDIT_EXPORT_URL`이 있을 때만 냅니다 |
| `bomlens_portal_audit_export_last_advanced_timestamp_seconds` | | 내보내기 위치가 마지막으로 나아간 Unix 시각 |
| `bomlens_portal_audit_export_oldest_pending_timestamp_seconds` | | 아직 내보내지 않은 가장 오래된 감사 행의 Unix 시각. 밀린 행이 없으면 표본이 없습니다 |
| `bomlens_portal_audit_export_pending_rows` | | 아직 내보내지 않은 감사 행 수. 10001까지만 셉니다 |
| `bomlens_portal_audit_export_lag_seconds` | | `AUDIT_EXPORT_LAG_SECONDS` 값. `AUDIT_EXPORT_URL`이 있을 때만 냅니다 |
| `bomlens_portal_schema_at_head` | | 데이터베이스가 이 릴리스의 리비전이면 `1`, 아니면 `0` |
| `bomlens_portal_rematch_uploads_without_original` | | 저장해 둔 원본이 없어진 최신 SBOM 업로드 수 |
| `bomlens_portal_gate_verdict_repost_last_run_timestamp_seconds` | | 게이트 판정 다시 게시가 마지막으로 끝난 Unix 시각. 최근 하루에 없으면 `0`. `GATE_VERDICTS_ENABLED`일 때만 냅니다 |
| `bomlens_portal_engine_scans_queued` | | BomLens 엔진을 기다리는 스캔 수를 데이터베이스에서 셉니다(엔진 큐에는 정리 작업 메시지도 들어갑니다). 엔진으로 스캔하는 설치에서만 냅니다 |
| `bomlens_portal_engine_queue_non_scan_messages` | | 엔진 큐 메시지에서 대기 중인 스캔을 뺀 수(5분마다 보내는 정리 작업) |
| `bomlens_portal_engine_scan_started_within_limit` | | 스캔 최대 실행 시간 안에 엔진 스캔이 시작됐으면 `1` |
| `bomlens_portal_engine_scan_time_limit_seconds` | | 스캔의 최대 실행 시간 |
| `bomlens_portal_sign_in_failures_last_full_hour` | `outcome` | 마지막으로 끝난 한 시간의 [로그인 실패](./users-and-teams.md#sign-in-failures). `wrong_password`, `wrong_code`, `account_paused`, `rate_limited`로 나눕니다. 주소와 계정은 넣지 않습니다 |
| `bomlens_portal_worker_build_answering` | | `worker-scan`이 1분마다 하는 확인에 마지막으로 응답한 [`worker-build`](./scan-engine.md#build-worker) 컨테이너 수. `SCAN_ENGINE=inprocess`에서만 내며, `0`이면 소스 스캔이 실패합니다. `worker-scan`이 여럿이면 마지막 보고의 값입니다. 5분 동안 보고한 `worker-scan`이 없으면 값을 내지 않습니다 |
| `bomlens_portal_metrics_source_up` | `source` | `database`, `redis`, `disk`가 응답했고 알림 규칙이 쓰는 값을 모두 읽었으면 `1`, 아니면 `0` |
| `bomlens_portal_metrics_optional_read_up` | `read` | 나머지 데이터베이스 집계를 항목별로 같은 방식으로 냅니다. 느린 집계 하나가 데이터베이스 중단으로 보이지 않게 합니다 |

읽지 못한 계열은 0이 아니라 표본이 없습니다.
`bomlens_portal_metrics_source_up`이 어느 저장소인지,
`bomlens_portal_metrics_optional_read_up`이 어느 집계인지 알려 줍니다.
데이터베이스가 아예 응답하지 않으면 `bomlens_portal_build_info`도 표본이
없습니다. 수집은 전용 데이터베이스 연결로 읽으며 8초가 지나면 포기합니다.

프로젝트·패키지·저장소·사람 이름은 출력 어디에도 나오지 않습니다. 목록은
저장소의 픽스처로 고정돼 있어, 누군가 공개해도 되는지 판단하지 않으면 계열을
추가할 수 없습니다.

작업 이력 계열 넷은 카운터가 아니라 하루 창을 기준으로 한 게이지입니다. 작업 이력은
보존 주기에 따라 정리되므로 누적 카운트로 내면 정리가 돌 때 값이 줄고, 수집기는 줄어드는
카운터를 프로세스 재시작으로 읽습니다. 창 길이를 이름에 넣은 이유는 창이 바뀌면 계열의
뜻이 달라지기 때문입니다.

로그인 실패 계열은 정각부터 한 시간(UTC) 전체의 건수입니다. 그 시간의 마지막 몇 초에
실패한 시도는 시간이 끝난 뒤 15초 안에 더해집니다. 실패가 늘기 시작하면 늦어도 한 시간
남짓 뒤에 지표에 나타납니다. 아직 끝나지 않은 시간은 화면에서 확인합니다.

취약점 데이터베이스 계열 둘은 함께 봐야 합니다. 시각은 데이터가 언제 멈췄는지를, 간격은 그
상태가 얼마나 지속돼도 되는지를 말합니다. 하나만으로는 판단할 수 없습니다. 폐쇄망에서 더 성긴
주기로 미러링하는 배포는 고장이 아니고, 그것과 실제로 멈춘 배포를 가르는 것이 간격이기
때문입니다. 지표에는 신선도 판정을 넣지 않습니다. 관리자 화면이 쓰는 fresh·stale 구분은
사람이 보는 화면을 위한 것이고, 계열에 담으면 그 판단이 수집기 손을 벗어납니다.

이 값에 경보가 필요한 이유는 낡은 데이터베이스가 조용하기 때문입니다. 스캔은 계속 돌고,
데이터베이스가 멈춘 시점에 알던 것을 계속 찾아내고, 성공을 보고합니다. 어느 배포는 46일
뒤처진 채로 모든 스캔이 정상이었고, 그것을 드러낸 것은 다른 일로 디스크를 살펴보던 사람이었습니다.

`bomlens_portal_task_runs_last_recorded_timestamp_seconds`에는 별도 경보를 걸어 둘 만합니다.
이 값은 작업이 아니라 기록 장치를 봅니다. 이력 기록은 작업을 실패시키지 않도록 설계돼
있어서 데이터베이스 권한이 빠지거나 마이그레이션이 돌지 않아도 어디에도 오류가 나지
않고, 다른 모든 것이 정상으로 보이는 채 이 값만 멈춥니다. 기본 임계는 제공하지 않습니다.
이 저장소의 주기 작업은 5분에서 주 단위까지 걸쳐 있고 어느 것을 켜 두는지는 배포마다
다르므로, 각 배포에서 가장 촘촘한 주기와 견주어 정하십시오.

스캔 계열 넷은 프로젝트 하나의 개요 탭으로는 알 수 없는 것, 곧 어떤 단계가 모든
스캔에서 실패하고 있는지를 보여 줍니다. 워커 이미지에서 scancode가 빠지면 프로젝트마다
안내가 따로 뜨지만, 하나의 문제로 보이는 것은 `bomlens_portal_scans_finished_24h` 대비
`bomlens_portal_scan_scancode_skipped_24h`가 오를 때뿐입니다. 작업 이력 계열과 같은 이유로
`completed_at` 기준 하루 창의 게이지입니다. 스캔도 보존 주기에 따라 정리되기 때문입니다.
이 릴리스가 모르는 단계나 사유(다른 버전이 남긴 기록이나 형식이 깨진 기록)는 버리지 않고
`unknown`으로 셉니다. 기본 임계는 제공하지 않습니다. 건너뛴 단계의 비율이 어느 배포에서는
평소 수준이어도 다른 배포에서는 장애일 수 있기 때문입니다.

`METRICS_TOKEN`은 수집기가 제시해야 하는 토큰입니다. `/metrics`가 외부에
노출되지 않고 모니터링 시스템이 내부 망에서 접근하는 일반적인 구성이라면
비워 두십시오. 수집기 설정 파일에 들어가는 공유 비밀은 관리 대상이 하나 더
느는 일입니다. 통제하지 않는 곳에서 접근할 수 있다면 지정하십시오.
`Authorization: Bearer <토큰>`과 토큰만 넣는 형식 둘 다 받습니다. 수집기마다
방식이 다르기 때문입니다.

이 엔드포인트는 포털 세션을 요구하지 않습니다. 세션을 요구하면 모니터링
시스템이 계정을 하나 갖게 되고, 그것은 설정 파일에 남기기에 토큰보다 나쁜
자격 증명입니다.

### 실행이 끝난 방식 {#task-run-outcomes}

백그라운드 작업을 한 번 실행할 때마다 `task_runs` 테이블에 한 행이 남고, `outcome`이 어떻게
끝났는지를 나타냅니다. 화면에서는 [예약 작업](./scheduled-tasks.md)에서 볼 수 있습니다.

| `outcome` | 뜻 |
| --- | --- |
| `succeeded` | 작업이 끝났습니다 |
| `skipped` | 실행됐지만 한 일이 없습니다. 이유는 `skipped_reason`에 있습니다. 예를 들어 꺼 둔 작업은 `disabled`입니다. 자기 실패를 이 값으로 남기는 작업도 있습니다(아래 설명) |
| `retrying` | 이번 시도는 실패했고 다음 시도가 이어집니다. 다음 시도는 별도 행에 남습니다. 기다리는 동안 작업이 취소되거나 만료되면 다음 시도는 없습니다 |
| `failed` | 실패했고 다시 실행하지 않습니다. 실패한 실행에 대한 경보는 `retrying`이 아니라 이 값에 겁니다 |
| `interrupted` | 실행이 종료를 보고하지 못한다는 것을 포털이 알게 됐습니다. 알게 된 경위를 알 수 있으면 `result.detail_code`에 적습니다. `task_run.redelivered`(워커가 중단돼 큐가 작업을 다시 전달함), `task_run.cancelled`(취소), `task_run.expired`(만료) 중 하나입니다 |
| 비어 있음 | 아직 실행 중이거나, 워커가 중단됐지만 아직 확인되지 않았습니다 |

카탈로그나 취약점 데이터베이스를 갱신하는 예약 작업과 그 밖의 몇몇 작업은 실패해도 `failed`로
끝나지 않습니다. 가지고 있던 데이터를 그대로 두고 `skipped`로 끝나며, 이유에 `trivy_failed`,
`trivy_timeout`, `feed_unavailable`이나 `unexpected:`와 예외 종류를 남깁니다.
`outcome="failed"`에 건 경보는 이런 실패를 잡지 못하고 지표에는 이유가 없으므로, 꺼 둔
작업(`disabled`)과 구분하려면 `skipped_reason`을 확인하십시오. 취약점 데이터베이스는 마지막
갱신 이후 지난 시간에 경보를 겁니다. 예시 규칙 `TrustedOSSVulnDbStale`이 이 방식입니다.

`interrupted` 행의 `finished_at`은 포털이 알게 된 시각입니다. 실제로는 그 시각이나 그 전에
멈췄으므로 소요 시간 계열에서는 이 실행을 제외합니다. 큐의 전달 제한 시간보다 오래 걸리는
작업은 아직 실행 중인데도 다시 전달됩니다. 이때 먼저 시작한 실행의 행은 `interrupted`로
바뀌었다가, 그 실행이 끝나면 자기 결과로 고쳐집니다. 작업 완료를 큐에 알리는 순간에 워커가
중단되면 작업이 다시 전달되지 않으므로 그 행은 열린 채로 남습니다.

`schedule_name`은 실행을 보낸 스케줄 항목의 이름입니다. 사람이나 다른 작업이 시작한
실행에서는 비어 있습니다.

`error`에는 `failed`나 `retrying`으로 끝난 실행의 예외가 남습니다. 예외의 종류, 그 예외를
일으킨 앞선 오류, 포털 코드에서 발생한 위치를 적습니다. 예외 메시지는 알림 전송 실패처럼
포털이 문구를 직접 만드는 몇 가지 종류만 저장합니다. 그 밖의 예외는 메시지에 데이터베이스
값이나 URL, 명령줄이 들어 있을 수 있어서 종류와 상태 값(HTTP 상태, 시스템 오류, SQL 오류
코드)만 남깁니다. 저장하는 메시지에서는 비밀번호, 토큰, API 키를 `***`로 바꿉니다. 이 처리는
미리 정해 둔 형식만 알아보므로 이 컬럼도 로그와 같은 수준으로 다루십시오. 전체 메시지는 워커
로그에서 행의 `celery_task_id`로 찾습니다. `Task <이름>[<id>] raised ...` 형태의 일반 텍스트
줄에 있고, 재시도한 시도는 `Task <이름>[<id>] retry: ...` 줄에 있습니다.

0.32.0 이전에 기록된 행은 바뀌지 않습니다. `error`와 `schedule_name`이 비어 있고, 재시도한
시도가 `failed`로 남아 있습니다. 꺼 둔 작업이 `succeeded`로 남아 있을 수 있고, 워커가 중단된
실행의 행에 그다음 실행의 결과가 들어 있을 수도 있습니다.

## 정상 동작 확인

변경 후:

<!-- docs-uat: id=disk-verify-health-green kind=manual tier=manual -->
1. **/admin/health**가 모두 녹색.
<!-- docs-uat: id=disk-verify-disk-warn kind=manual tier=manual -->
2. **/admin/disk**가 warn 라인 아래.
<!-- docs-uat: id=disk-verify-test-scan kind=manual tier=manual -->
3. 임의 프로젝트 대상 테스트 스캔이 end-to-end 성공.

## 트러블슈팅

:::info 먼저 확인할 로그
- `docker-compose logs --tail=500 backend | grep scan.disk_guard_blocked`: 거절된 스캔마다 사용률과 한도가 남습니다.
- `/admin/disk` API — 카드별 분해 JSON(workspace, trivy_db, postgres, redis).
- 호스트: `df -h "$(docker info -f '{{.DockerRootDir}}')" && docker system df`. 앞 명령은 Docker 볼륨이 있는 파일시스템을 보여 주며, 작업 공간이 여기에 있습니다.
:::

Kubernetes에서는 [Kubernetes에서의 명령](./oncall-runbook.md#kubernetes)을 참고하세요.

### Health 페이지는 모두 `healthy`인데 사용자가 불만

대시보드는 liveness 스냅샷이지 전체 기능 보장이 아닙니다. Liveness가 통과하더라도 다음이 가능:

- 워커가 작업을 받았으나 하위 프로세스에서 멈춤(매우 드뭄). 워커 재시작.
- Trivy DB가 디스크에 있지만 오래 갱신되지 않음 — 주간 refresh 확인은 [취약점 데이터 — 트러블슈팅](./vulnerability-data.md#troubleshooting) 참조.

### 디스크 게이지가 잘못됨

게이지는 backend 컨테이너 안에서 작업 공간 볼륨을 읽습니다. 볼륨이 가리키는 곳을 바꾸고 컨테이너를 다시 만들지 않았으면 게이지는 이전 볼륨을 보여 줍니다. `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`를 차례로 실행합니다.

### Hard limit가 너무 공격적

높이세요. 95%는 호스트 디스크가 바닥나기 전에 운영자가 대응할 여유를 주는 `DISK_HARD_LIMIT_PCT`의 보수적 기본값입니다. 모니터링이 더 이르게 잡으면 낮출 수 있습니다. Warn 임계(80%) 이상에서 일상 운영하는 것은 디스크 추가 신호입니다.

## 로드맵

다음 기능들은 초기 문서에 언급되었으나 이 릴리스에는 **반영되지 않았습니다**.

- `frontend`와 `traefik`의 liveness 확인, 워커의 컨테이너별 확인.
- WebSocket 스트리밍 health 갱신(현재는 React Query 폴링 사용).
- 계획된 `vulnerability_data` 행 이외 컴포넌트의 다중 샷 연속-미스 상태 머신.

## 함께 보기

- [취약점 데이터 (Trivy DB)](./vulnerability-data.md)
- [백업·복원](./backup-and-restore.md)
- [환경변수](../reference/env-variables.md)
