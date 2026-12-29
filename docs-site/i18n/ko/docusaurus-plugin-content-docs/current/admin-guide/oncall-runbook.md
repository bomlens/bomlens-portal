---
id: oncall-runbook
title: 온콜 런북
description: BomLens Portal 운영을 겨냥한 PagerDuty / 프로덕션 알림에 대한 1차 대응 플레이북.
sidebar_label: 온콜 런북
---

# 온콜 런북

프로덕션 BomLens Portal 스택에서 가장 자주 나오는 PagerDuty·알림에 대한 빠른 참조 플레이북입니다. 각 시나리오는 다음을 나열합니다:

- **증상** — 호출을 일으킨 알림
- **고객 영향** — 사용자가 지금 할 수 있는 / 할 수 없는 것
- **진단** — 실행할 정확한 명령(호스트 + 컨테이너)
- **복구** — 순서대로 수행할 조치
- **에스컬레이션** — 포털 개발팀을 깨워야 하는 시점

아래 나오는 PagerDuty 알림 이름은 예시입니다. 이 저장소가 스스로 연결해 주는 것이 아닙니다. 근거 데이터(`/metrics`, Slack/Teams 웹훅)는 발행하지만 Prometheus 서버·Alertmanager·페이징 연동은 어디에도 포함돼 있지 않습니다. 지금 돌고 있는 Prometheus에서 같은 이름의 알림을 만들어 내는 예시 규칙 파일과, 아래 시나리오 중 아직 근거 지표가 없는 것이 무엇인지는 [알림](./alerting.md)을 봅니다.

모든 명령은 `docker-compose` V1(하이픈)과 `bash` 호스트 셸을 가정합니다.

:::tip Super-admin 토큰 발급(대부분 curl 예시에서 사용)
<!-- docs-uat: id=oncall-auth-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-placeholder-creds -->
```bash
# EMAIL/PASSWORD 를 설치 시 생성한 슈퍼 관리자로 교체하세요.
EMAIL=admin@example.com
PASSWORD=...
ACCESS_TOKEN=$(curl -fsS -X POST "https://<your-host>/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" | jq -r '.access_token')
```

다중 인증을 켠 계정은 로그인 응답이 `access_token` 대신 `mfa_required`와 `mfa_token`이 담긴 `202`이므로 `ACCESS_TOKEN`이 `null`로 남습니다. 이 명령에는 다중 인증을 켜지 않은 계정을 쓰십시오.
:::

## 시나리오 1 — Trivy DB stale 또는 누락 {#scenario-1--trivy-db-stale-or-missing}

### 증상
PagerDuty: `TrustedOSSVulnDbStale`(예시 규칙, [알림](./alerting.md) 참고) 또는 `BomLens Portal Trivy DB missing on worker`. `/admin/health`의 **데이터 피드** 상자에 있는 Trivy DB 행이 같은 신선도 판정을 보여줍니다.

### 고객 영향
- 신규 스캔 큐잉은 가능하지만, 데이터베이스가 없는 동안에는 취약점 대조에서 실패하고 결과가 남지 않습니다([엔진별 동작](./vulnerability-data.md#db-missing)). 데이터베이스가 오래되기만 했다면 내장 엔진은 스캔을 계속하고, BomLens 엔진은 허용 기간을 넘으면 실패합니다.
- DB refresh가 성공할 때까지 신규 CVE 탐지가 멈춥니다.
- 기존 `vulnerability_findings` 행은 변경 없음 — 갭은 forward-only.

### 진단
<!-- docs-uat: id=oncall-trivy-db-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 0. METRICS_ENABLED라면 이게 실제로 알림을 울린 값입니다. worker를 보러 가기 전에
#    먼저 확인합니다.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E 'bomlens_portal_vuln_db_(last_update_timestamp_seconds|refresh_interval_hours)'
# 1. DB가 디스크에 있는가?
docker-compose -f docker-compose.yml exec worker-scan \
  ls -lh /var/lib/trivy/db/
# 2. DB 메타데이터(UpdatedAt 타임스탬프)
docker-compose -f docker-compose.yml exec worker-scan \
  cat /var/lib/trivy/db/metadata.json
# 3. 최근 download / refresh 로그
docker-compose -f docker-compose.yml logs --tail=500 worker-scan worker-default | grep trivy_db
docker-compose -f docker-compose.yml logs --tail=500 beat | grep trivy_db_refresh
# 4. ghcr.io로 outbound HTTPS 도달 가능? 401이면 연결된 것입니다
#    (레지스트리 루트가 자격 증명을 요구합니다). 숫자가 없거나 시간 초과면 장애입니다.
docker-compose -f docker-compose.yml exec worker-scan \
  curl -sS https://ghcr.io/v2/ -o /dev/null -w "%{http_code}\n"
```

### 복구(순서대로)
1. **일회성 refresh 강제**(권장 — 단일 명령, 재시작 없음):
   ```bash
   docker-compose -f docker-compose.yml exec worker-default \
     celery -A tasks.celery_app call trustedoss.trivy_db_refresh
   sleep 30
   docker-compose -f docker-compose.yml exec worker-scan \
     cat /var/lib/trivy/db/metadata.json | jq '.UpdatedAt'
   ```
2. **비우고 재다운로드**(메타데이터 손상 시):
   ```bash
   docker-compose -f docker-compose.yml exec worker-scan \
     rm -rf /var/lib/trivy/db
   docker-compose -f docker-compose.yml restart worker-scan
   ```
   부팅 시 `trivy --download-db-only`가 실행되어 1~3분 내 디렉터리를 재채움. `TRIVY_DB_BOOTSTRAP_ON_START=false`(폐쇄망 설치)에서는 부팅 때 내려받지 않으므로 디렉터리가 빈 채로 남고, 다른 데이터베이스를 넣기 전까지 스캔에 취약점 데이터베이스가 없습니다. 이런 설치에서는 지우지 말고 [취약점 데이터](./vulnerability-data.md#air-gapped)의 절차로 교체하십시오.
3. **미러 폴백**(워커에서 `ghcr.io` 도달 불가 시): `TRIVY_DB_REPOSITORY`를 사내 미러로 설정 — [취약점 데이터 — Air-gapped 운영](./vulnerability-data.md#air-gapped) 참조.

복구 후 자동 재매칭이 다음 실행들에서 소스 스캔과 업로드한 SBOM의 누락된 CVE를 찾습니다. 컨테이너 이미지는 다시 스캔해야 합니다.

### 에스컬레이션
- 두 번의 refresh 시도가 같은 오류로 실패하거나,
- 최근 `trivy registry login` 후에도 사내 미러가 `unauthorized`를 반환하거나,
- `metadata.json`은 존재하지만 여러 생태계의 spot 스캔에서 `Results`가 빈 경우(스키마 불일치 시사).

포털 개발팀 호출 시 첨부: 워커 로그(`docker-compose logs --tail=2000 worker-scan worker-default`), `metadata.json` 내용, 워커 내부에서 `trivy --version` 출력.

<span id="시나리오-2--자동-백업-3일-연속-실패"></span>

## 시나리오 2 — 자동 백업 3일 연속 실패 {#scenario-2--auto-backup-failed-for-3-days}

### 증상
PagerDuty: `TrustedOSSAutoBackupNotSucceeding`(예시 규칙, [알림](./alerting.md) 참고).

### 고객 영향
- 호스트가 크래시하면 포털의 모든 데이터가 위험합니다(복원할 최근 백업 없음). 최근 백업이 만들어질 때까지 다운스트림 작업(컴플라이언스 동결 등)을 계획하세요.

### 진단

[예약 작업](./scheduled-tasks.md)에서 `daily-auto-backup`이 늦었는지와 그 이유를 볼 수 있습니다.

포털을 3일 넘게 멈췄다가 시작하면 한 시간 뒤에 이 알림이 울리고, 다음 예약 백업이 끝나면 해소됩니다.

<!-- docs-uat: id=oncall-backup-beat-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-logs -->
```bash
# 0. METRICS_ENABLED라면 아래 시각이 알림의 근거입니다. 마지막 자동 백업이
#    끝난 시각(줄이 없으면 한 번도 없음)과 설치 또는 마지막 복원 시각입니다.
#    앱이나 scripts/restore.sh로 복원하면 3일 동안 알림이 울리지 않습니다.
#    curl 오류는 다른 경우입니다. 404는 METRICS_ENABLED가 꺼져 있다는
#    뜻입니다. Compose는 /metrics를 공개 주소로 연결하지 않으므로 백엔드에
#    직접 요청합니다.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E '^bomlens_portal_(backup_|installed_|metrics_source_up)'
# 1. Celery Beat 스케줄 하트비트
docker-compose logs --tail=500 beat | grep daily-auto-backup
# 2. 워커 로그에서 백업 태스크 실행
docker-compose logs --tail=2000 worker-security-check | grep 'backup\.' | tail -20
# 3. 디스크에 있는 백업(최신순)과 각각의 완료 여부
curl -fsS "https://<your-host>/v1/admin/backup" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.items[0:5]'
# 4. 백업 볼륨의 디스크 여유 공간(BACKUPS_ROOT는 백엔드 컨테이너에서
#    /opt/trustedoss/backups에 마운트됨)
docker-compose -f docker-compose.yml exec backend df -h /opt/trustedoss/backups
```

### 복구
1. **수동 트리거**(UI: `/admin/backup` → **지금 수동 백업 실행**, 또는):
   ```bash
   curl -fsS -X POST "https://<your-host>/v1/admin/backup" \
     -H "Authorization: Bearer $ACCESS_TOKEN"
   ```
2. **수동도 실패하면 — 호스트 백업 스크립트를 직접 실행**:

   `scripts/backup.sh`는 **호스트** 스크립트입니다. `pg_dump`를
   `docker-compose ... exec`로 호출하고 워크스페이스 마운트를 tar로 묶으므로,
   컨테이너 안이 아니라 호스트에서 실행하십시오. `BACKUP_DIR`이 설정되면 그
   경로에, 아니면 호스트의 레포 루트 `backups/<stamp>`에 기록합니다. 이 디렉터리는
   매일 도는 작업과 UI가 쓰는 `backups-data` 볼륨이 아닙니다.
   [백업·복원](./backup-and-restore.md#백업-내용)을 참고하십시오.
   ```bash
   # docker-compose.yml + .env가 있는 호스트의 배포 디렉터리에서 실행합니다.
   BACKUP_DIR=backups/debug-$(date +%Y%m%d-%H%M%S) bash scripts/backup.sh --no-prune 2>&1
   ```
   - `.env not found` → 배포 디렉터리에서 실행하거나, 설치가 완료되지 않았습니다.
   - `pg_dump` 오류 → `pg_dump`는 postgres 컨테이너 안에서 실행되므로 호스트에 PostgreSQL 클라이언트가 필요하지 않습니다. `docker-compose logs postgres`와 스크립트 출력을 확인하십시오.
   - 디스크 가득참 → 시나리오 4 참고.

### 에스컬레이션
- `bash scripts/backup.sh`가 디스크·권한 외 사유로 실패하거나,
- 가장 최근 성공 백업이 7일 이상 지난 경우(자동 정리 윈도 — 복원 옵션이 좁아짐).

## 시나리오 3 — 스캔이 `running`에서 4시간 이상 멈춤 {#scenario-3--scan-stuck-in-running-for--4-hours}

### 증상
PagerDuty: `BomLens Portal scan running > 4h for project X`. [알림](./alerting.md#what-is-not-covered-here-and-why)에는 아직 이걸 만들어 내는 규칙이 없습니다. `/metrics`는 상태별 스캔 개수만 발행하고 개별 스캔이 얼마나 오래 실행 중인지는 발행하지 않아서, 이 페이지는 지금은 `/metrics`가 아니라 API나 DB에 직접 질의해서 확인해야 합니다.

### 고객 영향
- 해당 프로젝트: 신규 스캔이 차단됩니다(한 번에 1건 실행 정책).
- 다른 프로젝트: 워커 동시성=1 인 경우(기본값 2)가 아니면 영향 없음.

### 진단
<!-- docs-uat: id=oncall-scan-stuck-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
# 1. 어느 단계에서 멈췄는가?
curl -fsS "https://<your-host>/v1/scans/<scan_id>" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.status, .progress_percent, .current_step'
# 2. 기본 설치에서는 BomLens 엔진이 worker-engine에서 스캔을 실행합니다
#    (SCAN_ENGINE=bomlens). 그 로그를 봅니다. 이 작업자는 원격 제어를 꺼 두어
#    `celery inspect`가 닿지 않습니다.
docker-compose logs --tail=200 worker-engine
docker-compose exec worker-engine ps -ef
# 3. SCAN_ENGINE=inprocess이면 스캔은 worker-scan에서 실행됩니다.
docker-compose exec worker-scan celery -A tasks.celery_app inspect active
docker-compose exec worker-scan ps -ef | grep -E 'scancode|trivy'
#    빌드 도구는 worker-build에서 한 번에 하나씩 실행됩니다.
docker-compose logs --tail=100 worker-build
```

### 복구
1. **스캔 강제 취소**(권장 — 워커 전반 영향 없음):
   ```bash
   curl -fsS -X POST "https://<your-host>/v1/admin/scans/<scan_id>/cancel" \
     -H "Authorization: Bearer $ACCESS_TOKEN"
   ```
2. **취소로도 태스크가 해제되지 않으면(워커가 진짜로 행 상태)**:
   ```bash
   # 최후의 수단 — 이 워커의 실행 중 모든 태스크를 멈춥니다. SCAN_ENGINE=inprocess이면
   # worker-engine 대신 worker-scan을 씁니다. -t가 없으면 실행 중인 스캔을 기다리느라
   # 스캔 제한 시간(70분)까지 걸릴 수 있습니다.
   docker-compose restart -t 60 worker-engine
   ```
   같은 워커에서 실행 중이던 다른 스캔은 failed로 기록되며 수동 재실행이 필요합니다.

### 에스컬레이션
- 동일 프로젝트가 같은 단계에서 연속 2회 멈출 때(콘텐츠 측 문제일 가능성이 큽니다. 거대한 git 이력, 잘못된 lockfile, `trivy sbom` 타임아웃 등). `<scan_id>`와 해당 태스크로 필터링한 마지막 200 라인 `worker-scan` 로그를 첨부해 포털 개발팀에 호출.

<span id="시나리오-4--호스트-디스크-95-이상"></span>

## 시나리오 4 — 호스트 디스크 95% 이상 {#scenario-4--host-disk--95}

### 증상
PagerDuty: `TrustedOSSWorkspaceDiskCritical`(예시 규칙, [알림](./alerting.md) 참고. workspace 마운트만 다룹니다. 호스트 전체 디스크 알림은 노드 단위 exporter가 필요합니다 - `/metrics`는 그건 발행하지 않습니다).

### 고객 영향
- 실행 중 스캔은 계속 진행됩니다. 신규 스캔은 `DISK_HARD_LIMIT_PCT` 임계(기본 95%)에서 **거절**됩니다. `POST /v1/projects/{id}/scans`가 `503`("Workspace Disk Full")으로 응답하고 큐에는 아무것도 들어가지 않습니다. CI 작업은 나중에 다시 시도합니다.

### 진단
<!-- docs-uat: id=oncall-disk-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-host-df -->
```bash
# 0. METRICS_ENABLED라면 이게 알림을 울린 값 중 workspace 마운트 쪽입니다.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep bomlens_portal_workspace_disk_used_ratio
# 1. 호스트 전체: Docker 데이터가 있는 파일시스템과 Docker 자체 사용량
df -h "$(docker info -f '{{.DockerRootDir}}')"
docker system df
# 2. 포털을 통한 카드별 분해
curl -fsS "https://<your-host>/v1/admin/disk" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq
# 3. Workspace 분해(가장 흔한 원인)
docker-compose exec worker-scan sh -c 'du -sh /workspace/*' | sort -h | tail -10
# 4. Postgres 데이터베이스 크기
docker-compose exec postgres psql -U trustedoss -d trustedoss \
  -c "SELECT pg_size_pretty(pg_database_size('trustedoss'));"
```

### 복구
1. **공간을 차지하는 대상을 찾고 근원에서 줄입니다.** `/workspace`의 파일을 기간으로 삭제하지 마십시오. 스캔 작업 폴더는 스캔이 끝나고 약 45분 안에 정리 작업이 지우므로, 오래 남은 것은 포털이 아직 쓰는 데이터입니다. `scan-sources/`와 `sbom-ingest/`에는 새 CVE 자동 재매칭이 쓰는 보관 SBOM이 있어(없으면 그 스캔의 재매칭이 `no_stored_sbom`으로 멈춥니다), `sbom-signatures/`에는 서명한 SBOM이, `archives/`에는 소스 내려받기용 파일이 있습니다. 지우면 이 기능을 잃습니다.
   ```bash
   docker-compose exec worker-scan sh -c 'du -sh /workspace/* | sort -h'
   ```
   그다음 큰 부분을 줄입니다. [스캔 보존](./scan-retention.md) 기간을 줄이거나, `SCAN_SOURCE_PROJECT_QUOTA_BYTES`(프로젝트별 보관 소스 상한, 기본 1 GiB)를 낮추거나 `SCAN_SOURCE_RETENTION=sbom-only`(SBOM만 남기므로 재매칭은 계속 동작하지만 파일 트리는 보관하지 않습니다)로 설정하거나, `SOURCE_ARCHIVE_RETENTION_HOURS`(기본 24)를 낮춥니다. 바꾼 값은 아래 4번처럼 컨테이너를 다시 만들어 적용합니다. 그래야 `worker-engine`도 그 값을 읽습니다.
2. **Postgres 부풀음**(`pg_database_size` > 2 GB 이고 최근 급증한 경우): 무거운 테이블을 VACUUM. 일반 `VACUUM`은 테이블을 잠그지 않고 공간을 재사용할 수 있게 표시합니다. `VACUUM FULL`은 공간을 디스크에 돌려주지만 테이블을 잠그고 테이블 전체 사본만큼의 빈 공간이 필요하므로, 점검 시간에만 쓰고 디스크가 거의 찬 상태에서는 쓰지 마십시오.
   ```bash
   docker-compose exec postgres psql -U trustedoss -d trustedoss \
     -c "VACUUM audit_logs, vulnerability_findings;"
   ```
3. **Trivy DB 볼륨**(`/admin/disk`가 `trivy_db`를 원인으로 표시): Trivy DB는 약 500 MB이며 더 이상 자라선 안 됩니다. 만약 커졌다면 캐시를 비우고 재다운로드 (`docker-compose -f docker-compose.yml exec worker-scan rm -rf /var/lib/trivy/db && docker-compose restart worker-scan`). `TRIVY_DB_BOOTSTRAP_ON_START=false`에서는 이렇게 하지 마십시오. 부팅 때 내려받지 않으므로 데이터베이스가 없는 채로 남습니다.
4. **일시적인 임계 상향**(임시 방편일 뿐, 근본 해결책이 아닙니다):
   ```bash
   # .env에 DISK_HARD_LIMIT_PCT=98 (0.31.1부터)
   docker-compose stop
   docker-compose rm -f
   docker-compose up -d
   ```
   0.31.0에서는 `.env` 대신 [override 파일](../reference/env-variables.md#읽기-순서)에서 `backend`, `worker-default`, `worker-scan`에 설정합니다. backend와 작업자는 컨테이너를 만들 때 이 값을 읽습니다. 공간을 확보하면 이 줄을 지우십시오.

### 에스컬레이션
- workspace 정리 후에도 디스크가 90% 초과로 남아 있거나,
- `audit_logs`가 24시간마다 두 배로 늘어나는 Postgres 증가세(근본 원인 필요 — 폭주하는 통합이 이벤트를 쏟아내는 가능성).

<span id="시나리오-5--큐-적체-알림-발생"></span>

## 시나리오 5 — 큐 적체 알림 발생 {#scenario-5---queue-backlog-alert-fired}

### 증상
`trustedoss.scan` 또는 `trustedoss.default`에 대해 "Queue backlog alert" 제목의 Slack/Teams 메시지(기존 알림 채널이며 새로 붙인 연동이 아닙니다). `QUEUE_BACKLOG_ALERT_ENABLED`와 `QUEUE_BACKLOG_METRICS_ENABLED`가 둘 다 켜져 있어야 발생합니다. [환경변수 - 큐 적체 알림](../reference/env-variables.md)과 [Docker Compose - 스캔 용량](../installation/docker-compose.md#scan-capacity-sizing-and-scaling)을 참고하세요. `TrustedOSSEngineQueueBacklogHigh`는 BomLens 엔진을 기다리는 스캔의 같은 상황이며, 담당 서비스는 `worker-engine`입니다. 이 규칙은 `METRICS_ENABLED` 외의 설정이 필요 없고 Slack/Teams 메시지는 없습니다. `TrustedOSSEngineNotReading`은 다릅니다. 엔진 큐를 아무도 읽지 않는 상태이므로 엔진 워커가 멈췄거나 응답하지 않습니다. 늘리지 말고 `worker-engine`을 다시 시작합니다.

### 고객 영향
- `trustedoss.scan`: 새 스캔이 기존 스캔 뒤로 밀려 시작까지 더 오래 걸립니다. 아무것도 실패하지는 않습니다 - 오류가 아니라 용량 신호입니다.
- `trustedoss.default`: 알림, 백업, 감사 반출, 티켓 웹훅이 지연됩니다. 오래 지속된다면 단순 과부하보다 워커가 멈춘 상황을 먼저 의심하세요(진단 참고).

### 진단
<!-- docs-uat: id=oncall-queue-backlog-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 1. 현재 적체량과 가장 오래 기다린 스캔의 대기 시간(METRICS_ENABLED도 필요)
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E 'bomlens_portal_broker_queue_backlog|bomlens_portal_scan_queue_wait_seconds|bomlens_portal_engine_scans_queued'
# 2. worker-scan 레플리카가 실제로 떠서 소비하고 있는가?
docker-compose -f docker-compose.yml ps worker-scan
docker-compose -f docker-compose.yml exec worker-scan celery -A tasks.celery_app inspect active
# 2b. 기본 엔진의 큐 trustedoss.engine은 위 지표가 재지 않습니다.
#     Redis에서 세고 엔진 작업자를 확인합니다.
docker-compose exec redis redis-cli LLEN trustedoss.engine
docker-compose ps worker-engine
# 3. 최근 스캔 처리량 - 스캔이 끝나고는 있는가, 아니면 쌓이기만 하는가?
curl -fsS "https://<your-host>/v1/admin/scans?status=queued" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.total'
```

### 복구
1. **도착률이 용량을 넘어선 경우(흔한 경우)**: 알림이 지목한 워커 서비스를 확장하세요. 스캔 처리량은 `worker-scan`, 나머지는 `worker-default`입니다 - 엉뚱한 쪽을 확장하면 아무것도 나아지지 않습니다(위에 링크한 용량 가이드 참고):
   ```bash
   # .env: WORKER_REPLICAS=4 (worker-default는 WORKER_DEFAULT_REPLICAS=N), 그다음
   docker-compose stop
   docker-compose rm -f
   docker-compose up -d
   ```
   기본 설치에서는 스캔이 `worker-scan`에서 실행되지 않습니다. BomLens 엔진이 `worker-engine`에서 실행하며 그 동시 실행 수는 `ENGINE_CONCURRENCY`(기본 2)입니다. `.env`에서 값을 올리고 컨테이너를 다시 만드십시오(`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`). `worker-scan`을 늘려 스캔이 빨라지는 경우는 `SCAN_ENGINE=inprocess`일 때뿐입니다. 위 알림은 `trustedoss.engine` 큐를 재지 않으므로 `worker-engine`이 밀려도 알림이 오지 않습니다.
2. **실제 부하가 아니라 워커가 멈춘 경우**: `celery inspect active`에 정상 스캔보다 훨씬 오래 도는 태스크가 보이면(`SCAN_HARD_TIME_LIMIT_SECONDS`와 비교) 그 스캔부터 시나리오 3의 복구 절차를 따르세요. 멈춘 태스크를 정리하면 필요하지도 않은 용량을 영구히 늘리지 않고도 슬롯이 풀립니다.
3. **정상화 확인**: 여전히 적체 상태라면 알림은 쿨다운 간격(`QUEUE_BACKLOG_ALERT_COOLDOWN_SECONDS`, 기본 1시간)마다 다시 발생하고, 이후 어느 beat 틱(5분 간격)에서 적체량이 임계값 이하로 내려가면 멈춥니다.

### 에스컬레이션
- `worker-scan`을 확장해도 스캔 한 건 소요 시간만큼의 주기 안에 적체가 줄지 않을 때(디스크·Postgres·브로커 자체가 병목일 가능성), 또는
- 같은 큐에 대해 쿨다운을 넘겨서도 며칠에 걸쳐 알림이 계속 재발할 때.

## 시나리오 6 — 워커가 부팅하자마자 `task_registry.empty`로 재시작합니다

### 증상
워커 컨테이너가 뜨지 못하고 재시작을 반복합니다. 로그 끝에 `task_registry.empty`가
있거나, 프로세스 stderr에 다음 줄이 나옵니다.

```
FATAL task_registry.empty: this worker registered none of the portal's tasks
```

Compose에서는 재시작 반복으로, Kubernetes에서는 CrashLoopBackOff로 나타납니다. 이건 `/metrics`가 아니라 오케스트레이터 자체의 재시작 횟수 신호(Kubernetes 자체 값, cAdvisor, `kube-state-metrics`)로 알림을 걸어야 합니다. 부팅 중 크래시 루프에 빠진 워커는 `/metrics`가 사는 코드에 도달할 만큼 오래 살지 못해 스크레이핑조차 되지 않습니다. [알림](./alerting.md#what-is-not-covered-here-and-why)을 봅니다.

컨테이너는 종료 코드 78로 끝납니다. 로그에 아무것도 없더라도 그 숫자만으로 진단이
됩니다. 포털의 태스크가 하나도 없어서 워커가 멈춘 것입니다. 다른 이유로 죽을 때는
거의 다 1이 나오므로 78은 이 경우만 씁니다. 거부 절차의 모든 단계는 출력이 실패해도
끝까지 진행되도록 되어 있습니다.

### 고객 영향
그 워커가 맡을 스캔이 돌지 않습니다. 다만 큐에 남아 있고 사라지지는 않습니다.
워커가 멈추는 이유가 그것입니다. 태스크가 없는 워커가 계속 돌면 그 메시지들을
가져가서 실행하지 못하고 버리고, 나중에 정상 워커를 붙여도 할 일이 남아 있지
않습니다.

같은 종류의 다른 워커가 정상이면 그쪽이 일을 가져가므로 고객 영향은 없고
재시작하는 컨테이너만 남습니다.

### 진단
워커의 태스크 목록은 애플리케이션 안의 include 목록으로 만들어집니다. 그래서 이것은
설정 문제가 아니라 배포나 패키징 문제입니다. 목록이 비었거나, 목록의 어떤 모듈도
import되지 않았다는 뜻입니다.

<!-- docs-uat: id=oncall-task-registry-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 1. 내려가면서 워커가 남긴 말
docker-compose -f docker-compose.yml logs --tail=50 worker-scan | grep -i task_registry
# 2. 그 이미지 안에서 모듈이 import되는지
docker-compose -f docker-compose.yml run --rm --entrypoint python worker-scan \
  -c "from tasks.celery_app import celery_app; celery_app.loader.import_default_modules(); \
      print(len([t for t in celery_app.tasks if t.startswith('trustedoss.')]))"
```

두 번째 명령이 가드가 보는 개수를 그대로 찍습니다. 정상 이미지는 수십 개를
찍습니다. 0이거나 트레이스백이면 그것이 원인입니다.

### 복구
1. 이미지가 어긋났거나 일부만 담긴 경우입니다. 태그 이미지를 다시 받아 서비스를
   재생성합니다. 불완전한 트리에서 빌드된 이미지가 흔한 원인입니다.
2. import에 실패하는 모듈이 있는 경우입니다. 위 두 번째 명령이 트레이스백을
   보여 줍니다. 설정으로 우회할 것이 아니라 릴리스의 결함이므로 이전 태그로
   되돌립니다.

### 에스컬레이션
정식 릴리스 이미지에서 두 번째 명령이 트레이스백을 보이면 즉시 올립니다. 그 태그를
쓰는 모든 배포의 해당 워커가 전부 같은 상태입니다.

## 시나리오 7 - Redis readiness 필드가 `degraded`를 보고합니다 {#redis-degraded}

### 증상
`GET /health/ready`는 계속 `200`을 반환하지만, 응답 본문의 `redis` 필드가
`"ok"`가 아니라 `"degraded"`로 나옵니다. 이 자체는 PagerDuty를 울리는
알림이 아닙니다. 오늘 기준으로 이 필드만 따로 알림을 걸어 두지는
않았습니다 - 이 필드는 `/metrics`가 아니라 `/health/ready`에 있는 값이라
[알림](./alerting.md)의 예시 규칙 파일에도 들어 있지 않습니다. 다른 문제를
진단하다가(시나리오 5 큐 적체 조사에서 원인이 Redis로 밝혀지는 경우,
요청 빈도 제한이 느슨해졌다는 문의 등) 보게 되거나, 운영자가 이 필드에
직접 모니터를 걸어 두었다면 그때 알림이 울립니다.

### 고객 영향
요청 경로의 제어 중 Redis 장애로 닫히는(fail closed) 것은 하나도 없으므로,
동작이 멈추는 기능은 없습니다. 다만 다음이 조용히 느슨해집니다.

- 요청 빈도 제한(`core/ratelimit.py`)과 로그인 시도 제한(`core/login_throttle.py`)
  모두 열어 두도록(fail open) 설계돼 있어, Redis에 닿지 않는 동안은 모든
  요청이 제한 없이 통과합니다.
- WebSocket 연결 레지스트리(`core/ws_registry.py`)도 열어 두도록 설계돼
  있습니다: 새 연결은 거부되지 않고 그대로 받아들여지며, Redis에 닿지 않는
  동안은 사용자당/전체 연결 수 상한이 적용되지 않습니다. 스캔 실시간 진행률
  스트리밍 자체는 이 상황에서도 계속 동작합니다(스캔 상태는 Postgres에
  있습니다).
- Redis를 쓰는 다른 구성 요소(Celery의 브로커/결과 저장소)는 이것과는
  별개의 장애이고 증상도 다릅니다. 그쪽은 이 필드보다는 시나리오 5의
  큐 적체 알림으로 먼저 드러날 가능성이 큽니다.

`redis` 필드는 그 순간의 핑 결과라, 장애 사이에 확인하면 `"ok"`로 보일 수
있습니다. 값이 있을 때는 응답에 `redis_fail_open` 객체도 같이 실립니다
(`{"ratelimit": {"count": N, "last_degraded_at": "<ISO 8601>", "worker_pid":
P}, "login_throttle": {...}, "ws_registry": {...}}`). 요청 경로에서 실제로
fail-open으로 넘어간 적 있는 제어마다 한 항목씩 있고, 이번 호출 자체의
핑과는 별개로 쌓입니다. 이 필드 자체가 없다면 프로세스가 시작된 뒤로 세
제어 중 어느 것도 아직 한 번도 저하된 적이 없다는 뜻입니다. `redis: "ok"`로
보이는 시점보다
`last_degraded_at`이 더 과거라면, 장애가 이미 끝난 게 아니라 간헐적으로
반복되고 있다는 신호입니다(불안정한 네트워크 경로, 일부 명령만 거부하는
`REDIS_URL` 비밀번호 설정 오류 등).

이 상태는 프로세스마다 따로 있습니다. `UVICORN_WORKERS`가 2 이상이면
워커마다 자기 몫의 상태를 따로 갖고 있고, HTTP 응답 하나는 그 요청을 받은
워커의 상태만 보여줍니다. `worker_pid`가 그 워커를 가리키므로, 이
엔드포인트를 여러 번 조회했을 때 필드가 나타났다 사라졌다 하면서
`worker_pid` 값이 매번 다르다면, 장애가 반복해서 시작되고 끝난 것이 아니라
워커 여럿이 각자 따로 그 장애를 겪었다는 뜻입니다. 워커 사이의 집계는 이
필드가 대신해 주지 않으므로, 전체 합계가 필요하면 `worker_pid`별로
`count`를 직접 더해야 합니다.

### 진단
<!-- docs-uat: id=oncall-redis-degraded-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-placeholder-creds -->
```bash
# 1. 필드를 직접 확인합니다(이 엔드포인트는 인증이 필요 없습니다).
curl -fsS https://<your-host>/health/ready | jq

# 2. 백엔드 컨테이너에서 Redis에 실제로 닿는지 확인합니다.
docker-compose -f docker-compose.yml exec backend python -c \
  "from redis import Redis; from core.config import redis_url; print(Redis.from_url(redis_url(), socket_timeout=1).ping())"

# 3. Redis 컨테이너 자체가 떠 있는지 확인합니다.
docker-compose -f docker-compose.yml ps redis
docker-compose -f docker-compose.yml logs --tail=100 redis
```

### 복구
1. **Redis 컨테이너가 죽었거나 재시작 중인 경우**: 다시 올리고
   (`docker-compose up -d redis`) 위 2번 명령이
   `True`를 반환하는지 확인합니다. `/health/ready`의 `redis` 필드는 다음
   요청에서 바로 `"ok"`로 바뀝니다. 백엔드 쪽에서 따로 지울 캐시나
   재시작할 서비스는 없습니다. 이 필드는 요청마다 실시간으로 읽습니다.
2. **Redis는 떠 있지만 backend에서 닿지 않는 경우**(네트워크 정책, DNS,
   잘못된 `REDIS_URL`): 네트워크 경로나 URL을 고치고 backend 설정을
   재배포합니다. 요청 빈도 제한과 로그인 시도 제한도 같은 `REDIS_URL`을
   쓰므로, 이걸 고치면 셋 다 한 번에 복구됩니다.
3. **Redis도 떠 있고 닿기도 하는데 여전히 `degraded`인 경우**: 이 점검은
   연결/응답 제한 시간을 1초로 짧게 잡습니다(`core/readiness.py`). Redis가
   부하로 `PING` 응답이 1초를 넘게 걸리면 이때도 degraded로 읽힙니다.
   네트워크 장애로 단정하기 전에 Redis 자체의 지연이나 CPU 사용률부터
   확인하십시오.

### 에스컬레이션
위 2~3단계에서 대응되는 Redis 장애를 찾지 못했는데도 `degraded`가
몇 시간 넘게 이어질 때만 올립니다. 그럴 때는 인프라 장애가 아니라
점검 로직 자체의 결함입니다.

## 시나리오 8 - 지표가 원본을 읽지 못함 {#metrics-source}

### 증상
`TrustedOSSMetricsSourceUnreadable`. `source` 라벨이 `database`, `redis`,
`disk` 가운데 하나입니다. 그곳에서 읽는 계열은 표본이 없으므로, 다시 읽을
때까지 해당 규칙은 울리지 않습니다. `TrustedOSSMetricsReadFailing`(warning)은 범위가 좁습니다. 데이터베이스는
응답하는데 `read` 라벨의 집계 하나가 계속 실패하는 경우입니다.

### 진단
<!-- docs-uat: id=oncall-metrics-source-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
# 1. 어느 곳인지, 백엔드가 무엇을 남겼는지 확인합니다.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E '^bomlens_portal_metrics_(source_up|optional_read_up)'
docker-compose -f docker-compose.yml logs --tail=2000 backend | grep -E 'metrics_(database|redis|vuln_db)|admin\.disk'
# 2. database
docker-compose -f docker-compose.yml exec postgres pg_isready -U trustedoss -d trustedoss
# 3. redis
docker-compose -f docker-compose.yml exec backend python -c \
  "from redis import Redis; from core.config import redis_url; print(Redis.from_url(redis_url(), socket_timeout=1).ping())"
# 4. disk
docker-compose -f docker-compose.yml exec backend df -h /workspace
```

### 복구
실패한 저장소를 올리거나 고치고(`docker-compose -f docker-compose.yml up -d postgres redis`), 워크스페이스 마운트를 되돌립니다. `pg_isready`는 PostgreSQL이 연결을 받는지만 보여 줍니다. 성공하는데 `database`가 0이면 읽기 하나가 실패한 것입니다. 로그의 `metrics_database_read_failed`에 읽기 이름과 오류 종류가 남습니다. 시간 제한(`TimeoutError`, 데이터베이스 부하와 잠금 확인), 권한이나 테이블 없음(`ProgrammingError`, 애플리케이션 계정의 권한과 스키마 리비전 확인), 연결 수 초과 등이 원인일 수 있습니다. `TrustedOSSMetricsReadFailing`의 집계도 같은 방식으로 확인합니다. 규모가 큰 설치에서는 대개 시간 제한이며 다른 지표에는 영향이 없습니다.

## 시나리오 9 - 예약 작업이 멈춤 {#scheduler-stopped}

### 증상
`TrustedOSSBeatNotPublishing`, `TrustedOSSBeatNeverPublished`,
`TrustedOSSGateVerdictRepostStalled` 가운데 하나입니다. 백업, DB 갱신 같은
예약 작업이 돌지 않지만 실패한 작업은 남지 않습니다.

### 진단
<!-- docs-uat: id=oncall-beat-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
docker-compose -f docker-compose.yml ps beat worker-default
docker-compose -f docker-compose.yml logs --tail=200 beat
docker-compose -f docker-compose.yml logs --tail=500 worker-default | grep gate_verdict_repost
```

### 복구
`docker-compose -f docker-compose.yml up -d beat`를 실행합니다. 컨테이너는 떠 있는데 `Scheduler: Sending due task` 로그가 없으면 `restart beat`를 실행합니다. beat는 하나만 띄워야 합니다. 다시 게시가 문제라면 `worker-default`가 떠 있는지 확인합니다. 마지막 실행은 [예약 작업](./scheduled-tasks.md)에서 볼 수 있습니다.

## 시나리오 10 - 감사 로그 내보내기가 멈춤 {#audit-export-stopped}

### 증상
`TrustedOSSAuditExportNotRunning` 또는 `TrustedOSSAuditExportStuck`. 감사
행은 포털에 남아 있고 수집기만 뒤처집니다.

### 진단
<!-- docs-uat: id=oncall-audit-export-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
docker-compose -f docker-compose.yml logs --tail=2000 worker-default | grep audit_export
# 트랜잭션을 연 채 남은 세션이 있으면 내보내기가 그 앞에서 멈춥니다.
docker-compose -f docker-compose.yml exec postgres psql -U trustedoss -d trustedoss \
  -c "SELECT pid, usename, state, xact_start FROM pg_stat_activity WHERE xact_start IS NOT NULL ORDER BY xact_start LIMIT 5"
```

### 복구
로그에 전송 거부나 연결 실패가 있으면 수집기를 고칩니다. 몇 시간째 트랜잭션에 있는 세션은 무엇인지 확인한 뒤 끝냅니다. 그 뒤에는 순서대로 전송되며 빠지는 행은 없습니다.

## 시나리오 11 - 데이터베이스 스키마가 뒤처짐 {#schema-behind}

### 증상
`TrustedOSSSchemaBehind`. 보통 업그레이드가 끝까지 되지 않은 경우입니다.

### 진단
<!-- docs-uat: id=oncall-schema-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
curl -sS -i "https://<your-host>/health/ready"
docker-compose -f docker-compose.yml logs --tail=500 backend | grep -i -E 'alembic|readiness'
```

### 복구
`scripts/upgrade.sh`로 업그레이드를 마칩니다([업그레이드](../installation/upgrade.md)). 스키마를 되돌리지 않습니다.

## 시나리오 12 - 저장한 업로드를 잃음 {#upload-lost}

### 증상
`TrustedOSSUploadOriginalLost`. 어떤 브랜치의 최신 SBOM 업로드 파일이 없어,
새 CVE를 대조할 수 없습니다.

### 진단
<!-- docs-uat: id=oncall-upload-lost-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
docker-compose -f docker-compose.yml exec backend ls /workspace/sbom-ingest
```

### 복구
SBOM을 다시 올리거나 백업에서 워크스페이스를 복원합니다([백업·복원](./backup-and-restore.md)). 새 업로드가 현재 결과가 되면 알림이 해제됩니다.

## 시나리오 13 - 빌드 작업자가 응답하지 않음 {#build-worker-not-answering}

### 증상
`TrustedOSSBuildWorkerNotAnswering`. `worker-scan`이 15분 동안
[`worker-build`](./scan-engine.md#build-worker)에 연결하지 못했습니다. **관리 > 시스템 상태**의
`worker_build`가 `down`입니다. 이 규칙은 `SCAN_ENGINE=inprocess`에서만 적용됩니다.

### 고객 영향
새 소스 스캔이 실패하고 오류에 `worker-build`가 나옵니다. 컨테이너 스캔과 SBOM 스캔은 계속됩니다.

### 진단
<!-- docs-uat: id=oncall-build-worker-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 1. 실행 중인가? 시작을 거부했으면 로그에 이유가 나옵니다.
docker-compose -f docker-compose.yml ps worker-build
docker-compose -f docker-compose.yml logs --tail=100 worker-build
# 2. worker-scan이 본 상태
docker-compose -f docker-compose.yml logs --since=1h worker-scan | grep build_worker
```

### 복구
1. **멈춰 있음**: `docker-compose up -d worker-build`를 실행합니다.
2. **시작하지 않음**: 로그에 이유가 나옵니다. 예를 들어 `worker-build`에 두면 안 되는 포털 설정이 있는 경우입니다. 덮어쓰기 파일의 `worker-build`에서 그 설정을 빼고 컨테이너를 다시 만듭니다. `docker-compose rm -sf worker-build`를 실행한 뒤 `docker-compose up -d worker-build`를 실행합니다.
3. **실행 중이지만 쓰이지 않음**: `worker-scan`의 `WORKER_BUILD_URL`이 비어 있거나 없는 경우, 다른 `SECRET_KEY`로 만든 요청 키가 등록돼 있는 경우, 여러 개 가운데 하나를 `WORKER_BUILD_PUBLIC_KEY` 없이 시작한 경우입니다. 실패한 스캔의 오류에 어느 쪽인지 나옵니다. [빌드를 여러 개 함께 실행하기](../installation/docker-compose.md#build-worker-capacity)를 참고하십시오.
4. 실패한 스캔을 다시 시작합니다.

## Kubernetes에서의 명령 {#kubernetes}

위 시나리오는 Compose 명령을 보여 줍니다. Helm으로 설치했다면 같은 점검을 `kubectl`로 합니다. 모든 워크로드에는 `app.kubernetes.io/component=<서비스>` 라벨이 있고, `<서비스>`는 Compose 서비스 이름(`backend`, `worker-scan`, `worker-build`, `worker-engine`, `worker-default`, `worker-security-check`, `beat`, `postgres`, `redis`, `frontend`)과 같습니다. 그래서 명령이 릴리스 이름에 의존하지 않습니다.

| Compose | Kubernetes |
|---|---|
| `docker-compose logs --tail=200 worker-engine` | `kubectl -n trustedoss logs -l app.kubernetes.io/component=worker-engine --tail=200` |
| `docker-compose exec backend <명령>` | `kubectl -n trustedoss exec $(kubectl -n trustedoss get deploy -l app.kubernetes.io/component=backend -o name) -- <명령>` |
| `docker-compose restart worker-engine` | `kubectl -n trustedoss rollout restart deployment -l app.kubernetes.io/component=worker-engine` |
| `docker-compose ps` | `kubectl -n trustedoss get pods` |
| `.env`의 `WORKER_REPLICAS=4` | `worker.scan.replicaCount`(`SCAN_ENGINE=inprocess`의 스캔) 또는 `worker.engine.replicaCount`(기본 엔진)를 설정하고, 설치할 때 쓴 values로 `helm upgrade`를 실행합니다. [Helm](../installation/helm.md)을 참고하십시오 |
| `.env` 값 변경 | Helm values(또는 `env.extraEnv`)를 바꾸고, 설치할 때 쓴 `-f` 파일과 `--set` 값을 모두 넣어 `helm upgrade`를 실행합니다 |

차트에 값이 없는 설정(예: `DISK_HARD_LIMIT_PCT`)은 values 파일의 `env.extraEnv` 맵에 넣습니다. 이 맵은 backend, 작업자, beat에 전달됩니다.

## 표준 에스컬레이션 양식

포털 개발팀에 호출 시 다음을 첨부:

- 시나리오 번호와 PagerDuty 알림 URL.
- 포털 버전: `.env`의 `IMAGE_TAG` 또는 `/metrics`의 `bomlens_portal_build_info` 시리즈.
- 관련 컨테이너의 마지막 2000 라인: `docker-compose logs --tail=2000 <svc>`
- Trivy DB 이슈: 워커의 `/var/lib/trivy/db/metadata.json` 내용 + `docker-compose logs --tail=500 worker-scan worker-default | grep trivy_db`.
- 스캔 이슈: `<scan_id>`와 `/v1/scans/<scan_id>` 전체 JSON.

## 함께 보기

- [하드닝](./hardening.md) - 실제 트래픽을 받기 전, 이 런북이 필요해지지 않도록 미리 훑어보는 체크리스트.
- [Postgres 크기 산정과 커넥션 튜닝](./postgres-tuning.md) - `connection_budget.over_max_connections` 경고 뒤에 있는 커넥션 예산 모델.
- [알림](./alerting.md) — 위 PagerDuty 알림 이름 뒤에 있는 예시 Prometheus 규칙, 그리고 아직 없는 시나리오.
- [취약점 데이터 (Trivy DB)](./vulnerability-data.md) — DB 라이프사이클과 트러블슈팅.
- [백업·복원](./backup-and-restore.md) — 백업 보존 + 복원 흐름.
- [디스크와 상태](./disk-and-health.md) — 디스크 임계 모델 + Health 대시보드.
- [Docker Compose - 스캔 용량](../installation/docker-compose.md#scan-capacity-sizing-and-scaling) — 슬롯 용량 계산식과 `worker-scan`/`worker-default` 확장.
