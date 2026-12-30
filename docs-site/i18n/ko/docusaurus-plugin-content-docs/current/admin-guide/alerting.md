---
id: alerting
title: 운영 알림
description: 이 배포가 이미 발행하는 /metrics 계열을 다루는 예시 Prometheus 알림 규칙과, 각 규칙이 온콜 런북의 어느 시나리오에 대응하는지 정리합니다.
sidebar_label: 운영 알림
---

# 운영 알림

이 저장소는 운영 [지표 엔드포인트](./disk-and-health.md#metrics)(`/metrics`, 기본
꺼짐)를 제공하지만 Prometheus 서버, Alertmanager, 페이징 연동은 포함하지
않습니다 - 이건 직접 운영하고 설정해야 합니다. 이 페이지는 그 빈틈을 메우는
한 가지를 제공합니다: `/metrics`가 이미 발행하는 계열을 다루는 예시 규칙
파일입니다. 이렇게 하면 [온콜 런북](./oncall-runbook.md)에 나오는 알림 이름
뒤에 호출이 알아서 도착했다는 가정이 아니라 실제 근거가 생깁니다.

포털도 몇 가지 문제를 [슈퍼 관리자에게 직접 알립니다](#operator-alerts).

다운로드: [`bomlens-portal-alerts.rules.yml`](/prometheus/bomlens-portal-alerts.rules.yml)

이 파일은 BomLens Portal 0.32.0 이상에서 씁니다. 이전 버전의 포털은 규칙이
보는 계열 대부분을 내지 않아 해당 규칙이 조용히 넘어갑니다. 그 경우는
`TrustedOSSMetricsSourceMissing`이 알립니다. 이 사이트의 파일은 설치한
릴리스보다 새로울 수 있으니 버전을 확인하고 복사합니다.

## 불러오기

Prometheus 서버의 `rule_files` 글롭이 찾는 위치에 파일을 두고 reload합니다.

`<your-host>`를 포털의 주소로 바꾸십시오.

```yaml
# prometheus.yml
rule_files:
  - /etc/prometheus/rules/bomlens-portal-alerts.rules.yml
scrape_configs:
  - job_name: bomlens-portal
    metrics_path: /metrics
    # bearer_token: "<METRICS_TOKEN을 설정했다면 그 값>"
    static_configs:
      # Compose는 /metrics를 공개 주소로 연결하지 않으므로 Prometheus를
      # `trustedoss` 네트워크에 붙입니다. Helm Ingress를 거친다면
      # `scheme: https`와 "<your-host>:443"을 씁니다.
      - targets: ["backend:8000"]
```

발화한 알림을 실제 호출(Alertmanager 라우트, PagerDuty/Slack 리시버 등)에
연결하는 건 이 파일이 다루지 않는 별도 단계입니다. 배포마다 페이징 구성이
다르고, 런북은 특정 리시버가 아니라 알림 *이름*만 참조하면 되기 때문입니다.

`for:`가 있는 규칙은 몇 분 구간의 값(`last_over_time`, 연결 상태 계열은
평균)을 읽으므로, 수집이 한 번 빠져도 처음부터 다시 세지 않습니다.
구간은 1분마다 수집하는 경우(Helm 차트 기본값)에 맞춰져 있습니다. 수집 주기가
더 길면 구간과 `for:`를 함께 늘립니다. 그대로 두면 수집이 빠질 때 울리지 않는
규칙이 생길 수 있습니다.

업그레이드할 때는 규칙 파일도 다시 복사합니다. 이번 릴리스부터 포털은
데이터베이스가 멈춰도 수집에 응답하므로, 이전 릴리스의 규칙 파일은
`TrustedOSSMetricsAbsent`로만 그 사실을 알 수 있습니다.

## 각 규칙이 다루는 것

| 규칙 | 계열 | 런북 시나리오 |
|---|---|---|
| `TrustedOSSMetricsAbsent` | `bomlens_portal_build_info`(10분 동안 없음: 수집이 멈췄거나, 데이터베이스가 응답하지 않거나, 규칙이 이 릴리스가 내보내지 않는 계열을 가리킴) | (번호 붙은 시나리오 없음) |
| `TrustedOSSMetricsSourceMissing` | `bomlens_portal_metrics_source_up` 없이 `bomlens_portal_build_info`만 있음(0.32.0보다 이전 포털) | (번호 붙은 시나리오 없음) |
| `TrustedOSSVulnDbStale` | `bomlens_portal_vuln_db_last_update_timestamp_seconds`, `bomlens_portal_vuln_db_refresh_interval_hours` | [시나리오 1](./oncall-runbook.md#scenario-1--trivy-db-stale-or-missing) |
| `TrustedOSSTaskRunRecorderStalled` | `bomlens_portal_task_runs_last_recorded_timestamp_seconds` | (번호 붙은 시나리오는 없음 - disk-and-health.md에서 이 계열에 대해 직접 언급하는 대목 참고) |
| `TrustedOSSAutoBackupNotSucceeding` | `bomlens_portal_installed_timestamp_seconds`, `bomlens_portal_backup_auto_last_completed_timestamp_seconds`, `bomlens_portal_backup_last_restored_timestamp_seconds` | [시나리오 2](./oncall-runbook.md#scenario-2--auto-backup-failed-for-3-days) |
| `TrustedOSSWorkspaceDiskCritical` | `bomlens_portal_workspace_disk_used_ratio`(규칙은 0.95를 넘을 때 발화하므로 정확히 95%에서는 발화하지 않습니다. 스캔 가드는 95%에서 이미 신규 스캔을 막습니다) | [시나리오 4](./oncall-runbook.md#scenario-4--host-disk--95) |
| `TrustedOSSScanQueueBacklogHigh` / `TrustedOSSDefaultQueueBacklogHigh` | `bomlens_portal_broker_queue_backlog`(옵트인, `QUEUE_BACKLOG_METRICS_ENABLED`) | [시나리오 5](./oncall-runbook.md#scenario-5---queue-backlog-alert-fired) |
| `TrustedOSSEngineQueueBacklogHigh` | `bomlens_portal_engine_scans_queued`(BomLens 엔진으로 스캔하는 설치에서만) | [시나리오 5](./oncall-runbook.md) |
| `TrustedOSSEngineNotReading` | `bomlens_portal_engine_queue_non_scan_messages`, `bomlens_portal_engine_scan_started_within_limit`, `bomlens_portal_engine_scan_time_limit_seconds` | [시나리오 5](./oncall-runbook.md) |
| `TrustedOSSBuildWorkerNotAnswering` | `bomlens_portal_worker_build_answering`(`SCAN_ENGINE=inprocess`에서만) | [시나리오 13](./oncall-runbook.md#build-worker-not-answering) |
| `TrustedOSSMetricsSourceUnreadable` | `bomlens_portal_metrics_source_up` | [시나리오 8](./oncall-runbook.md#metrics-source) |
| `TrustedOSSMetricsReadFailing`(warning) | `bomlens_portal_metrics_optional_read_up` | [시나리오 8](./oncall-runbook.md#metrics-source) |
| `TrustedOSSBeatNotPublishing` / `TrustedOSSBeatNeverPublished` | `bomlens_portal_beat_last_published_timestamp_seconds`, `bomlens_portal_beat_started_timestamp_seconds` | [시나리오 9](./oncall-runbook.md#scheduler-stopped) |
| `TrustedOSSGateVerdictRepostStalled` | `bomlens_portal_gate_verdict_repost_last_run_timestamp_seconds`(`GATE_VERDICTS_ENABLED`일 때만) | [시나리오 9](./oncall-runbook.md#scheduler-stopped) |
| `TrustedOSSAuditExportNotRunning` / `TrustedOSSAuditExportStuck` | `bomlens_portal_audit_export_*`(`AUDIT_EXPORT_URL`이 있을 때만) | [시나리오 10](./oncall-runbook.md#audit-export-stopped) |
| `TrustedOSSSchemaBehind` | `bomlens_portal_schema_at_head` | [시나리오 11](./oncall-runbook.md#schema-behind) |
| `TrustedOSSSignInFailuresHigh`(warning) | `bomlens_portal_sign_in_failures_last_full_hour`. 임계값은 시작점이므로 평소 수준보다 높게 조정하십시오 | (번호 시나리오 없음. [로그인 실패](./users-and-teams.md#sign-in-failures) 참고) |
| `TrustedOSSUploadOriginalLost` | `bomlens_portal_rematch_uploads_without_original` | [시나리오 12](./oncall-runbook.md#upload-lost) |

각 임계값은 문서화된 앱 기본값과 정확히 맞거나(디스크 규칙, 큐 적체 규칙)
규칙 파일 자체 주석이 재조정 방법을 설명하는 출발점입니다(취약점 DB
신선도, 태스크 기록기 정지). 실제 프로덕션 환경에서 검증된 값은
아니므로, `expr:` 옆 주석을 먼저 읽고 신뢰하세요.

## 포털이 직접 보내는 알림 {#operator-alerts}

포털은 5분마다 자기 디스크, 자동 백업, 감사 로그 내보내기, 예약 작업을 살펴보고, 조치가
필요하면 활성 상태인 모든 슈퍼 관리자에게 알립니다. 따로 켤 것은 없습니다.

| 알림 | 보내는 때 | 다시 알림 | 여는 화면 |
|---|---|---|---|
| 디스크 주의 | 볼륨 사용률이 `DISK_THRESHOLD_WARNING_PCT` 이상 | 7일 뒤 | `/admin/disk` |
| 디스크 위험 | 볼륨 사용률이 `DISK_THRESHOLD_CRITICAL_PCT` 이상이거나, 볼륨을 읽을 수 없거나 볼륨이 응답하지 않음 | 24시간 뒤 | `/admin/disk` |
| 자동 백업 | 시스템 상태 화면에서 백업이 실패했거나 늦은 것으로 보임 | 24시간 뒤 | `/admin/health` |
| 감사 로그 내보내기 | 시스템 상태 화면에서 내보내기가 멈춘 것으로 보임. `AUDIT_EXPORT_URL`이 없으면 살펴보지 않음 | 24시간 뒤 | `/admin/health` |
| 예약 작업 | 기본 큐나 보안 검사 큐의 항목이 예정된 시각에 시작하지 않았고, 긴 작업이 큐를 차지할 수 있는 시간까지 지남 | 7일 뒤 | `/admin/tasks` |
| 소스 매칭 | 매칭 서비스가 계속 실패해 [매칭](./source-matching.md#unavailable)을 일시 중지함. 켜 놓은 서비스가 없으면 살펴보지 않음 | 24시간 뒤 | `/admin/source-match` |

- 문제가 15분 동안 이어지면 알립니다. 한 번의 점검에서 새로 찾은 같은 행의 문제는
  메시지 하나로 묶습니다.
- 주의였던 볼륨이 위험으로 바뀌면, 위험 상태가 15분 이어진 뒤 한 번 더 알립니다.
- 문제 없이 30분이 지나고 그 종류에서 앞서 알린 문제가 모두 끝나면 끝났다고 알립니다.
  30분 안에 다시 생긴 문제는 같은 문제로 보고 알리지 않습니다.
- 응답하지 않는 볼륨은 읽을 수 없는 볼륨으로 봅니다. 이때도 15분 동안 이어져야 알리므로 한 번
  늦게 응답한 것으로는 알리지 않습니다. 그 밖의 값은 한동안 읽을 수 없더라도 알림을 시작하거나
  끝내지 않습니다.
- 복원한 뒤에는 모든 항목을 처음부터 다시 살펴봅니다. 데이터베이스를 바꾼 다음 파일을 풀다가
  실패한 복원도 같습니다.

슈퍼 관리자는 각자의 [환경설정](../user-guide/notifications.md#preferences)에 따라 인박스와
이메일로 받습니다. Slack과 Teams에는 관리자 수와 관계없이 메시지를 하나만 보냅니다.
[티켓 웹훅](./ticket-integration.md)에는 새 문제일 때만 `operator_alert` 이벤트를 보내고,
다시 알릴 때와 끝났을 때는 보내지 않습니다. 이 알림은 프로젝트에 속하지 않으므로
[라우팅 규칙](../user-guide/notifications.md#routing-rules)은 적용되지 않습니다.

### 이 알림이 알려 줄 수 없는 것 {#operator-alerts-limits}

이 알림은 살펴보는 대상 위에서 동작합니다. 다음 경우에는 알림도 멈추므로, 포털 밖의
Prometheus에서 이 페이지의 규칙을 함께 쓰십시오.

- beat, Redis, PostgreSQL, 기본 큐의 작업자 중 하나가 멈춘 경우
- 기본 큐가 항상 5분 넘게 밀려 있는 경우. 그만큼 기다린 점검은 버립니다.

다음은 놓치거나 잘못 판단할 수 있습니다.

- **Kubernetes:** 노드의 디스크와 백업 작업의 볼륨은 살펴보지 않습니다. 취약점 DB 캐시는 기본
  큐의 작업자가 보는 볼륨만 살펴보므로, 파드마다 볼륨이 따로 있으면 다른 볼륨이 차도 알 수
  없습니다. `workspace.persistence.enabled=false`일 때의 작업 공간도 같습니다.
- **복원:** 파일을 푸는 중에는 복원 전 상태를 알릴 수 있습니다. 명령줄로 복원하면서 감사 로그를
  남기지 못했으면 복원한 것을 알 수 없어, 복원된 기록에 이어서 알립니다.
- **포털이 꺼져 있는 동안 지나간 예약 작업**은 알리지 않습니다. [예약 작업](./scheduled-tasks.md)
  화면에 "빠짐"으로 보입니다.
- **한 시간 안에 큐에 넣지 못한 알림**은 버립니다. 이어지는 문제는 다시 알리고, 아무에게도
  알리지 못한 문제는 끝났다는 알림도 보내지 않습니다. 한 사람에게라도 보내려고 큐에 넣은 알림과
  그 문제가 끝났다는 알림은 버리지 않습니다. 큐가 다시 동작하면 늦더라도 모두에게 차례로 보냅니다.
- **Slack, Teams, 이메일**에는 드물게 같은 메시지가 두 번 갈 수 있습니다. 큐에 넣다가 중단됐는데 첫
  메시지를 아직 보내는 중이었던 경우입니다. 인박스와 티켓 웹훅에는 한 번만 갑니다. 다만 그때
  Redis가 쓰기를 거절했다면 두 번 갈 수 있습니다.
- **예약 작업**은 `TASK_RUN_RETENTION_DAYS=0`이면 알리지 않습니다. 실행 이력이 없으면 실행하지
  않은 것인지 알 수 없기 때문입니다.
- **이메일**을 보내려면 메일 서버가 있어야 합니다. `.env.example`에는 예시 서버가 적혀 있으므로,
  메일을 쓰지 않으면 `SMTP_HOST`를 비우십시오. 비우지 않으면 알림마다 그 서버에 접속을 시도하고
  실패로 기록합니다.

## 여기서 다루지 않는 것과 그 이유 {#what-is-not-covered-here-and-why}

런북 시나리오 셋은 예시 규칙이 없습니다.

- **`trustedoss.engine` 큐.** 기본 설치에서는 `worker-engine`이 스캔을 실행하는데,
  적체 계열이 이 큐를 세지 않습니다. `worker-engine`이 멈춰도 어떤 지표나 알림에도
  나타나지 않으며 `TrustedOSSScanQueueBacklogHigh`도 조용합니다. 계열이 이 큐를
  포함할 때까지는 `docker-compose ps worker-engine`과
  `docker-compose exec redis redis-cli LLEN trustedoss.engine`으로 확인하십시오.

- **시나리오 3**(스캔이 몇 시간째 running으로 멈춤): 가장 오래된 실행 중
  스캔이 얼마나 오래됐는지 추적하는 계열이 없습니다.
  `bomlens_portal_scans_total{status=...}`는 개수이지 경과 시간이 아닙니다.
- **시나리오 6**(워커가 부팅하다 크래시 루프에 빠짐): 이건 오케스트레이터가
  이미 갖고 있는 컨테이너 재시작 신호(Kubernetes 자체 재시작 횟수,
  `cAdvisor`, `kube-state-metrics`)이지, 부팅을 끝내지도 못한 프로세스
  안에 있는 이 애플리케이션의 `/metrics`가 볼 수 있는 것이 아닙니다.
- **시나리오 7**(`/health/ready`의 Redis `degraded`): 어느 제어가 실패 시
  허용으로 넘어갔는지는 프로세스마다 따로 기록하며 지표로 내지 않습니다.
  Redis가 아예 응답하지 않는 것은 `TrustedOSSMetricsSourceUnreadable`이
  알립니다.

작업자가 멈춘 것을 직접 알리는 규칙도 없습니다. beat는 계속 작업을 보내므로
`TrustedOSSTaskRunRecorderStalled`를 보고,
`QUEUE_BACKLOG_METRICS_ENABLED`를 켰다면 큐 규칙도 봅니다.
`TrustedOSSBuildWorkerNotAnswering`도 `worker-build`를 확인해 보고하는
`worker-scan`이 실행 중이어야 동작합니다. `worker-scan`이 여럿이면 마지막 보고만
남습니다. 컨테이너마다 `worker-build`에 닿는지가 다르면 값이 보고할 때마다 바뀌어
이 규칙이 울리지 않을 수 있습니다.

BomLens 엔진에서는 이 규칙이 울리지 않습니다. `worker-build`를 쓰는 것이 Go 도달
가능성 분석뿐이고, 분석하지 못해도 스캔 결과는 그대로 남기 때문입니다. 이 분석도
살펴보려면 `bomlens_portal_scan_stages_degraded_24h{stage="reachability",reason="unavailable"}`에
알림을 거십시오.

여기서 빈틈을 밝히는 쪽이, 시나리오를 다루는 것처럼 보이지만 조용히
아무것도 안 하는 규칙보다 낫습니다.

## 함께 보기

- [디스크와 상태 - 지표 스크레이핑](./disk-and-health.md#metrics): 전체 계열 목록, 그리고 그중 둘(취약점 DB 신선도, 태스크 기록기)이 알림을 걸 만하다고 따로 언급되는 이유.
- [온콜 런북](./oncall-runbook.md): 이 알림들이 울렸을 때 할 일.
- [환경변수](../reference/env-variables.md): `METRICS_ENABLED`, `METRICS_TOKEN`, `QUEUE_BACKLOG_METRICS_ENABLED`, 그리고 두 큐 적체 규칙이 그대로 따르는 임계·지속·쿨다운 값.
