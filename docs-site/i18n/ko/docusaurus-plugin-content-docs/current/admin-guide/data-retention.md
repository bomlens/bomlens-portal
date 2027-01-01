---
id: data-retention
title: 데이터 보존
description: 포털이 refresh token, 비밀번호 재설정 토큰, 알림, 웹훅 수신 기록, 보고서 다운로드 기록, 감사 로그의 크기를 어떻게 제한하는지 — 무엇을 지우고 무엇을 남기는지, 그리고 감사 로그만 수동 삭제로 남긴 이유.
sidebar_label: 데이터 보존
---

# 데이터 보존

[스캔 보존](./scan-retention.md)은 `scans` 테이블과 그 결과를 제한합니다. 이 문서는 매일 도는 정리 작업이 비우는 운영 테이블과 그렇지 않은 한 테이블을 다룹니다. `refresh_tokens`, `password_reset_tokens`, `notifications`, `webhook_deliveries`, `report_downloads`, `commit_status_pendings`, `task_runs`, `gate_verdicts`, `deployment_records`, `posture_daily_snapshots`, `audit_logs`입니다. 마지막 `audit_logs`는 의도적으로 자동 삭제가 없습니다. [감사 로그 보존만 수동으로 남긴 이유](#audit-log-retention-why-this-one-stays-manual)를 봅니다.

:::note 대상 독자
이 테이블들이 문제가 될 만큼 오래 운영해 온 포털을 다루는 `super_admin`. `.env` 편집과 [컨테이너 다시 만들기](../installation/docker-compose.md#apply-env-changes)에 익숙해야 합니다.
:::

## 테이블마다 지우는 것과 남기는 것

| 테이블 | 지우는 것 | 남기는 것 | 주기 |
|---|---|---|---|
| `refresh_tokens` | `expires_at + REFRESH_TOKEN_RETENTION_GRACE_DAYS`(기본값은 7일 TTL에 1일을 더한 시점)를 지난 행. | 아직 살아 있거나 최근에 만료된 토큰 전부. 회전·폐기된 행도 원래의 만료 시각까지는 남아 있으므로(모든 세션을 로그아웃하면 그 계정의 행은 바로 삭제됩니다), 재사용 탐지가 비교할 대상을 그대로 갖습니다. | 매일 03:15 UTC |
| `password_reset_tokens` | `expires_at + PASSWORD_RESET_TOKEN_RETENTION_GRACE_DAYS`(기본값은 1시간 TTL에 1일을 더한 시점)를 지난 행. | 사용 여부와 무관하게 아직 만료되지 않은 토큰 전부. | 매일 03:15 UTC |
| `notifications` | `NOTIFICATION_RETENTION_DAYS`(기본 180일)보다 오래된 행. 읽음·안 읽음 무관. | 6개월 치 앱 내 알림 이력. | 매일 03:30 UTC |
| `webhook_deliveries` | `WEBHOOK_DELIVERY_RETENTION_DAYS`(기본 90일)보다 오래된 행. | CI 디버깅용으로 3개월 치 GitHub·GitLab 웹훅 수신 이력. | 매일 03:30 UTC |
| `report_downloads` | `REPORT_DOWNLOAD_RETENTION_DAYS`(기본 365일)보다 오래된 행. | SBOM·NOTICE·보고서를 누가 언제 내려받았는지 1년 치 이력. | 매일 03:30 UTC |
| `sign_in_failure_counts` | 90일보다 오래된 시간의 집계. 이 기간은 설정으로 바꿀 수 없습니다. 지난 시간에서는 시도가 많은 500개를 넘는 클라이언트 주소와 계정도 지웁니다. | 3개월 치 시간별 [로그인 실패](./users-and-teams.md#sign-in-failures) 집계. 많아도 약 220만 행입니다. | 매일 03:30 UTC |
| `commit_status_pendings` | 판정 재게시 기간 `GATE_VERDICT_REPOST_WINDOW_DAYS`(기본 30일)보다 오래된 행. 대기 상태 가드가 읽는 기간입니다. | 가드가 아직 읽을 수 있는 행 전부. | 매일 03:30 UTC |
| `task_runs` | `TASK_RUN_RETENTION_DAYS`(기본 90일)보다 오래된 행. `0`이면 남기지 않고 매일 모두 지웁니다. | 3개월 치 백그라운드 작업 실행 기록. | 매일 03:30 UTC |
| `operator_alert_notices` | 기록한 지 30일이 지난 [포털이 직접 보내는 알림](./alerting.md#operator-alerts). 바꾸는 설정은 없습니다. 지금 살펴보는 상태는 `operator_alert_states`에 항목마다 한 행씩 있고, 기간이 지나도 지우지 않습니다. | 한 달 치 알림. | 5분마다 점검할 때 |
| `audit_logs` | **자동으로는 아무것도 지우지 않습니다.** 매일 도는 리포트가 이미 반출되었고 `AUDIT_LOG_RETENTION_DAYS`(기본 90일)보다 오래된 행의 수만 셉니다. 실제 삭제는 운영자가 직접 손으로 진행합니다. | 운영자가 문서화된 절차를 직접 실행하기 전까지는 모든 감사 로그 행. | 리포트만, 매일 03:45 UTC |
| `gate_verdicts` | `AUDIT_LOG_RETENTION_DAYS`(기본 90일)보다 오래된 판정. 머리 판정은 `GATE_VERDICT_REPOST_WINDOW_DAYS`보다도 오래됐을 때만 지웁니다. `0`이면 모두 남깁니다. | 보존 기간 안의 판정과 재게시 기간 안의 머리 판정. [게이트 판정](#gate-verdicts)을 봅니다. | 매일 04:20 UTC |
| `deployment_records` | 같은 서비스, 프로젝트, 환경의 새 기록으로 대체되었고 `AUDIT_LOG_RETENTION_DAYS`보다 오래된 기록. [게이트 판정](#gate-verdicts)을 봅니다. | 각 대상의 현재 기록은 아무리 오래되어도 남깁니다. | 매일 04:25 UTC |
| `posture_daily_snapshots` | `day`가 `POSTURE_SNAPSHOT_RETENTION_DAYS`(기본 1095일, 최소 400일)보다 오래된 행. | 그룹과 함께 삭제된 프로젝트의 행을 포함해 3년 동안의 [일별 보안 상태 스냅샷](./posture-snapshots.md). | 매일 04:30 UTC |

[사용자 익명화](./user-anonymisation.md)는 이 정리 작업을 기다리지 않습니다. 대상자의 토큰과 알림을 삭제하고, `report_downloads` 행에서는 접속 주소와 브라우저 정보만 지웁니다. 행 자체는 보존 기간이 끝날 때까지 남습니다.

알림, 웹훅, 대기 상태, 작업 실행 기록의 정리는 스키마 변경이 필요 없습니다. 토큰 조건은 그 테이블에 이미 있는 인덱스(`ix_refresh_tokens_expires_at`, `ix_password_reset_tokens_expires_at`, `ix_webhook_deliveries_received_at`)로 동작합니다. `report_downloads` 정리는 [내려받기 기록](./download-history.md)을 위해 추가한 `created_at` 인덱스를 사용합니다. `notifications`는 `user_id`로 시작하는 복합 인덱스만 있어서, 이 정리 작업의 `created_at` 단독 조건은 순차 스캔으로 처리됩니다. 하루 한 번이라면 지금 규모에서는 받아들일 만합니다. 배포 규모가 커져 이 스캔이 부담될 때는 소스의 `tasks/operational_retention.py` 모듈 설명을 참고해 인덱스 추가를 검토합니다.

## 설정 {#configuration}

모든 키는 런타임에 `os.getenv`로 읽힙니다. 정리 작업은 `beat`가 큐에 넣고 `worker-default`가 실행하며 값도 거기서 읽습니다. `.env`를 편집한 뒤 `worker-default`와 `worker-scan`을 포함해 컨테이너를 다시 만들어야 값이 적용됩니다([`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes) 참고. `docker-compose restart`는 `.env`를 다시 읽지 않습니다). 03:15·03:30·03:45 UTC라는 일정 자체는 다른 beat 항목과 마찬가지로 코드에 고정돼 있습니다. 정식 레퍼런스는 [환경변수 → 운영 데이터 보존](../reference/env-variables.md#operational-data-retention)을 참고합니다.

<!-- docs-uat: id=data-retention-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# 포털의 .env
REFRESH_TOKEN_RETENTION_GRACE_DAYS=1
PASSWORD_RESET_TOKEN_RETENTION_GRACE_DAYS=1
NOTIFICATION_RETENTION_DAYS=180
WEBHOOK_DELIVERY_RETENTION_DAYS=90
REPORT_DOWNLOAD_RETENTION_DAYS=365
AUDIT_LOG_RETENTION_DAYS=90
```

:::caution 값을 낮추면 더 일찍 회수됩니다
자동 정리 작업은 되돌릴 수 없습니다 — 회수된 행은 사라집니다. [스캔 보존](./scan-retention.md#retention-policy-variables)이 그 세 키에 주는 안내와 같습니다. 먼저 값을 올려 며칠 동안 디스크를 관찰한 뒤 낮춥니다.
:::

## 감사 로그 보존만 수동으로 남긴 이유 {#audit-log-retention-why-this-one-stays-manual}

`audit_logs`는 **데이터베이스 계층에서 append-only로 강제**됩니다. 마이그레이션 `0012`가 이 테이블에 대한 `UPDATE`·`DELETE`·`TRUNCATE` 전부에서 오류를 내는 트리거를 붙였습니다. [감사 로그 → 스키마](./audit-log.md#schema)를 봅니다. 이것은 의도적인 컴플라이언스 통제입니다. 사람이 지켜보지 않는 작업이 컴플라이언스 이력을 조용히 대량 삭제할 수 있다면, 이 트리거가 보장하려는 "사람이 책임지고 결정한다"는 성질 자체가 사라집니다. 자동 보존 정리는 이 통제를 약화시키지 않습니다.

대신 매일 도는 beat(`trustedoss.audit_log_retention_report`)가 [문서화된 수동 삭제](./audit-log.md#retention) 세션을 열기 전에 운영자가 알아야 할 질문에 답합니다. **지금 실제로 지워도 안전한 행이 몇 건인가**입니다. 다음 두 조건을 모두 만족하는 행만 셉니다.

1. 이미 로그 수집기로 전달된 행 — [연속 반출](./audit-log.md#continuous-export)의 커서 위치이거나 그보다 앞선 행.
2. `AUDIT_LOG_RETENTION_DAYS`보다 오래된 행.

아직 반출되지 않은 행은 나이와 무관하게 절대 세지 않습니다. 그 행은 해당 컴플라이언스 기록의 유일한 사본이고, 이 리포트는 그 사본이 밖으로 나가기 전에 누군가 지우는 일이 없도록 만들어졌습니다. `AUDIT_EXPORT_URL`을 설정하지 않았다면 리포트는 항상 0을 반환합니다. 아무것도 반출한 적이 없는 조직은, 이 신호를 기준으로는 지워도 되는 행 자체가 없기 때문입니다.

<!-- docs-uat: id=data-retention-audit-log-report kind=shell ctx=host tier=manual waiver=log-grep-illustrative-no-deterministic-assertion -->
```bash
docker-compose logs --tail=50 worker-default \
  | grep audit_log_retention_report_done
```

이 로그 줄에는 `ready_to_purge`와 `retention_days`가 담깁니다. `ready_to_purge`가 유지보수 시간을 잡을 만큼 크다면, 실제 삭제는 [감사 로그 → 보존](./audit-log.md#retention)에 적힌 2인 운영자 절차를 따릅니다.

## 게이트 판정 {#gate-verdicts}

포털은 커밋마다 정한 빌드 게이트 판정을 `gate_verdicts`에 저장합니다. 나중에 코드 호스트에 무엇을 왜 알렸는지 보여 주기 위해서입니다. 한 행에는 다음이 들어 있습니다.

- 프로젝트, 커밋(`commit_sha`, 소문자 16진수 40자리 또는 64자리. 대문자로 받은 커밋은 소문자로 저장합니다), 상태 이름. 상태 이름은 `bomlens-portal/<project-slug>`이고, 같은 저장소의 다른 프로젝트가 이미 그 이름을 예약했으면 프로젝트 id의 앞 16진수 여덟 자리를 덧붙이며, 그 이름도 쓰이고 있으면 자릿수를 늘립니다. ASCII이며 255자를 넘지 않습니다. 이름은 처음 요청될 때 그 프로젝트 몫으로 예약되고, slug가 바뀌어도 그 뒤로 바뀌지 않습니다. 한 저장소의 두 프로젝트가 같은 이름을 함께 쓰는 일은 없습니다. 프로젝트의 clone URL이 다른 저장소로 바뀌면 새 저장소에서 이름을 다시 예약하고(새 저장소에서 비어 있으면 원래 이름), 이전 예약은 이력으로 남깁니다.
- 판정을 정한 때의 게이트별 결과(상태, 판정, 건수, 적용된 정책, 사유 코드), 전체 판정(`pass`, `fail`, `pending`), 호스트에 게시하는 상태(`success`, `failure`, `pending`, `error`).
- 근거: 게이트별 결과가 가리키는 모든 스캔과 보안 검사 실행. 모두 판정의 프로젝트에 속해야 하고, 스캔은 판정 하나에 하나까지입니다. 그 밖에 커밋을 알게 된 경로(`sha_source`. CI가 보고한 커밋이면 `caller`), 결과를 해제한 예외. 이미 지워진 스캔이나 실행을 가리키는 판정은 그 id를 게이트별 결과에만 남기고 저장합니다.
- 전달 기록: 사용한 연결이나 앱 자격, 호스트가 상태를 받았는지와 그 시각, 호스트 응답 코드, 시도 횟수, 게시에 쓴 호스트 계정.
- 판정을 요청한 주체(사용자나 API 키. 포털이 다시 평가한 판정은 둘 다 비어 있습니다)와 시각.

프로젝트, 커밋, 상태 이름마다 한 행만 머리 판정, 곧 지금 유효한 판정입니다. 새 판정은 한 트랜잭션 안에서 머리 판정을 대신하고, 이전 판정은 이력으로 남습니다. 게이트별 결과는 32개, 256KiB까지이고, 판정 하나에 실행 id는 500개, 예외 id는 1000개까지입니다. 이보다 큰 입력은 거부합니다.

보존 정리는 판정을 두 가지로 다룹니다.

- **근거.** 머리 판정이 `GATE_VERDICT_REPOST_WINDOW_DAYS`(기본 30일)보다 새것인 동안에는 [스캔 보존](./scan-retention.md)과 [보안 검사 보존](./security-check-uploads.md)이 그 판정이 가리키는 스캔과 실행을 나이와 상관없이 지우지 않습니다. 한 커밋을 여러 ref로 물었으면 ref마다 판정에 쓴 스캔이 모두 해당합니다. 게이트별 건수나 사유, 적용 방식만 달라져 저장한 판정은 이전 판정의 기간을 이어받으므로, 이런 변경으로 근거를 더 오래 붙잡지는 않습니다. 기간이 지나면 판정의 게이트별 결과만 남고, 근거는 보존 정리가 원래 지울 때 지워집니다. 근거가 사라진 판정은 상태를 그대로 유지합니다. `success`로 바뀌지 않으며, 스캔이나 실행이 없어졌거나, 보존 정리가 실행의 결과를 지웠거나, 적용되는 게이트가 있는데 근거를 하나도 가리키지 않는 `success` 판정은 포털이 저장을 거부합니다. 판정을 저장하는 중에 보존 정리가 돌면 그 판정의 근거는 지우지 않고, 보존 정리가 근거를 지우는 중에 저장한 판정은 근거가 없어진 것으로 봅니다.

  사람이 직접 지운 스캔은 기간 안이어도 지워집니다. 머리 판정은 상태와 게이트별 결과를 그대로 유지하고, 포털이 스스로 다시 게시하지 않습니다. 그 커밋을 다음에 평가할 때 새 판정을 정합니다.
- **행.** 매일 도는 작업(`trustedoss.gate_verdict_retention`, 04:20 UTC)이 `AUDIT_LOG_RETENTION_DAYS`보다 오래된 판정을 지우고, 지운 행마다 감사 로그 행을 남깁니다. 머리 판정은 `GATE_VERDICT_REPOST_WINDOW_DAYS`보다도 오래됐을 때만 지웁니다. 그때는 근거를 붙잡지 않고 다시 게시되지도 않기 때문입니다. 커밋을 물은 ref의 목록은 마지막 판정과 함께 지워지므로, 그 뒤에 같은 커밋을 다시 물으면 목록을 새로 시작합니다. `0`이면 모두 남깁니다. 판정을 만든 기록도 감사 로그에 남아 있습니다. 그룹을 지우면 그 프로젝트들의 판정도 함께 지워지고, 프로젝트마다 지운 판정 수를 감사 로그 한 행에 남깁니다.

저장된 판정이 없으면 이 규칙은 아무것도 바꾸지 않습니다. 스캔 보존과 보안 검사 보존은 이전과 똑같은 행을 지웁니다.

[배포 기록](../reference/deployment-records-api.md)도 같은 행 규칙을 따릅니다. 매일 도는 작업(`trustedoss.deployment_record_retention`, 04:25 UTC)이 서비스, 프로젝트, 환경이 같은 새 기록으로 대체되었고 `AUDIT_LOG_RETENTION_DAYS`보다 오래된 기록을 지우고, 지운 기록마다 감사 로그 행을 남깁니다. 현재 기록은 아무리 오래되어도 남깁니다. `0`이면 모두 남깁니다. 배포 기록은 스캔을 붙잡지 않습니다. 보존 정리가 보고된 스캔을 지울 수 있고, 그러면 새 기록이 보고될 때까지 그 기록은 아무 스캔도 가리키지 않습니다.

## 소스 매칭에 대한 결정 {#source-match-decisions}

[소스 매칭](./source-matching.md)에 대해 사람이 내린 결정은 [스캔의 소스 파일](./scan-retention.md)과 함께
6시간마다 정리합니다. 바꾸는 설정은 없습니다.

| 대상 | 보존 기간 |
|---|---|
| 매칭의 파일과 목록 | 브랜치마다 가장 최근 매칭의 것을 남깁니다. 이전 것은 새 매칭으로 대체되고 30일 뒤에 지우며, 전체가 5 GiB를 넘으면 더 일찍 지웁니다 |
| 결정과 사유, 결정한 사람 | 프로젝트가 있는 동안 |
| 효력을 가진 적이 없는 미리보기 | 끝나고 30일 뒤에 결정과 목록을 지웁니다. 무엇에 대한 미리보기였고 어떻게 끝났는지는 남습니다 |
| 새 결정으로 대체된, 확정했던 결정 | 프로젝트가 있는 동안 모두 남깁니다. 끝난 스캔을 이 결정으로 판정했기 때문입니다 |

## 정상 동작 확인

<!-- docs-uat: id=data-retention-verify-expired-token kind=manual tier=manual -->
1. 만료된 refresh token을 하나 만듭니다. 로그인한 뒤 `psql`로 그 행의 `expires_at`을 과거로 바꿉니다(테스트 전용 단계이고, 이를 위한 API는 없습니다). 다음 `auth-token-retention-daily` 틱(또는 `docker-compose exec worker-default celery -A tasks.celery_app call trustedoss.auth_token_retention` 수동 호출) 뒤에는 그 행이 사라지고, `SELECT count(*) FROM refresh_tokens WHERE id = '<id>'`는 `0`을 반환합니다.
<!-- docs-uat: id=data-retention-verify-fresh-notification kind=manual tier=manual -->
2. 알림을 하나 트리거한 뒤(어떤 스캔이든 완료되면 발생합니다) `/notifications`에 여전히 보이는지 확인합니다. 정리 작업은 `NOTIFICATION_RETENTION_DAYS`보다 오래된 행만 건드리므로 방금 만든 알림은 영향받지 않습니다.
<!-- docs-uat: id=data-retention-verify-report-skipped kind=manual tier=manual -->
3. `AUDIT_EXPORT_URL`을 설정하지 않은 상태에서 `docker-compose exec worker-default celery -A tasks.celery_app call trustedoss.audit_log_retention_report`를 직접 실행하고, `worker-default` 로그의 줄이 `status=skipped`와 `ready_to_purge=0`을 보이는지 확인합니다.

## 문제 해결

:::info 먼저 확인할 로그
`docker-compose logs --tail=200 worker-default | grep -E 'auth_token_retention_done|operational_retention_done|audit_log_retention_report_done'` — 각 정리 작업의 테이블별 삭제 건수, 또는 감사 리포트의 `ready_to_purge`. 정리 작업은 `beat`가 아니라 작업자가 실행합니다. dev compose에서는 작업자가 `celery-worker`입니다.
:::

### 회수될 것으로 기대한 행이 아직 남아 있다

`refresh_tokens`·`password_reset_tokens`라면 `expires_at`을 직접 확인합니다. 정리 작업은 사용 여부나 폐기 여부를 보지 않고 자신의 만료 시각과 유예 기간만 봅니다. 발생 시각 기준인 나머지 세 테이블이라면 그 행의 `created_at`(`webhook_deliveries`는 `received_at`)이 실제로 설정된 기간을 지났는지 확인합니다. 한 시간 전에 생긴 행은 90일 정책으로 회수되지 않습니다.

### 테이블이 큰데도 `ready_to_purge`가 계속 `0`이다

`AUDIT_EXPORT_URL`을 설정하지 않았거나([위](#audit-log-retention-why-this-one-stays-manual) 참고, 이 경우 리포트는 항상 0을 반환합니다), 반출 커서가 아직 따라잡지 못한 상태입니다. [감사 로그 → 연속 반출](./audit-log.md#continuous-export)에서 설명하는 반출 커서의 `rows_exported`와 `last_run_at`을 확인합니다.

## 함께 보기

- [스캔 보존](./scan-retention.md) — 같은 모델을 `scans` 테이블에 적용한 문서
- [감사 로그](./audit-log.md) — 스키마, 불변성 트리거, 연속 반출, 수동 삭제 절차
- [디스크·상태](./disk-and-health.md) — 워크스페이스 산출물 정리
- [환경변수 → 운영 데이터 보존](../reference/env-variables.md#operational-data-retention)
