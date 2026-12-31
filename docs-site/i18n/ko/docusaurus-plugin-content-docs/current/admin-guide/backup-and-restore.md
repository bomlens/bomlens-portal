---
id: backup-and-restore
title: 백업과 복원
description: 자동 백업 스케줄링, 수동 스냅샷 생성, 알려진 정상 백업 디렉터리에서 복원합니다.
sidebar_label: 백업·복원
---

# 백업과 복원

포털은 두 스크립트를 제공합니다 — `scripts/backup.sh`와 `scripts/restore.sh`. PostgreSQL 데이터베이스와 workspace 볼륨이라는 두 상태 산출물을 다루며, 백업 시점의 Alembic head를 기록한 manifest를 함께 둡니다.

:::note 대상 독자
호스트 `sudo` 권한 보유 `super_admin`. `pg_dump`, `tar`, `cron`에 익숙해야 합니다.
:::

## 백업 내용

이 릴리스에는 두 디렉터리 명명 형식이 공존합니다.

- **CLI 레거시** — `backups/YYYY-MM-DD-HHMMSS/` (`scripts/backup.sh`와 아래 예시에서 사용).
- **UI / Celery** — `backups/(auto|manual)-YYYYMMDDTHHMMSSZ/` (`apps/backend/tasks/backup.py`와 `/admin/backup` 페이지에서 사용 — prefix가 일일 Celery Beat 잡인지 운영자 클릭인지를 표시). [백업 트리거](#백업-트리거) 섹션이 언급하는 `auto-` 보존 정리는 이 prefix를 키로 동작합니다.

Compose 설치에서는 두 형식이 저장되는 위치도 다릅니다.

| 만든 주체 | 저장 위치 | 형식 |
|---|---|---|
| `scripts/backup.sh`(호스트에서 실행) | `docker-compose.yml`과 같은 위치의 `backups/` 디렉터리 | CLI 레거시 |
| 일일 Celery Beat 작업과 `/admin/backup` 페이지 | 이름 있는 볼륨 `backups-data`(컨테이너의 `/opt/trustedoss/backups`) | UI / Celery |

호스트의 `backups/`에는 일일 백업과 UI 백업이 들어 있지 않습니다. 이 백업을 호스트 밖으로 옮기려면 먼저 볼륨에서 꺼내야 하며, 방법은 [호스트 외부 저장](#호스트-외부-저장)에 있습니다.

두 형식은 같은 파일(`postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz`, `manifest.json`)을 담으며 복원할 때 서로 호환됩니다. 복원 스크립트와 UI 복원 엔드포인트가 둘 다 받습니다.

```
backups/2026-05-09-030000/
├── postgres.sql.gz     # pg_dump --clean --if-exists | gzip
├── workspace.tar.gz    # 스캔 작업 공간(컨테이너의 /workspace)
├── security-checks.tar.gz  # 업로드한 보안 검사 결과의 정리본
└── manifest.json       # 타임스탬프, 릴리스, alembic head, db 크기, workspace 경로
```

- **`postgres.sql.gz`** — `--clean --if-exists` 포함 전체 논리적 덤프. 재적용 시 객체를 drop+recreate한 후 데이터 재삽입.
- **`workspace.tar.gz`** — compose가 `/workspace`에 마운트하는 것. `workspace` 이름 볼륨이며, override 파일로 [호스트 디렉터리를 가리키게](./disk-and-health.md#workspace-host-directory) 할 수 있습니다. `.git` 디렉터리는 넣지 않습니다. 실행 중인 스캔은 클론 토큰을 `.git/config`에 두기 때문입니다. 실행 중인 스캔에 있는 엔진용 Maven·Gradle 설정 파일의 복사본도 넣지 않습니다. `backup.sh`는 이것을 backend 컨테이너를 거쳐 읽으므로 backend가 실행 중이어야 합니다. backend가 멈춰 있으면 데이터베이스만 백업되고 매니페스트에 `has_workspace: false`가 기록됩니다. 아카이브 최상위에는 `workspace/` 디렉터리 하나가 있습니다. 스캔별 소스 클론(`<scan_id>/source/`), scancode 라이선스 탐지 출력(`<scan_id>/scancode/scancode.json`), cdxgen SBOM 캐시(`<scan_id>/cdxgen/`), 프로젝트별 최근 서명 스캔의 서명된 SBOM과 서명(`sbom-signatures/`)을 포함.
- **`security-checks.tar.gz`**: [보안 검사 결과 업로드](./security-check-uploads.md)의 정리본입니다. 아직 처리하지 않은 업로드가 있는 `incoming/` 디렉터리는 비밀 값이 들어 있을 수 있어 담지 않습니다. UI와 일일 작업에서 시작한 백업은 `worker-security-check`가 실행합니다.
- **`manifest.json`** — `timestamp`, `portal_version`(백업을 만든 릴리스, 0.32.0부터 기록), `alembic_head`(데이터베이스 스키마), `db_size`, `workspace_path`, `has_workspace`, `has_security_checks`와 파일별 SHA-256 체크섬. 복원 스크립트는 무엇이든 바꾸기 전에 파일을 체크섬과 대조하며, [자기보다 새 스키마는 거절](#더-새-릴리스에서-만든-백업)하고, 복원 뒤에 `alembic_head`를 라이브 상태와 비교합니다.

`backup.sh`는 덤프에 포털이 저장한 모든 자격 증명이 들어 있으므로 파일을 소유자만 읽을 수 있게 씁니다(파일 `0600`, 디렉터리 `0700`).

포털은 `.env`(비밀값 포함 — 별도 비밀 관리 도구로 보관)와 Traefik의 ACME 상태(Let's Encrypt가 몇 분 내 재발급)는 백업하지 **않습니다**.

## 복구 목표(RPO/RTO) {#recovery-objectives}

<strong>RPO(Recovery Point Objective)</strong>는 이 릴리스가 주기적인 논리 백업만 제공하고 WAL 아카이빙이나 시점 복구(PITR)는 없어서, 지속적 복제가 아니라 백업 주기로 결정됩니다.

- 추가 설정 없이 기본으로 도는 백업은 Celery Beat의 일일 잡(00:00 UTC)뿐입니다. 최악의 경우 다음 예정 백업 직전 시점까지, 즉 RPO는 최대 24시간에 조금 못 미칩니다.
- [cron 레시피](#자동-백업-스케줄링)를 쓰기 부하와 `pg_dump` 소요 시간이 감당할 수 있는 간격으로 추가하면 RPO는 그 간격만큼 좁아집니다(예: 매시간 cron이면 RPO ≤ 1시간).

**PITR을 도입하지 않은 이유.** WAL을 계속 아카이빙하면 RPO를 0에 가깝게 낮출 수 있지만, 이는 아카이브 대상·별도 보존 정책·다른 복원 절차가 필요한 새로운 인프라이고, 새 데이터 저장소에는 명시적이고 문서화된 이유가 필요합니다. 지금까지 그런 필요는 기록된 적이 없습니다. 쓰기 부하가 낮은 배포라면 운영자가 원하는 간격으로 `cron`이 `backup.sh`를 돌리는 것만으로도 RPO를 0에 임의로 가깝게 만들 수 있고, 그보다 더 촘촘한 RPO가 필요하다는 요구도 아직 없었습니다. 이는 빠뜨린 것이 아니라 지금 시점에 의도적으로 선택한 트레이드오프입니다 — "`backup.sh`를 허용된 점검 시간을 넘지 않는 선에서 얼마나 자주 돌릴 수 있는가"보다 더 촘촘한 RPO가 실제 배포에서 필요해지면 다시 검토합니다.

**RTO(Recovery Time Objective).** docker-compose 개발 스택(12코어·18GB 호스트)에서 `python -m scripts.seed_demo`로 데모 데이터셋(프로젝트 10개, 데이터베이스 약 12MB)을 채운 뒤 처음부터 끝까지 직접 측정했습니다.

| 단계 | 측정값 |
|---|---|
| `scripts/backup.sh`(DB만 — 이 실행에는 tar로 묶을 workspace가 없었음) | 2초(압축 덤프 36KB) |
| `scripts/restore.sh --confirm`(앱 컨테이너 중지 → DB 복원 → 전체 스택 `up -d` → health 확인) | 33초 |
| 백엔드가 정상 응답을 재개하기까지 | +3초 |

이 데모 규모 데이터베이스를 복원하고 전체 스택을 다시 띄우는 데 처음부터 끝까지 **약 36초**(복원 33초와 백엔드 응답까지 3초)가 걸렸습니다. 이 값은 복원 절차 자체의 실측 하한선입니다 — 이 데이터 크기에서는 컨테이너 중지·기동 오버헤드가 지배적이고, `pg_dump`/`pg_restore` 소요 시간은 실제 데이터베이스 크기에 비례해 늘어납니다. 그러므로 수 GB 규모 `postgres.sql.gz`를 복원해야 하는 운영 환경은 이 수치보다 비례해서 더 오래 걸립니다.

아래 [재해 복구 런북](#재해-복구-런북)은 이 복원 단계 위에 호스트 프로비저닝, DNS, 호스트 외부 저장소 다운로드 시간을 더합니다. 이 부분은 운영자 자신의 인프라와 네트워크에 달려 있어 이 저장소가 일반적으로 잴 수 있는 값이 아닙니다 — 어떤 고정된 수치를 보장으로 받아들이기보다 자신의 실제 프로비저닝·전송 시간에 맞춰 예산을 잡으세요.

## 수동 백업 실행

스크립트는 `-f` 없이 실행한 `docker-compose`와 같은 compose 파일을 씁니다. `docker-compose.yml`에, 있으면 `docker-compose.override.yml`([사설 CA](./private-ca.md)를 마운트하는 곳)을 더합니다. `.env`나 셸에 `COMPOSE_FILE`이 있으면 그 파일들을 씁니다.

<!-- docs-uat: id=backup-manual kind=shell ctx=host tier=nightly waiver=backup-restore-roundtrip-executed-by-install-uat -->
```bash
bash scripts/backup.sh
```

출력:

```text
Backup → backups/2026-05-09-030000

✓ wrote backups/2026-05-09-030000/postgres.sql.gz (12M)
✓ wrote backups/2026-05-09-030000/workspace.tar.gz (840M)
✓ wrote backups/2026-05-09-030000/manifest.json (alembic head = 0145)

Backup complete
  backups/2026-05-09-030000
```

스크립트는 종료 시점에 `BACKUP_RETENTION_DAYS`(기본 7)보다 오래된 백업을 정리합니다. `--no-prune`으로 정리 생략 가능.

## Admin UI로 수동 백업

브라우저를 선호하는 운영자라면 `/admin/backup`이 셸을 쓰지 않고도 같은 백업·복원 흐름을 쓸 수 있게 합니다.

![갓 설치된 환경의 Admin 백업 페이지. 동작 버튼은 페이지 머리글에 있고, 첫 백업이 만들어지기 전까지 목록 자리에 빈 상태 안내가 나옵니다](/img/screenshots/admin-backup-list.png)

동작 버튼은 페이지 머리글에 있습니다. **새로 고침**, **파일 업로드 및 복원…**, 그리고 오른쪽 끝의 주 버튼 **지금 수동 백업 실행** 순서입니다. 목록 표는 여섯 열로 이루어집니다. **이름**, **종류**, **생성**, **크기**, **DB 리비전**, **작업**입니다. 갓 설치된 환경에서는 표 대신 빈 상태 안내(*"아직 백업이 없습니다"*)가 나옵니다. 수동 백업을 실행하거나 야간 자동 작업을 기다리면 됩니다.

### 백업 트리거

1. `/admin/backup`을 엽니다(관리자 사이드바 → **백업**).
2. **지금 수동 백업 실행**을 클릭합니다. 버튼은 `super_admin` 전용입니다.
3. 포털이 Celery 태스크를 큐에 넣고 *"수동 백업이 큐에 등록되었습니다."* 알림을 보여 줍니다. 이 화면에는 진행 막대와 상태 열이 없습니다. 새 행이 보일 때까지 **새로 고침**을 누릅니다.
4. 실행이 끝나면 행의 **작업** 열에 **다운로드** 버튼이 있습니다.

![Admin 백업 — 수동 트리거 직후 표시되는 toast 알림](/img/screenshots/admin-backup-trigger-toast.png)

각 행에는 이름, 종류(Celery Beat가 만든 백업은 **자동**, 나머지는 **수동**), 생성 시각, 크기, DB 리비전, 그리고 **다운로드**, **복원**, **삭제** 작업이 있습니다. 자동 백업은 **7일 자동 보존** 정책의 대상이고 시간순으로 정리됩니다. **자동** 표시에 마우스를 올리면 이 내용이 나옵니다. 끝까지 진행되지 않은 백업(실행이 가장 마지막에 쓰는 `manifest.json`이 없는 백업)에는 **미완료** 배지가 붙고 복원할 수 없습니다. 아직 실행 중인 백업에도 끝날 때까지 같은 배지가 보입니다. 수동 백업은 자동 보존 대상이 아니며 **삭제**를 클릭해야만 삭제됩니다.

각 실행의 결과는 감사 로그의 `backup.completed`, `backup.failed`, `backup.restored`, `backup.restore_failed`에서 확인합니다.

### Celery Beat로 스케줄

매일 **00:00 UTC**의 백업이 `apps/backend/tasks/backup.py`에 기본 스케줄되어 있으며 추가 구성이 필요 없습니다. 이 릴리스에서 스케줄은 항상 켜져 있습니다 — 비활성화 env 토글이 없습니다(`BACKUP_DAILY_ENABLED` 스위치는 로드맵 항목). Celery Beat 대신 호스트 측 스케줄러를 선호한다면 자동 백업을 안전망으로 두고 아래 cron / systemd 레시피를 추가하세요 — 두 워크플로는 독립적입니다.

자동 백업이 실패했거나 늦으면 슈퍼 관리자에게 [알리고](./alerting.md#operator-alerts), 다시
완료되면 그때도 알립니다.

### UI에서 Upload + Restore

<strong>파일 업로드 및 복원…</strong>은 이전에 다운로드한 `.tar.gz` 아카이브(이 화면에서 받은 백업, 또는 백업 디렉터리 하나를 직접 묶은 tar)를 받습니다. `scripts/backup.sh`는 아카이브가 아니라 디렉터리를 만들므로 먼저 디렉터리 이름이 최상위에 오도록 묶습니다. 예: `tar -C backups -czf backup.tar.gz 2026-05-09-030000`. 아카이브에는 최상위 디렉터리가 하나만 있어야 하고, 그 안에 `postgres.sql.gz`와 `manifest.json`이 있어야 합니다.

1. 페이지 머리글의 <strong>파일 업로드 및 복원…</strong>을 클릭해 아카이브를 선택합니다. 한도는 업로드 파일 10 GB, 아카이브 안의 파일 하나당 5 GiB, 풀었을 때 전체 50 GiB입니다. 업로드하기 전에 풀었을 때의 크기를 확인하십시오. 한도를 넘는 작업 공간 아카이브는 데이터베이스를 복원한 뒤에 실패합니다. 더 큰 백업은 한도가 없는 Compose의 `scripts/restore.sh`로 복원합니다. 확인 대화상자가 열립니다.
2. 대화상자의 경고를 주의 깊게 읽으세요. 복원은 라이브 데이터베이스와 workspace를 덮어씁니다. 대화상자에는 선택한 파일 이름도 나옵니다.
3. 확인 필드에 **`restore`**(소문자, 정확히 일치)를 입력하세요. 입력이 일치할 때까지 빨간 **복원** 버튼은 비활성화 상태입니다.
4. **복원**을 클릭합니다. **취소**, 닫기 버튼, Escape 키 중 하나를 쓰면 아무것도 업로드하지 않고 대화상자가 닫힙니다.

![경고와 비활성 Restore 버튼이 표시된 복원 확인 대화상자(입력이 일치하면 활성화)](/img/screenshots/admin-backup-restore-modal.png)

타이핑 게이트가 일치하면 파괴적 **복원** 버튼이 활성화됩니다. 아래 스크린샷은 게이트가 풀리는 순간을 포착했습니다 — 입력된 `restore` 토큰, 표시된 경고 패널, 그리고 이제 클릭 가능해진 버튼:

![Admin 백업 — 타이핑 게이트 통과 후 활성화된 Restore 버튼](/img/screenshots/admin-backup-restore-typing-gate-enabled.png)

프론트엔드는 입력된 확인과 함께 명시적으로 `X-Confirm-Restore: yes` 헤더를 폼에 실어 제출하며, 백엔드는 복원 태스크를 큐에 넣기 전에 **헤더와 `super_admin` 역할 모두**를 검증합니다. 누락 또는 불일치 헤더는 <strong>HTTP 412 (Precondition Failed)</strong>와 `type=urn:trustedoss:problem:restore_confirmation_required`, `title="Restore confirmation header missing"`를 가진 problem document로 응답합니다. 412는 RFC 9110 §15.5.13에 부합 — 요청 자체는 well-formed 이며 누락된 것은 파괴적 복원의 사전조건(precondition)입니다. 이중 게이트는 의도된 설계입니다 — 복원은 파괴적이고 되돌릴 수 없습니다.

데이터베이스는 첫 오류에서 멈추는 한 트랜잭션으로 복원하고, 워크스페이스는 그것이 성공한 뒤에만 바꿉니다. 덤프가 손상됐거나 중간에 잘렸거나 SQL 오류가 나면 복원은 실패로 끝나고, 데이터베이스와 워크스페이스는 그대로 남습니다. 이유는 감사 로그(`backup.restore_failed`)에 있습니다.

[더 새 릴리스에서 만든 백업](#더-새-릴리스에서-만든-백업)은 업로드할 때 거절하며 아무것도 복원하지 않습니다. 릴리스가 기록되지 않은 백업이면 대기 안내에 그 사실을 함께 알립니다.

[데이터베이스 역할을 나눈](./hardening.md) 설치는 이 화면에서 복원할 수 없습니다. 포털이 테이블을 소유하지 않은 역할로 실행되므로, 아무것도 바꾸기 전에 복원을 거절하고 써야 할 스크립트를 알려 줍니다. 소유자로 접속하는 [`scripts/restore.sh`](#백업에서-복원)로 복원하십시오. 이 화면이나 매일 도는 작업이 만든 파일에는 권한 부여가 없으므로, 스크립트가 복원 전에 데이터베이스에 있던 실행 역할의 권한을 복원 뒤에 다시 줍니다. 복원과 같은 트랜잭션에서 하므로 중간에 끊겨도 다시 실행할 수 있습니다. 그런 권한이 없는 데이터베이스에는 다시 줄 것이 없어서 스크립트가 아무것도 바꾸지 않고 멈춥니다. 이때는 `IMAGE_TAG`를 백업을 만든 릴리스로 바꾸고, [롤백](../installation/upgrade.md#롤백)처럼 스키마를 비운 뒤 `scripts/upgrade.sh`를 실행하고 나서 복원하십시오.

화면에 *"복원이 큐에 등록되었습니다."*가 나옵니다. 복원하는 동안에는 포털을 쓰지 마십시오. 컨테이너는 다시 시작되지 않습니다. 약 30초 뒤에 다시 로그인하고 감사 로그에서 `backup.restored`를 확인합니다. 복원한 뒤 화면에 오류가 한 번 나오면 페이지를 새로 고치십시오. 백업이 이전 스키마의 것이면 backend 컨테이너를 다시 만들어 데이터베이스를 앞으로 마이그레이션합니다. `docker-compose stop backend`, `docker-compose rm -f backend`, `docker-compose up -d` 순서로 실행합니다.

## 자동 백업 스케줄링

`cron`이 가장 단순한 경로입니다.

<!-- docs-uat: id=backup-cron-schedule kind=shell ctx=host tier=nightly waiver=host-cron-scheduler-config -->
```bash
sudo crontab -e
# Minute Hour DoM Month DoW Command
PATH=/usr/local/bin:/usr/bin:/bin
0 3 * * *  cd /opt/trustedoss-portal && bash scripts/backup.sh >> /var/log/trustedoss-backup.log 2>&1
```

호스트 로컬 시간 03:00에 매일 실행됩니다. 스택의 한가한 시간대로 시간을 조정하세요. `PATH` 줄이 있는 이유는 cron의 기본 `PATH`에 `docker-compose`가 보통 설치되는 `/usr/local/bin`이 없기 때문입니다. `/opt/trustedoss-portal`은 저장소를 클론한 디렉터리로 바꿉니다.

관리형 스케줄러(systemd 타이머)는 아래 [systemd 타이머 레시피](#systemd-타이머-레시피)를 보세요.

## Helm 설치의 백업 {#helm}

이 가이드의 스크립트는 `docker-compose`를 실행하므로 Kubernetes 설치에는 쓸 수
없습니다. Helm 설치에서는 매일 도는 Celery Beat 백업과 `/admin/backup` 페이지로
백업하고, 백업 파일을 저장할 볼륨은 차트가 만듭니다.

**백업이 저장되는 위치.** 차트는 `<release>-trustedoss-backups`라는 PVC를 만들어
`/opt/trustedoss/backups`(`backups.mountPath`)에 마운트하고, `BACKUPS_ROOT`를 이
경로로 설정합니다. 마운트하는 파드는 다음과 같습니다.

- 백엔드. 백업 목록 조회, 다운로드, 삭제를 처리하고, 복원용으로 업로드된
  아카이브를 이 볼륨에 둡니다.
- 백업과 복원 작업을 실행하는 보안 검사 작업자(`worker-security-check`)입니다.

이 파드들이 모두 같은 파일을 봐야 하므로, 노드가 여러 대인 클러스터에서는 스캔
workspace와 마찬가지로 PVC가 `ReadWriteMany`여야 합니다.
`backups.persistence.accessMode`와 `backups.persistence.storageClassName`을 따로
지정하지 않으면 `workspace.persistence`의 값을 그대로 쓰므로, 백업 볼륨은
workspace가 이미 쓰는 클래스에 만들어집니다. 실제로 적용되는 클래스가 클러스터
기본 클래스이고 접근 모드가 `ReadWriteMany`이면 설치 안내문(NOTES)에 경고가
나옵니다.

**업로드로 복원할 때.** ingress-nginx에서는 복원 경로에 별도 상한(10 GiB,
[업로드 크기 상한](../installation/helm.md#upload-limits) 참고)이 있고, 업로드를
백엔드로 바로 전달합니다. 백엔드는 파일을 임시 디렉터리에 쓴 다음 백업 볼륨으로
복사하므로 노드에 아카이브 크기만큼 여유 공간이 필요합니다. 로드 밸런서에 설정된
시간 제한보다 오래 걸리는 업로드는 거기에서 끊깁니다.

**백업 볼륨이 없던 차트에서 업그레이드할 때.** 업그레이드하면 PVC가 새로 생기고,
백엔드와 워커 파드는 이 PVC가 바인딩될 때까지 시작하지 않습니다. 접근 모드와
클래스를 workspace에서 가져오므로, workspace가 바인딩되어 있는 설치라면 백업 PVC도
같은 클래스에 만들어집니다. 업그레이드 전에 다음을 확인합니다. workspace가
`existingClaim`을 쓰면 차트가 그 PVC의 클래스를 알 수 없으므로
`backups.persistence.storageClassName`을 직접 지정합니다. 그 클래스가
`backups.persistence.size` 크기의 볼륨을 하나 더 만들 수 있는지 확인합니다. 직접
만든 저장소를 쓰려면 `backups.persistence.existingClaim`에 지정합니다.

**용량 산정.** 백업 하나에는 압축한 데이터베이스 덤프와 스캔 workspace의 tar가
들어 있어서, 크기가 데이터베이스보다 workspace 크기를 따라갑니다. 매일 만드는
`auto-` 백업은 7개까지 보관하고, 수동 백업은 직접 지울 때까지 남습니다. 대략
(덤프 + workspace) x 8로 잡고 `backups.persistence.size`(기본값 `50Gi`)를
설정합니다.

```yaml
backups:
  persistence:
    storageClassName: nfs-rwx   # 클러스터의 RWX 클래스
    size: 200Gi
    # 미리 만든 PVC를 쓰려면:
    # existingClaim: trustedoss-backups
```

**클러스터 밖으로 백업 복사.** `/admin/backup`에서 백업을 내려받거나, 워커 파드에서
디렉터리를 복사합니다.

<!-- docs-uat: id=backup-helm-copy-off-cluster kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
POD=$(kubectl -n trustedoss get pod -l app.kubernetes.io/component=worker-security-check \
  -o jsonpath='{.items[0].metadata.name}')
kubectl -n trustedoss exec "$POD" -- ls -l /opt/trustedoss/backups
kubectl -n trustedoss cp "$POD:/opt/trustedoss/backups/auto-20260509T000000Z" \
  ./auto-20260509T000000Z
```

**복원.** `/admin/backup`의 <strong>파일 업로드 및 복원…</strong>을 사용합니다. 업로드한
아카이브는 같은 PVC에 놓인 뒤 워커가 복원합니다. 한도는 [UI에서 Upload + Restore](#ui에서-upload--restore)와
같습니다. 업로드 파일 10 GB, 아카이브 안의 파일 하나당 5 GiB, 풀었을 때 50 GiB입니다.
`scripts/restore.sh`는 `docker-compose`를 쓰므로 Helm 설치에는 명령줄 복원이 없습니다.
이 한도를 넘는 백업은 차트로 복원할 수 없습니다.

포털이 [나눈 데이터베이스 역할](./hardening.md)로 실행되는 클러스터는 이 화면에서
복원할 수 없습니다. 백업에는 일반 `pg_dump` 덤프가 들어 있으므로, 소유자 역할로
`psql`을 실행해 복원한 뒤 실행 역할에 권한을 다시 주십시오. `audit_logs`에는
`SELECT`와 `INSERT`만 주고,
`REVOKE ALL ON FUNCTION audit_logs_scrub_pii(uuid) FROM PUBLIC`을 실행합니다.

**삭제.** 차트는 PVC에 `helm.sh/resource-policy: keep` 어노테이션을 붙이므로
`helm uninstall`을 실행해도 백업은 남습니다. 더 이상 필요 없으면 PVC를 직접
삭제하거나 `backups.persistence.keepOnUninstall: false`로 설정합니다.

## 호스트 외부 저장

로컬 백업은 데이터베이스 손상을 보호하지만 호스트 손실은 보호하지 않습니다. 보존 정책의 일부로 백업을 호스트 외부로 이동하세요.

먼저 일일 백업과 UI 백업을 `backups-data` 볼륨에서 호스트의 `backups/` 디렉터리로 꺼냅니다. Compose V1에는 `docker-compose cp`가 없으므로 backend 컨테이너에 `docker cp`를 씁니다.

<!-- docs-uat: id=backup-copy-volume-backups kind=manual tier=manual -->
```bash
docker cp "$(docker-compose ps -q backend)":/opt/trustedoss/backups/. ./backups/
```

`scripts/backup.sh`는 `backups/` 바로 아래 디렉터리 중 `BACKUP_RETENTION_DAYS`(기본 7)일보다 오래된 것을 이름과 상관없이 지웁니다. 볼륨에서 꺼내 온 사본도 지워지므로, 다음 `backup.sh` 실행 전에 호스트 밖으로 동기화하거나 `--no-prune`으로 실행하십시오.

그다음 디렉터리를 동기화합니다. 두 명령 모두 `docker-compose.yml`이 있는 디렉터리에서 실행합니다(예시는 `/opt/trustedoss-portal`).

<!-- docs-uat: id=backup-offhost-s3 kind=shell ctx=host tier=nightly waiver=external-s3-credentials -->
```bash
# 예: AWS S3 야간 동기화(backup.sh 실행 후)
aws s3 sync /opt/trustedoss-portal/backups/ \
  s3://acme-trustedoss-backups/backups/ \
  --exclude "*" --include "*.sql.gz" --include "*.tar.gz" --include "*manifest.json" \
  --storage-class STANDARD_IA
```

다른 대상도 동일: `rclone copy`(Backblaze B2, Wasabi, GCS), `rsync`(NFS / SSH), 기존 백업 에이전트.

## 백업에서 복원

<!-- docs-uat: id=restore-cli kind=shell ctx=host tier=nightly waiver=interactive-hardcoded-dir-roundtrip-covered-by-install-uat -->
```bash
bash scripts/restore.sh backups/2026-05-09-030000
```

확인 프롬프트:

```text
About to restore from backups/2026-05-09-030000
! This will:
!   - REPLACE the current database content
!   - REPLACE the scan workspace (if workspace.tar.gz present)
Continue? [y/N]
```

`y`를 입력하면 진행합니다. 스크립트에서 확인 프롬프트를 건너뛰려면 `--confirm`을 붙입니다(`bash scripts/restore.sh --confirm backups/<디렉터리>`).

스크립트 동작:

1. 모든 파일을 `manifest.json`의 체크섬과 대조하고, 각 아카이브를 끝까지 읽을 수 있는지 확인합니다. 체크섬이 다르거나, 매니페스트에 없는 파일이 있거나, 매니페스트가 기록한 파일이 없거나, 아카이브가 손상됐으면 아무것도 멈추기 전에 여기서 복원을 멈춥니다. 작업 공간 아카이브에 작업 공간 밖으로 풀리는 항목이 있어도 멈춥니다. 절대 경로나 `..` 경로, 하드 링크, 작업 공간 밖을 가리키는 심볼릭 링크, 둘 이상의 최상위 디렉터리가 여기에 해당합니다. 데이터베이스 덤프가 pg_dump가 덤프를 마칠 때 쓰는 줄(`-- PostgreSQL database dump complete`)로 끝나지 않으면, 도중에 끊긴 덤프가 일부만 복원되지 않도록 체크섬 유무와 관계없이 멈춥니다. 매니페스트에 체크섬이 없는 백업(이전 릴리스가 만든 백업)도 복원하며, 체크섬 확인을 건너뛰었다고 알립니다.

   체크섬은 손상을 찾을 뿐 변조를 막지 못합니다. 백업 디렉터리에 쓸 수 있는 사람은 `manifest.json`도 고쳐 쓸 수 있습니다. 백업 디렉터리의 쓰기 권한이 신뢰 경계이므로, 복원해도 되는 사람에게만 주십시오. `/admin/backup`에 올리는 아카이브도 같습니다. 복원은 그 안의 덤프를 `psql`로 실행하므로, 믿을 수 있는 백업만 올리십시오.

   그다음 `alembic_head`를 `IMAGE_TAG`의 backend 이미지가 아는 스키마 버전과 비교하고, [더 새 것](#더-새-릴리스에서-만든-백업)이면 여기서 멈춥니다. 스키마 버전이 기록되지 않은 백업은 비교 없이 복원하며 그 사실을 알립니다. 릴리스가 기록되지 않은 백업도 알려 줍니다.
2. `backend`, `frontend`, `worker-scan`, `worker-default`, `worker-security-check`, `beat`(와 `worker-engine`) 중지. Postgres + Redis 유지. 멈추지 못하면 복원을 여기서 끝내고 데이터베이스는 그대로 둡니다.
3. `postgres.sql.gz`를 라이브 데이터베이스로 복원합니다. 복원은 하나의 트랜잭션으로 실행되고 첫 오류에서 멈춥니다(`pg_dump --clean`이 객체 drop 선행). 0.31.1부터는 덤프를 모두 적용한 뒤에만 커밋하므로, 그 전에 중단된 복원도 롤백됩니다. 문장 하나라도 실패하면 복원 전체가 롤백됩니다. 데이터베이스는 그대로 남고, 스크립트는 0이 아닌 값으로 끝나며, 애플리케이션 컨테이너는 `docker-compose up -d`를 실행할 때까지 멈춰 있습니다.
4. `workspace.tar.gz`를 일회용 backend 컨테이너로 작업 공간 볼륨에 복원합니다. 먼저 같은 볼륨의 임시 디렉터리에 풀고 setuid·setgid 비트를 지운 뒤에 기존 파일을 바꿉니다. 풀기에 실패하면 작업 공간은 그대로 남고, 스크립트는 데이터베이스는 복원됐지만 작업 공간은 복원되지 않았다고 알립니다. 이때는 복원을 다시 실행하세요. 이어서 `security-checks.tar.gz`를 보안 검사 볼륨으로 복원합니다. 최상위 디렉터리 이름이 그 설치의 `WORKSPACE_HOST_PATH`를 따르는 이전 릴리스의 백업도 같은 방식으로 복원됩니다. 백업 시점에 처리를 기다리던 업로드는 원본이 없으므로 해당 실행은 실패로 끝나고 CI 작업이 다시 업로드해야 합니다. 이 파일이 없는 백업을 복원하면 볼륨은 그대로 둡니다.
5. 앱에서 복원할 때와 같이 감사 로그에 복원을 기록합니다(`backup.restored`). 기록에 실패해도 복원은 끝난 것으로 보고 경고만 출력합니다. 이때는 다음 자동 백업이 끝날 때까지 [시스템 상태](./disk-and-health.md)가 자동 백업이 늦었다고 표시할 수 있습니다.
6. 애플리케이션 컨테이너 재시작.
7. 라이브 Alembic head가 `manifest.json`과 일치하는지 검증, 불일치 시 경고.

컨테이너는 `.env`의 `IMAGE_TAG`로 시작합니다. 백업보다 새 릴리스라면 복원한 데이터베이스를 그 릴리스의 스키마로 마이그레이션합니다. `AUTO_MIGRATE=true`(기본값)면 backend가, 데이터베이스 역할을 나눈 설치면 `restore.sh`가 합니다. 이전 릴리스로 돌아가려면 먼저 `IMAGE_TAG`를 바꿉니다. [롤백](../installation/upgrade.md#롤백)을 참고하세요.

성공 시 출력:

```text
✓ artifacts match the checksums in manifest.json
...
✓ database restored
✓ workspace restored
✓ restore recorded in the audit log
✓ application restarted
✓ alembic head matches manifest (0145)

Restore complete
```

:::warning 데이터베이스와 작업 공간은 함께 복원합니다
작업 공간의 파일은 데이터베이스의 행에 딸려 있습니다. 기존 작업 공간을 비어 있거나 더 오래된 데이터베이스에 연결해 포털을 시작하면, 6시간마다 도는 정리 작업이 데이터베이스에 스캔이 없는 업로드 SBOM(`sbom-ingest/`)을 남은 파일로 보고 24시간이 지난 것을 지웁니다. 대개 첫 실행에서 지워집니다. 데이터베이스에 없는 프로젝트의 보존된 스캔 소스도 지워집니다. 데이터베이스를 먼저 복원하거나, 워커를 시작하기 전에 작업 공간을 복사해 두십시오.
:::

### 더 새 릴리스에서 만든 백업

실행 중인 릴리스가 모르는 데이터베이스 스키마를 가진 백업은 더 새 릴리스에서 만든 것입니다. 그대로 복원하면 그 테이블을 쓰지도 마이그레이션하지도 못하는 코드 아래에 놓이므로, `restore.sh`와 `/admin/backup`은 아무것도 바꾸기 전에 멈추고 백업의 스키마와 릴리스를 알려 줍니다.

```text
✗ this backup has database schema 0200 (release 0.40.0), which this portal does not know: its newest is 0151. Nothing was restored. Set IMAGE_TAG in .env to the release that made the backup, or a newer one, and run the restore again.
```

릴리스가 더 새것이어도 스키마가 바뀌지 않았으면 거절하지 않습니다.

## 재해 복구 런북

호스트 전체가 손실되면:

1. **동일 OS·커널·Docker 버전의 대체 호스트 프로비저닝**.
2. 백업을 만든 릴리스로 **포털 설치**(더 새 릴리스는 안 됩니다). 0.32.0부터 만든 백업은 `manifest.json`의 `portal_version`에 릴리스를 기록합니다. 그보다 오래된 백업이라면 잃어버린 호스트의 `IMAGE_TAG`를 다른 비밀 값과 함께 보관해 두십시오. 새 릴리스는 새 스키마를 먼저 만들고, 덤프는 새 표가 참조하는 표를 지우지 못하므로 복원이 실패해 되돌려집니다. 업그레이드는 복원한 뒤에 합니다(6단계). 가능하면 동일 공개 URL을 쓰십시오(DNS를 다시 가리키게 합니다).

   ```bash
   git clone https://github.com/bomlens/bomlens-portal.git
   cd bomlens-portal
   git checkout "v<release>" && bash scripts/install.sh
   ```

   잃어버린 호스트의 릴리스를 모르고 `manifest.json`에 `portal_version`도 없으면, 백업의 `manifest.json`에서 `alembic_head`를 확인하고,
   클론에서 `git checkout` 전에 다음을 실행하십시오. 그 스키마를 쓰는 릴리스가 출력되며, 그중
   가장 새것을 씁니다. 백업보다 오래된 클론이라면 먼저 `git fetch --tags`를 실행하십시오.

   <!-- docs-uat: id=backup-find-release kind=shell ctx=host tier=manual waiver=operator-step-on-a-replacement-host -->
   ```bash
   alembic_head=0145   # 백업의 manifest.json에 있는 alembic_head
   for t in $(git tag --list 'v*' --sort=version:refname); do
     head=$(git ls-tree --name-only "$t" apps/backend/alembic/versions/ |
       sed -n 's#.*/\([0-9]\{4\}\)_.*#\1#p' | sort | tail -1)
     if [ "$head" = "$alembic_head" ]; then echo "$t"; fi
   done
   ```

   3~5단계는 이 폴더(`bomlens-portal`)에서 실행합니다. `docker-compose`와 `restore.sh`가 이 폴더의 파일을 읽습니다.

3. 상태를 깔끔히 교체하기 위해 **스택 중지**:

   ```bash
   docker-compose stop backend frontend worker-scan worker-engine worker-default worker-security-check beat
   ```

   그다음 설치 스크립트가 `.env`에 새로 만든 값을 잃어버린 호스트의 값으로 바꿉니다. 이 값들은 백업에 들어 있지 않으므로 다른 비밀 값과 함께 따로 보관해야 합니다.

   | 값 | 없으면 | 잃어버렸다면 |
   |---|---|---|
   | `API_KEY_HMAC_SECRET` | 모든 API 키가 동작하지 않고(`401`) 다시 발급해야 합니다 | 새 값을 그대로 두고 API 키를 새로 발급합니다 |
   | `GITHUB_APP_ENCRYPTION_KEY`(설정했던 경우) | 저장된 자격 증명(Git, 레지스트리, 웹훅, 소스 매칭 서비스 키, 다중 인증 비밀)을 읽을 수 없습니다 | 새 키를 넣고 자격 증명을 다시 입력합니다. SBOM에 서명한다면 cosign 키 비밀번호도 새 키로 다시 암호화해 `COSIGN_KEY_PASSWORD_ENCRYPTED`를 바꿉니다([운영자 키 설정](../ci-integration/sbom-signature-verification.md#5-운영자-키-설정)의 2번). 2단계 인증은 아래를 보십시오 |
   | `SECRET_KEY` | 모든 사용자가 다시 로그인해야 합니다 | 새 값을 그대로 둡니다 |
   | `AUDIT_HASH_KEY`(설정했던 경우) | 새 감사 로그의 해시가 이전 해시와 맞지 않습니다 | 되살릴 것은 없습니다. 이전 기록은 그대로 읽을 수 있습니다 |
   | `secrets/cosign/`의 파일과 `COSIGN_KEY_PASSWORD_ENCRYPTED`(SBOM에 서명하는 경우) | 검증자가 가진 키로 새 SBOM에 서명할 수 없습니다 | 키 쌍을 새로 만들고 검증자에게 새 공개 키를 줍니다 |

   이전 암호화 키가 없으면 2단계 인증을 켠 사용자는 복구 코드로도 로그인할 수 없습니다.
   로그인할 수 있는 슈퍼 관리자가
   [2단계 인증 해제](./users-and-teams.md#sign-in-recovery)를 합니다. 그런 사람이 없으면 새
   이메일 주소로 [슈퍼 관리자를 하나 더 만들고](./users-and-teams.md#recovering-a-deactivated-super-admin)
   그 계정에서 해제합니다.

   `POSTGRES_PASSWORD`는 새 값을 그대로 둡니다. 새 데이터베이스가 그 값으로 만들어졌습니다. 되돌린 값은 5단계에서 컨테이너를 다시 만들 때 적용됩니다.

4. 호스트 외부 저장소에서 클론의 `backups/` 폴더로 **백업 복사**. 이 예시는 이 호스트에 AWS CLI와 그 버킷을 읽을 수 있는 자격 증명이 필요합니다.

   ```bash
   aws s3 cp s3://acme-trustedoss-backups/backups/2026-05-09-030000 \
     backups/2026-05-09-030000 --recursive
   ```

5. **복원**:

   ```bash
   bash scripts/restore.sh backups/2026-05-09-030000
   ```

6. 백업보다 새 릴리스를 운영하려면 **업그레이드**합니다. [업그레이드 가이드](../installation/upgrade.md)를 따르면 복원한 데이터베이스가 앞으로 마이그레이션됩니다.

7. 원래 슈퍼 관리자로 **로그인**. 프로젝트·스캔·감사 로그 검증.

5단계(복원 자체)만 직접 측정한 값이 있습니다 — 위 [복구 목표(RPO/RTO)](#recovery-objectives)를 참고하세요(데모 규모 기준 약 36초, 데이터베이스 크기가 커지면 비례해서 늘어남). 1~2단계(대체 호스트 프로비저닝, 포털 설치)와 4단계의 다운로드는 각 운영자의 인프라와 네트워크에 달려 있어 이 저장소가 근거를 가지고 수치를 매길 수 있는 부분이 아닙니다 — 고정된 합산치 대신 실제 프로비저닝·전송 시간에 맞춰 예산을 잡으세요.

## Forward-only 마이그레이션과 복원 {#forward-only-migrations-and-restore}

포털은 `alembic downgrade`를 지원하지 않습니다. **이전** 백업이 직접 소비할 수 없는 상태로 마이그레이션이 스키마를 둔 새 릴리스로 업그레이드한 경우, 복원 스크립트의 manifest 체크가 경고합니다.

```text
! alembic head mismatch. expected=0145 current=0116
! Run: docker-compose -f docker-compose.yml exec backend alembic upgrade head
```

해결: 복원된 데이터베이스는 **이전** head이고 현재 컨테이너 코드는 **새** head입니다. 두 옵션:

1. **코드를 롤백** — 업그레이드 가이드의 [롤백](../installation/upgrade.md#롤백) 절을 따릅니다. `backup`에는 이 백업의 디렉터리를, `<previous-version>`에는 이 백업을 만든 릴리스를 넣습니다. `IMAGE_TAG`만 바꾸고 `scripts/restore.sh`를 실행하지 마십시오. 더 새로운 릴리스가 이미 복원된 데이터베이스를 마이그레이션했고, 덤프는 더 새로운 테이블이 의존하는 테이블을 지울 수 없으므로 복원이 실패하고 되돌려집니다. 롤백 절은 스키마를 먼저 비웁니다. [데이터베이스 역할을 나눈](./hardening.md) 설치에서 권한이 들어 있지 않은 백업(매일 도는 작업이나 `/admin/backup`이 만든 것)을 쓰면, 스키마를 비운 뒤 `scripts/restore.sh`보다 `scripts/upgrade.sh`를 먼저 실행하십시오.
2. **Forward 마이그레이션 재적용** — 복원된 데이터베이스에서 `alembic upgrade head`. Forward-only 데이터 마이그레이션은 멱등이라 깔끔히 재실행되어야 합니다. **스테이징에서 먼저 테스트하세요.**

사고 복구 시 옵션 (1) 권장, 의도된 계획 단계에서만 옵션 (2) 권장.

<span id="암호화된-백업"></span>

## 암호화된 백업 {#encrypted-backups}

덤프는 평문 SQL입니다. 저장 시 암호화:

<!-- docs-uat: id=backup-encrypt-gpg kind=shell ctx=host tier=nightly waiver=encrypt-at-rest-variant-needs-gpg-and-shred -->
```bash
bash scripts/backup.sh
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/postgres.sql.gz
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/workspace.tar.gz
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/security-checks.tar.gz
shred -u backups/2026-05-09-030000/{postgres.sql.gz,workspace.tar.gz,security-checks.tar.gz}
```

이 방법은 `scripts/backup.sh`가 만든 백업에 적용됩니다. 매일 도는 작업과 `/admin/backup` 화면은 `backups-data` 볼륨에 평문 파일을 쓰며 여기서는 암호화되지 않으므로 볼륨 자체를 보호하십시오. 복원할 때는 먼저 파일마다 복호화하고(`gpg --output backups/<디렉터리>/postgres.sql.gz --decrypt backups/<디렉터리>/postgres.sql.gz.gpg`, 나머지 두 파일도 같게) 그다음 표준 복원 흐름을 따릅니다. 분기별로 복호화 경로를 테스트하세요.

## systemd 타이머 레시피 {#systemd-타이머-레시피}

cron 대신 systemd 타이머를 선호한다면:

```ini
# /etc/systemd/system/trustedoss-backup.service
[Unit]
Description=BomLens Portal nightly backup

[Service]
Type=oneshot
WorkingDirectory=/opt/trustedoss-portal
ExecStart=/usr/bin/env bash scripts/backup.sh
StandardOutput=journal
StandardError=journal

# /etc/systemd/system/trustedoss-backup.timer
[Unit]
Description=BomLens Portal nightly backup timer

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

활성화:

<!-- docs-uat: id=backup-systemd-enable kind=shell ctx=host tier=nightly waiver=host-systemd-timer -->
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now trustedoss-backup.timer
```

## 정상 동작 확인

백업 후:

<!-- docs-uat: id=backup-verify-dir kind=manual tier=manual -->
1. `backups/` 아래 새 디렉터리에 예상한 네 파일(`postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz`, `manifest.json`)이 존재.
<!-- docs-uat: id=backup-verify-manifest kind=manual tier=manual -->
2. `manifest.json`이 JSON으로 디코드되며 비어 있지 않은 `alembic_head`를 포함.
<!-- docs-uat: id=backup-verify-gzip kind=manual tier=manual -->
3. `gunzip -t backups/.../postgres.sql.gz` 성공(gzip 무결성 체크).

복원 후:

<!-- docs-uat: id=restore-verify-signin kind=manual tier=manual -->
1. 백업 시점의 자격증명으로 포털에 깔끔히 로그인.
<!-- docs-uat: id=restore-verify-counts kind=manual tier=manual -->
2. 프로젝트 수·스캔 수·감사 로그 행 수가 예상과 일치.
<!-- docs-uat: id=restore-verify-health kind=manual tier=manual -->
3. **/admin/health**가 모두 녹색.

## 트러블슈팅

:::info 먼저 확인할 로그
- `docker-compose logs --tail=500 beat | grep daily-auto-backup` — beat 스케줄러가 예정대로 태스크를 발사했는가?
- `docker-compose logs --tail=2000 worker-security-check | grep "backup\."`: 태스크 결과(completed / failed / pruned / restored).
- `GET /v1/admin/backup` API: 디스크에 있는 백업(최신순)과 각각의 `complete` 여부. `pg_dump`에서 실패한 실행은 여기에 남지 않습니다.
:::

### `pg_dump`가 권한 거부 오류

스크립트는 postgres 컨테이너 안에서 `pg_dump`를 실행합니다 — 호스트 권한 문제는 없어야 합니다. `.env`의 `POSTGRES_USER`가 라이브 사용자와 일치하는지 확인:

<!-- docs-uat: id=backup-troubleshoot-roles kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose exec postgres \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\du"'
```

### 복원이 "checksum mismatch"나 "is damaged"로 멈출 때

백업 디렉터리의 파일이 백업이 쓴 파일과 다르거나, 복사하다 잘렸습니다. 아무것도 멈추거나 바뀌지 않았습니다. 호스트 외부 저장소에서 백업을 다시 복사한 뒤 재실행하세요.

### "the database restore failed and was rolled back"

`psql`이 오류를 만나 복원 전체를 되돌렸으므로 데이터베이스는 복원 전 그대로입니다. 오류 내용은 이 메시지 위에 출력됩니다. 흔한 원인은 이후 릴리스의 새 스키마 위에 백업을 복원한 경우입니다. 스키마를 먼저 비우는 [롤백](../installation/upgrade.md#롤백) 절차를 따르세요. 애플리케이션 컨테이너는 멈춰 있으며, `docker-compose up -d`를 실행하면 바뀌지 않은 데이터베이스로 다시 시작합니다.

### "the psql of another restore still runs"

0.31.1부터 `restore.sh`가 확인하는 항목입니다. 이 설치의 다른 복원이 쓰는 `psql` 컨테이너를 발견해, 아무것도 멈추거나 바꾸지 않고 끝났습니다. 그 복원이 끝날 때까지 기다리세요.

Ctrl+C를 눌렀거나 터미널이 닫혀 그 복원이 중단됐다면, 실행 중인 문장이나 잠금 대기가 끝난 뒤 `psql`이 변경을 되돌리고 컨테이너도 종료됩니다. 종료된 컨테이너는 다음 `restore.sh`가 지웁니다. 컨테이너가 계속 남아 있으면 메시지에 나온 ID로 지우세요: `docker rm -f <container id>`. 컨테이너를 지워도 데이터베이스 세션은 그 문장이나 대기가 끝날 때까지 남을 수 있으며, 다음 복원은 그 세션이 끝나기를 기다립니다.

거의 같은 순간에 시작한 두 복원은 이 검사로 막지 못합니다. 복원은 한 번에 하나만 시작하세요.

### Workspace 단계에서 복원 중단

이 시점에는 데이터베이스 복원이 이미 끝났습니다. 작업 공간은 일회용 `backend` 컨테이너로 교체하므로 호스트에 backend 이미지가 있어야 합니다. 오류가 가리키는 문제를 고친 뒤 복원을 다시 실행하세요. 데이터베이스를 한 번 더 복원해도 문제없습니다.

### "alembic head mismatch" 경고

[Forward-only 마이그레이션과 복원](#forward-only-migrations-and-restore) 참고.

### 백업 스크립트가 빈 workspace tar로 조용히 성공

`tar`는 archive 동안 변경되는 파일을 건너뜁니다. 작업 공간이 활발히 바뀌면 백업 전에 작업 공간에 쓰는 작업자(`worker-scan`, `worker-engine`)를 중지하세요. 중지한 작업자는 실행 중인 스캔을 기다리며 종료까지 최대 4,200초가 걸립니다.

<!-- docs-uat: id=backup-troubleshoot-stop-worker kind=shell ctx=host tier=nightly waiver=production-compose-worker-pause -->
```bash
docker-compose stop worker-scan worker-engine
bash scripts/backup.sh
docker-compose start worker-scan worker-engine
```

이렇게 하면 실행 중인 스캔이 끝나고 백업이 끝날 때까지 스캔을 멈추는 대신 일관된 workspace tar를 얻습니다.

## 로드맵

다음 기능들은 초기 문서에 언급되었으나 이 릴리스에는 **반영되지 않았습니다**.

- `BACKUP_DAILY_ENABLED=false` env 토글로 Celery Beat 일일 스케줄을 옵트아웃(현재는 스케줄이 항상 켜져 있음 — 호스트 스케줄러는 이 스케줄을 대신하지 못하므로, 추가로만 사용하십시오).

## 함께 보기

- [설치](../installation/docker-compose.md)
- [업그레이드](../installation/upgrade.md)
- [디스크와 시스템 상태](./disk-and-health.md)
- [하드닝](./hardening.md) - 백업 암호화는 더 긴 프로덕션 체크리스트의 한 항목일 뿐입니다.
- [Postgres 크기 산정과 커넥션 튜닝](./postgres-tuning.md)
