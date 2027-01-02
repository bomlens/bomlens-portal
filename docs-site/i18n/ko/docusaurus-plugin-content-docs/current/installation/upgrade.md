---
id: upgrade
title: 업그레이드
description: 번들 래퍼 스크립트로 기존 BomLens Portal 설치를 업그레이드 — 백업, 이미지 풀, alembic 마이그레이션, health 프로브.
sidebar_label: 업그레이드
---

# 업그레이드

`scripts/upgrade.sh` 래퍼는 동작 중인 설치를 **그 자리에서** 업그레이드합니다. 어떠한 작업 전에도 사전 백업을 먼저 수행하며, 그다음 새 이미지를 받고 컨테이너를 삭제한 뒤 다시 만듭니다. 데이터가 있는 이름 있는 볼륨은 그대로 둡니다.

:::note 대상 독자
포털 호스트의 `sudo` 권한 운영자. `docker-compose ps`/`logs`에 익숙해야 합니다.
:::

## 호환성 및 정책

- **되돌릴 수 없는 Alembic 마이그레이션.** 마이그레이션은 앞으로만 적용되며, 이 포털은 `alembic downgrade`를 지원하지 않습니다. 되돌리려면 사전 백업을 복원하세요([롤백](#롤백)).
- **마이너·패치 업그레이드**는 동일 메이저 버전 내에서 항상 그 자리에서 지원됩니다. **메이저 업그레이드**(메이저 버전이 생기면)는 별도 릴리스 노트로 안내되며 `scripts/upgrade.sh`를 무작정 사용하면 안 됩니다.
- **worker는 API와 함께 또는 먼저 올립니다.** 새 API나 beat가 보낸 작업 인자를 이전 worker가 받지 못하면 그 작업은 버려집니다. `scripts/upgrade.sh`는 모든 서비스를 함께 올립니다. Kubernetes에서는 worker 배포를 먼저 갱신하거나 같은 릴리스에서 함께 갱신합니다.
- **다운타임 예상**: PostgreSQL과 Redis를 포함한 컨테이너를 삭제하고 다시 만드는 동안 포털이 중단됩니다. 1분 정도에 새 마이그레이션 시간이 더해집니다. `docker-compose stop`은 실행 중인 스캔이 끝나기를 최대 70분 기다리므로 실행 중인 스캔이 없을 때 시작하십시오.

## 사전 요구사항

- 직전 정상 설치 상태 (즉, `docker-compose -f docker-compose.yml ps` 출력에서 모든 서비스가 healthy).
- PATH의 `docker-compose` (V1).
- 새 이미지 레이어와 사전 백업을 위한 여유 디스크. 사전 백업에는 데이터베이스 덤프와 작업 공간 전체가 들어가므로 바쁜 설치에서는 수 GB가 될 수 있습니다(7.6 GB였던 사례가 있습니다). 먼저 작업 공간 볼륨의 `du -sh`를 확인하십시오.
- 올라갈 릴리스 버전을 정해 둡니다. 사설 레지스트리를 운영한다면 그 버전의 이미지가 그곳에 게시되어 있어야 합니다.

## 1단계 — 업그레이드 시점 점검

조용한 시점을 선택합니다(진행 중인 스캔 없는 시점). 대시보드 `/scans`에서 전역 큐가 모두 비기를 기다리세요.

<!-- docs-uat: id=upgrade-compose-ps kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose -f docker-compose.yml ps
```

모든 행이 `Up (healthy)`여야 합니다. 재시작 중이거나 unhealthy인 서비스가 있으면 먼저 그것을 해결하세요. 깨진 설치 위에 업그레이드를 쌓지 마세요.

### 현재 버전과 읽을 절 확인 {#find-your-version}

지금 쓰는 릴리스는 `.env`의 `IMAGE_TAG`입니다.

<!-- docs-uat: id=upgrade-current-version kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
grep '^IMAGE_TAG=' .env
```

| 지금 쓰는 버전 | 아래 단계 외에 읽을 곳 |
|---|---|
| 0.30.2 이하 | [0.31.0으로 올릴 때](#upgrade-0-31-0), [0.31.1로 올릴 때](#upgrade-0-31-1), [0.31.2로 올릴 때](#upgrade-0-31-2), [0.32.0으로 올릴 때](#upgrade-0-32-0), [0.33.0으로 올릴 때](#upgrade-0-33-0). 0.21.0 미만이면 [컨테이너 스캔 식별자 교정](#container-scan-identity)도 읽습니다 |
| 0.31.0 | [0.31.1로 올릴 때](#upgrade-0-31-1), [0.31.2로 올릴 때](#upgrade-0-31-2), [0.32.0으로 올릴 때](#upgrade-0-32-0), [0.33.0으로 올릴 때](#upgrade-0-33-0) |
| 0.31.1 | [0.31.2로 올릴 때](#upgrade-0-31-2), [0.32.0으로 올릴 때](#upgrade-0-32-0), [0.33.0으로 올릴 때](#upgrade-0-33-0) |
| 0.31.2 | [0.32.0으로 올릴 때](#upgrade-0-32-0)와 [0.33.0으로 올릴 때](#upgrade-0-33-0) |
| 0.32.0 | [0.33.0으로 올릴 때](#upgrade-0-33-0) |

## 2단계 — 업그레이드 래퍼 실행

:::caution
백업이나 복원이 진행 중일 때는 업그레이드하지 마십시오. 컨테이너를 중지하고 다시 만들기 때문에 작업이 중간에 끊깁니다. **/admin/backup**에서 끝났는지 확인한 뒤 시작합니다.
:::

릴리스를 체크아웃하고 `.env`에 버전을 적은 다음 래퍼를 실행합니다. `upgrade.sh`는 `IMAGE_TAG`를 바꾸지 않으므로 이 단계를 빼면 이전 이미지가 계속 실행됩니다.

<!-- docs-uat: id=upgrade-run-wrapper kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
git fetch --tags
git checkout v<새-버전>
sed -i 's/^IMAGE_TAG=.*/IMAGE_TAG=<새-버전>/' .env
bash scripts/upgrade.sh
```

흐름:

1. **사전 백업**: `bash scripts/backup.sh` (필수, 건너뛰는 플래그 없음).
2. **`docker-compose pull`**: 새 이미지 가져오기.
3. **워커 CPU 한도**: 0.31.0부터 `.env`의 `WORKER_CPU_LIMIT`를 그대로 둡니다. 값이 없거나 호스트의 CPU 수보다 커서 `up`이 거부할 때만 값(호스트 CPU 수, 최대 4)을 씁니다.
4. **`docker-compose stop`, `rm -f`, `up -d`**: 모든 컨테이너를 다시 만듭니다. docker-compose 1.29는 Docker Engine 26 이상에서 기존 컨테이너를 재생성하지 못합니다. `rm`에 `-v`를 붙이지 않으므로 볼륨은 남습니다.
5. **`alembic upgrade head`**: 새로운 마이그레이션 적용. [데이터베이스 역할을 나눈](../admin-guide/hardening.md) 설치에서는 postgres, redis, backend를 먼저 시작한 뒤 소유자 역할(`DATABASE_URL_OWNER`)로 실행하고, 그다음에 워커를 시작합니다. 컨테이너를 멈추기 전에 이 역할로 접속할 수 있는지, `AUTO_MIGRATE`가 `false`인지 확인합니다.
6. **이전 스캔의 기록**: 프로젝트마다 마지막으로 성공한 스캔을 [보안 검사 실행 기록](../admin-guide/security-check-uploads.md#self-scan-records)으로 남깁니다. 다시 실행해도 안전하며, 실패하면 경고만 출력합니다.
7. **Health 프로브**: `/health`를 최대 60초간 폴링.

0.31.0부터 모든 `docker-compose` 호출은 그 설치의 compose 파일을 씁니다. `COMPOSE_FILE`이 있으면 그 파일들을, 없으면 `docker-compose.yml`에 `docker-compose.override.yml`(있을 때)을 더해 씁니다. 0.30.2 이하의 `upgrade.sh`는 `COMPOSE_FILE`에 적혀 있을 때만 override 파일을 읽고, `WORKER_CPU_LIMIT`를 덮어씁니다([0.30.0 이하에서 올리기](#upgrade-0-31-0-from-older)).

성공하면 업그레이드 전 릴리스와 이번에 만든 백업을 밝혀 되돌아가는 절차를 출력합니다.

```text
✓ backend is healthy
Upgrade complete
  If something looks off:
  To go back to 0.30.1, restore the pre-upgrade backup on that release:
    1. Set IMAGE_TAG=0.30.1 in .env (it names 0.31.0 now).
       restore.sh starts the stack with that tag; left as it is, this release migrates the restored database again.
    2. Follow "Rollback" in the upgrade guide with backup=backups/2026-05-09-030000.
```

backend가 healthy 상태가 되지 않아도 끝내기 전에 같은 절차를 출력합니다. 실패한 뒤 다시 실행해도 첫 실행 전의 릴리스와 백업을 알려 줍니다.

## 3단계 — 업그레이드 검증

1. 포털에 로그인.
2. **/admin/health** 방문. 모든 컴포넌트가 녹색이어야 합니다.
3. 알려진 프로젝트(혹은 가장 최근 스캔된 프로젝트)에 작은 스캔을 실행. WebSocket 진행률이 **성공**으로 끝나는지 확인.
4. 릴리스 노트가 새 admin 화면이나 설정을 안내한다면 한 번씩 점검합니다.

## 롤백

마이그레이션은 forward-only이므로, 되돌리려면 업그레이드 전의 데이터베이스로 이전 릴리스를 다시 실행해야 합니다. 그 백업은 `upgrade.sh`가 만들어 둡니다. 아래 `<previous-version>`은 업그레이드 전에 쓰던 버전(예: `0.23.1`)으로 바꿔 실행합니다. 업그레이드 뒤에 예약 백업이 실행됐다면 `backup`에는 가장 최근 디렉터리 대신 `upgrade.sh`가 출력한 디렉터리를 지정합니다.

아래처럼 `restore.sh`를 실행하기 전에 `IMAGE_TAG`를 되돌립니다. `restore.sh`는 `.env`의 태그로 스택을 시작하는데, 태그가 새 릴리스이면 복원한 데이터베이스를 곧바로 새 스키마로 다시 마이그레이션합니다.

복원은 `git checkout v<previous-version>`보다 먼저, 지금 떠나는 릴리스의 `restore.sh`로 실행합니다. 이 변경 이전의 `restore.sh`는 작업 공간 아카이브를 컨테이너가 쓰는 작업 공간 볼륨이 아니라 호스트의 `WORKSPACE_HOST_PATH`에 풀고, 데이터베이스를 바꾸기 전에 백업을 확인하지도 않습니다. 체크아웃은 그다음에 하고, 이전 릴리스의 compose 파일로 스택을 다시 만듭니다.

스키마를 비우기 전에, 고른 백업의 `manifest.json`에서 `alembic_head`를 확인하십시오. 업그레이드한 뒤에 만든 백업은 쓰면 안 됩니다. 새 스키마가 들어 있어 이전 릴리스 이미지로는 `restore.sh`가 거절하며, 그때는 이미 데이터베이스를 비운 뒤입니다.

<!-- docs-uat: id=upgrade-rollback-restore kind=shell ctx=host tier=manual waiver=destructive-restore-on-a-production-stack -->
```bash
# 가장 최근 백업. 업그레이드 뒤에 예약 백업이 돌았다면
# upgrade.sh가 출력한 경로로 바꿉니다
backup="$(ls -td backups/* | head -1)"
docker-compose stop
docker-compose rm -f
sed -i 's/^IMAGE_TAG=.*/IMAGE_TAG=<previous-version>/' .env
docker-compose up -d postgres redis
sleep 15
docker-compose exec -T postgres \
  psql -U trustedoss -d trustedoss -v ON_ERROR_STOP=1 \
  -c 'DROP SCHEMA public CASCADE' \
  -c 'CREATE SCHEMA public' \
  -c 'GRANT USAGE ON SCHEMA public TO PUBLIC'
bash scripts/restore.sh "$backup"
git checkout v<previous-version>
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

스키마를 먼저 비워야 합니다. 더 새로운 스키마 위에 덤프를 복원하면, 새 테이블이 참조하는 기존 테이블을 삭제하지 못합니다. `restore.sh`는 그 첫 오류에서 멈추고 복원 전체를 롤백하므로, 이 단계를 빼면 복원이 실패하고 데이터베이스는 새 스키마에 그대로 남습니다.

`scripts/restore.sh` 동작:

1. 아무것도 멈추기 전에 백업 파일을 `manifest.json`의 체크섬과 대조하고, [`IMAGE_TAG`의 릴리스보다 새 스키마이면 거절](../admin-guide/backup-and-restore.md#더-새-릴리스에서-만든-백업)합니다.
2. 파괴적 작업을 대화형으로 확인합니다(**y** 입력).
3. 애플리케이션 컨테이너를 중지하고 삭제합니다. 덤프를 바로 넣을 수 있도록 PostgreSQL과 Redis는 유지합니다.
4. PostgreSQL 덤프(`postgres.sql.gz`)를 하나의 트랜잭션으로 복원합니다. 문장 하나라도 실패하면 아무것도 남기지 않고 0이 아닌 값으로 끝납니다.
5. workspace tar(`workspace.tar.gz`)가 있으면 작업 공간 볼륨에 복원합니다.
6. 스택을 시작합니다.
7. Alembic head가 백업의 `manifest.json`과 일치하는지 확인합니다.

:::warning 데이터 손실
위 명령은 라이브 데이터베이스 내용을 **교체**하며, 백업에 workspace 압축 파일이 있으면 `restore.sh`가 스캔 작업 공간도 교체합니다. 백업 이후에 기록한 데이터는 사라집니다. `rm`이나 `down`에 `-v`를 붙이지 마세요. 볼륨이 삭제됩니다.
:::

## 컴포넌트 대조 수정 뒤에 새로 나타나는 취약점 {#component-types-rematch}

0.31.0부터 포털의 취약점 대조가 `firmware`, `device`, `device-driver`, `machine-learning-model`, `data`, `cryptographic-asset` 타입의 CycloneDX 컴포넌트를 읽습니다. 전에는 대조에서 빠졌습니다([SBOM 업로드](../ci-integration/sbom-upload.md#component-types) 참고). [중첩 컴포넌트](../ci-integration/sbom-upload.md#nested-components)도 이제 대조합니다. `almalinux`, `amzn`, `rhel` 같은 [배포판 이름](../ci-integration/sbom-upload.md#distribution-names)도 읽습니다. SPDX 업로드에서도 이 이름을 바꾸며, 대조하지 못한 패키지도 CycloneDX와 같이 셉니다. 전에는 이런 OS 패키지의 취약점이 하나도 나오지 않았으므로, 다음 재대조에서 취약점이 많이 늘어날 수 있습니다.

- SBOM의 대상이 이 타입이라서 실패한 업로드는 다시 대조할 결과가 없습니다. 다시 업로드하세요.
- 브랜치나 태그의 가장 최근 결과인 업로드한 SBOM과, SBOM이 보존된 소스 스캔은 다음 주기 재대조에서 취약점이 늘어날 수 있습니다. 게이트 결과가 바뀌고 알림이 갈 수 있습니다. 예전 업로드는 [재대조하지 않습니다](#rematch-uploads).
- Docker Compose와 Helm의 기본인 BomLens 엔진을 쓰면 포털은 스캔에 엔진이 만든 보고서를 그대로 쓰며, 이 보고서에는 해당 타입의 컴포넌트가 여전히 빠져 있습니다. 새 스캔도 마찬가지입니다. 첫 주기 재대조 때 대조되므로 그때 게이트 결과가 바뀌고 알림이 갈 수 있습니다.
- 대조할 수 없는 패키지는 이제 개수를 세어 표시합니다([배포판이 여러 개인 SBOM](../ci-integration/sbom-upload.md#several-distributions) 참고). `GATE_INCOMPLETE_SCAN_ENABLED=true`이면 게이트가 그런 스캔을 불완전한 것으로 보므로 업로드도 차단될 수 있습니다.
- 재대조에서 패키지를 빼면 그 패키지의 기존 결과가 지워집니다. 해당 결과에 대기 중인 승인 요청은 대기 목록에 남지만 스캔의 결과로 연결되지 않습니다.

<span id="버전-점프"></span>

## 버전 점프 {#skipping-versions}

각 중간 버전이 forward-only 마이그레이션 경로를 가지는 한, 한 번의 `upgrade.sh` 실행으로 여러 버전 점프가 가능하며 한 번에 0.30.1 → 0.31.0은 지원됩니다. CI는 빈 데이터베이스뿐 아니라, 최신 배포 릴리스에서 개발 최신본으로 올릴 때 API로 데이터를 채운 데이터베이스에서도 마이그레이션 체인을 검증합니다. 옮길 행이 있을 때만 어긋나는 데이터 마이그레이션을 릴리스 전에 잡기 위해서입니다.

래퍼는 다음 두 경우를 아무것도 바꾸기 전에 거부합니다.

- **다운그레이드.** 마이그레이션은 forward-only이므로 `IMAGE_TAG`를 이전 릴리스로 되돌려도 되돌아가지 않습니다. 더 새로운 스키마 위에서 더 오래된 코드가 뜰 뿐입니다. 예를 들어 0.32.0 이후에 이전 backend를 띄우면 운영 알림을 받은 슈퍼 관리자의 알림 목록이 열리지 않습니다. 되돌리려면 [백업을 복원](#롤백)하세요.
- **메이저 건너뛰기.** 2.x 이후의 메이저가 생겼을 때, 예를 들어 1.x에서 3.x로 바로 가는 경우입니다. 각 메이저의 수동 절차는 그 메이저의 릴리스 노트에 있고, 래퍼 자체의 마이그레이션 사전 작업도 메이저 한 단계씩을 전제합니다.

두 검사 모두 실행 중인 백엔드 컨테이너의 이미지 태그와 옮겨 갈 `IMAGE_TAG`를 비교합니다. 둘 중 하나를 `X.Y.Z`로 읽을 수 없으면(사용자 지정 태그이거나 스택이 내려가 있는 경우) 무엇을 봤는지 알리고 업그레이드를 막지 않고 진행합니다. 의도적으로 거부를 넘기려면 `UPGRADE_ALLOW_VERSION_SKIP=true`를 설정하세요.

메이저 점프는 래퍼 호출 전에 릴리스 노트의 "Migration steps" 섹션을 따르세요.

건너뛸 수 없는 릴리스도 있습니다. [0.30.1](#sca-verdict-cutover-required)이 그렇고, [0.31.0이 이를 확인합니다](#sca-verdict-contract).

## 0.33.0으로 올릴 때 {#upgrade-0-33-0}

0.33.0은 마이그레이션 `0156`부터 `0164`까지를 실행합니다. 소스 매칭, 그룹의 라이선스 예외, 삭제된 ref(`source_match_deleted_refs`, `0164`)를 위한 테이블을 추가하고 기존 테이블에 열을 추가합니다. `0163`은 `gate_verdicts`에 NULL을 허용하는 열 하나와 검사 제약, GIN 인덱스를 추가합니다. 기존 행은 고치지 않습니다. 마이그레이션이 잠금을 10초 넘게 기다리면 멈추며, 이때는 업그레이드를 다시 실행하면 됩니다. 새로 생기는 컨테이너는 없습니다.

:::caution 마이그레이션 중의 잠금
마이그레이션은 한 트랜잭션으로 실행되며, 그 안에서 `0161`이 취약점 결과와 그 이력의 제약을 교체합니다. 업그레이드 전체가 커밋될 때까지 `security_findings`, `security_finding_episodes`, `change_requests`, `operator_alert_notices`, `gate_verdicts`는 읽기와 쓰기가 모두 기다리고, `scans`, `projects`, `groups`, `users`는 쓰기가 기다립니다.

Helm에서는 이전 릴리스의 파드가 서비스를 계속하는 동안 마이그레이션 Job이 실행됩니다. 그 파드의 취약점 화면, `gate-result`, CI 판정 요청, 스캔, 프로젝트, 사용자 변경은 Job이 끝날 때까지 기다립니다. 실행 중인 스캔이 없고 CI가 판정을 요청하지 않을 때 업그레이드하십시오. `scripts/upgrade.sh`로 올리는 Docker Compose 설치는 마이그레이션 전에 스택을 중지하므로 해당하지 않습니다.
:::

해당하는 항목을 업그레이드 전에 처리하십시오.

| 해당하는 경우 | 업그레이드 전에 할 일 |
|---|---|
| `SCAN_BOMLENS_IMAGE`, `SCAN_BOMLENS_DEEP_LICENSE_IMAGE`, `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX`를 설정함 | [새 엔진 이미지를 복사합니다](#engine-1-19-2) |
| lock 파일이 없는 프로젝트의 `.npmrc`에 프록시, CA, `strict-ssl`, `prefix` 값이 있음 | [lock 파일을 커밋하거나 프록시를 설정합니다](#engine-1-19-2) |
| `worker-engine`의 메모리가 1 GB보다 작거나 `/tmp`에 직접 만든 볼륨을 연결함 | 이제 `/tmp`를 메모리에 두며 최대 256 MB이고 메모리 한도에 포함됩니다. 직접 만든 볼륨은 제거합니다 |
| Jenkins 예시나 GitLab CI 템플릿을 복사해 씀 | [새 버전으로 바꿉니다](#pull-requests-as-branch) |
| 스크립트가 라이선스 식에 예외를 추가하거나, CycloneDX 내보내기의 `license.id`만 읽음 | [고칩니다](#license-reading-0-33-0) |

슈퍼 관리자가 [매칭 서비스를 등록](../admin-guide/source-matching.md#register)하기 전에는 소스 매칭이 꺼져 있고 아무것도 보내지 않습니다.

## 0.33.0으로 올릴 때: 스캔 엔진 1.19.2 {#engine-1-19-2}

BomLens 엔진이 1.19.0에서 1.19.2로, cdxgen 이미지가 13.8.0에서 13.9.0으로 올라갑니다.

- **직접 지정한 이미지.** 미러나 폐쇄망 설치처럼 `SCAN_BOMLENS_IMAGE`나 `SCAN_BOMLENS_DEEP_LICENSE_IMAGE`를 설정했다면 1.19.2 이미지와 `13.9.0` 태그의 [stage 1 이미지](../admin-guide/offline-install.md#bomlens-stage1-images)를 복사하고 업그레이드할 때 두 값을 바꾸십시오. 그러지 않으면 이전 엔진이 계속 실행됩니다. `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX`만 설정했다면 `13.9.0` stage 1 이미지를 먼저 복사하십시오. 미러에 없으면 소스 스캔이 실패합니다.
- **`.npmrc` 설정.** lock 파일이 없는 프로젝트는 이제 자체 `.npmrc`의 프록시와 TLS 설정으로 의존성을 해석하지 않습니다. npm 프로젝트는 엔진의 설정으로 해석하며, 그 값으로만 레지스트리에 접속할 수 있는 프로젝트는 직접 의존성이 버전 없이 표시되어 취약점이 발견되지 않습니다. yarn과 pnpm, 또는 레지스트리나 scope 하나에 대한 설정이면 엔진이 매니페스트만 읽거나 스캔이 실패합니다. 개요 탭에 불완전한 스캔으로 표시되며, `GATE_INCOMPLETE_SCAN_ENABLED=true`가 아니면 빌드 게이트를 통과합니다. lock 파일을 커밋하거나 `worker-engine`에 `HTTPS_PROXY`, `HTTP_PROXY`를 설정하고 yarn과 pnpm은 `.npmrc`의 설정을 제거하십시오. [프록시와 TLS 설정](../admin-guide/scan-engine.md#engine-project-npmrc)을 참고하십시오.
- **그 밖의 결과.** `poetry.lock`이 없는 Poetry 프로젝트는 스캔 중에 lock 파일이 만들어질 수 있고, 보관한 소스에 그 파일이 보입니다. C 프로젝트와 이름이 같은 언어 패키지에는 이제 그 프로젝트의 CPE와 라이선스가 붙지 않습니다.

## 0.33.0으로 올릴 때: 풀 리퀘스트를 브랜치로 스캔 {#pull-requests-as-branch}

같은 저장소에서 연 풀 리퀘스트나 머지 요청의 스캔은 `pr-<number>`나 `mr-<number>`로 보관했으며, 이제 브랜치 이름으로 보관합니다. 따라서 업그레이드 후 첫 스캔은 이전 스캔을 대체하지 않습니다. 이전 `pr-<number>`와 `mr-<number>` ref의 마지막 스캔은 직접 삭제하기 전까지 그 ref의 live 스냅샷으로 남으며, 보관 정책은 지우지 않습니다.

- 이 요청의 웹훅 스캔은 브랜치 이름으로 나열됩니다.
- `exit_code` 모드의 GitHub Action은 이제 병합 결과가 아니라 풀 리퀘스트 브랜치의 코드를 확인합니다. 병합한 뒤에야 나타나는 문제는 대상 브랜치의 스캔이 찾으므로, 대상 브랜치에 푸시할 때도 Action을 계속 실행하십시오.
- 패키지 레지스트리 로그인을 설정했다면 같은 저장소의 풀 리퀘스트 빌드도 이제 그 로그인을 받습니다.
- 같은 ref의 다른 커밋을 스캔하는 중이면 Action과 템플릿은 그 결과를 쓰지 않고 poll 제한 시간까지 기다립니다. 풀 리퀘스트 ref를 가져올 수 없어 기본 브랜치를 스캔한 경우 풀 리퀘스트 작업은 실패합니다.
- Jenkins 예시는 풀 리퀘스트를 `refs/pull/<number>/head`로 스캔합니다. 브랜치로 스캔하려면 [풀 리퀘스트를 브랜치로 스캔하기](../ci-integration/jenkins.md#pr-as-branch)의 확인을 마친 뒤 `TRUSTEDOSS_PR_AS_BRANCH = 'true'`를 설정하십시오.
- 새 Jenkins 예시와 GitLab CI 템플릿은 전체 ref 이름을 보냅니다. [승인된 소스 매칭 결정](../reference/gate-verdicts-api.md#refs)이 적용되려면 이 이름이 필요합니다.

## 0.33.0으로 올릴 때: 라이선스를 더 엄격하게 읽음 {#license-reading-0-33-0}

저장된 스캔의 라이선스와 판정은 프로젝트를 다시 스캔할 때까지 그대로이며, 백그라운드 작업이 바꾸지 않습니다.

- `GPL-2.0-only, MIT`나 `LGPL/MIT`처럼 여러 라이선스를 나열한 이름은 각각 기록하고 가장 엄격한 것이 분류를 정합니다. 여러 라이선스를 적은 식은 이제 패키지 레지스트리의 답으로 바꾸지 않으며, 64자를 넘는 `AND` 식은 라이선스별로 기록합니다. 금지 라이선스는 빌드 게이트가 막고, 값이 바뀐 컴포넌트의 이미 결정된 승인은 한 번 다시 요청됩니다.
- `GNU Library General Public License v2`와 `GNU Lesser General Public License v2`는 이제 `LGPL-2.0`, `LGPL-2.1`입니다. `GPLv2 with classpath exception`처럼 Classpath 예외만 붙은 GPL 이름은 unknown에서 금지로 바뀝니다.
- 새 라이선스 예외는 라이선스 하나를 가리키며, 식에 대한 예외는 `422`로 응답합니다. 자체 라이선스 정책이 없는 그룹에 추가한 예외는 그 그룹에 저장됩니다([그룹의 예외](../reference/license-policies.md#group-exceptions)).
- CycloneDX 내보내기는 모두 적용되는 라이선스를 `AND` 식 하나로 씁니다. `license.id`나 `license.name`만 읽는 도구는 `expression`도 읽어야 합니다.

## 0.32.0으로 올릴 때 {#upgrade-0-32-0}

0.32.0은 마이그레이션 `0146`부터 `0152`까지와 `0154`, `0155`를 실행합니다. 테이블, 열, 인덱스, 알림 종류를 추가하고, 검사 제약 하나의 허용 값을 늘리고, 익명화 명령이 부르는 함수를 바꾸고, 새 조직의 기본값 두 개를 바꿉니다. 기존 행은 고치지 않습니다. `0148`이 `report_downloads`에 인덱스 두 개를 만드는 동안 보고서 내려받기는 기다립니다. 마이그레이션이 잠금을 10초 넘게 기다리면 멈추며, 이때는 업그레이드를 다시 실행하면 됩니다. 새로 생기는 컨테이너는 없습니다.

해당하는 항목을 업그레이드 전에 처리하십시오.

| 해당하는 경우 | 업그레이드 전에 할 일 |
|---|---|
| Helm으로 설치함 | values 파일이나 `--reset-then-reuse-values`로 업그레이드합니다. `--reuse-values`를 쓰면 0.32.0부터 기본으로 켜지는 설정에 0.31.2 차트의 `false`가 남습니다. `env.gateFieldReflectsExceptions`의 `false`도 남아 새 조직에도 적용됩니다. 0.31.2보다 앞선 차트에서는 업그레이드가 멈춥니다 |
| `env.extraEnvFrom`이나 `env.extraVolumes`에 Secret, ConfigMap, 볼륨을 적음 | 마이그레이션 Job과 확인 Job도 이 값을 씁니다. Job은 릴리스를 적용하기 전에 실행되므로 Secret과 ConfigMap을 먼저 만들어 둡니다. 실행 중인 파드가 쓰는 ReadWriteOnce 볼륨이 있으면 Job이 시작하지 못할 수 있습니다 |
| 클러스터가 특정 서비스 계정에만 고정 사용자 ID를 허용함 | hook Job의 서비스 계정에도 허용합니다. 이 Job은 다른 파드와 같은 보안 컨텍스트로 실행되며, 허용하지 않으면 업그레이드가 그 Job에서 멈춥니다 |
| 직접 만든 파이프라인이 `gate-result`를 읽음 | [스캔과 커밋을 지정하는 방법을 확인합니다](#gate-checks-default) |
| 코드 호스트 연결을 켠 적이 있음 | [저장된 연결을 확인합니다](#vcs-connections-default) |
| 팀 관리자가 자기 그룹의 검사별 정책을 쓰지 못하게 해야 함 | [`CHECK_POLICIES_WRITE_ENABLED=false`](#policy-change-approval)를 설정합니다 |
| 스크립트로 승인 대기열을 읽거나 결정함 | [페이지로 나눠 읽습니다](#approval-queue-pages) |
| 승인받고 아직 실행하지 않은 익명화 요청이 있음 | [실행하거나 취소합니다](#anonymised-audit-rows) |
| 자동화 도구가 티켓 웹훅을 읽음 | 프로젝트에 속하지 않는 이벤트 `operator_alert`도 받을 수 있게 합니다 |
| backend의 종료 대기 시간을 직접 지정함 | [55초 이상으로 둡니다](#sign-in-failure-counts) |

이 릴리스부터 포털이 디스크, 자동 백업, 감사 기록 내보내기, 예약 작업에 관한 [운영자 알림](../admin-guide/alerting.md#operator-alerts)을 보냅니다. 활성 슈퍼 관리자 모두가 각자의 알림 설정에 따라 앱 알림과 이메일로 받고, Slack과 Teams를 설정했다면 그쪽으로도 보냅니다. 설치 전체에서 끄는 설정은 없습니다.

새 **예약 작업** 화면과 **알림 발송** 화면은 작업 이력을 읽습니다. `TASK_RUN_RETENTION_DAYS=0`이면 이력을 매일 지우므로, 이 화면을 쓰려면 보관할 일수를 정하십시오.

다음은 따로 설정하지 않아도 화면과 빌드 게이트의 결과가 달라지는 부분입니다. [차단된 빌드 목록](#blocked-list-parity), [대시보드와 프로젝트 목록](#current-scan-counts), [ref 없는 스캔](#fetched-branch), [Go 취약점](#go-reachability)을 읽어 보십시오.

[예시 알림 규칙](../admin-guide/alerting.md)을 쓴다면 업그레이드한 뒤 파일을 다시 복사하십시오. 새 규칙에는 0.32.0 이상이 필요하고, `bomlens_portal_task_runs_24h{outcome="failed"}`는 다시 실행할 시도를 더 이상 세지 않습니다.

## 0.32.0으로 올릴 때: 게이트 결과에 게이트별 결과가 나옵니다 {#gate-checks-default}

`GATE_CHECKS_ENABLED`가 기본으로 켜집니다. `GET /v1/projects/{id}/gate-result`에
[`checks`, `overall`, `excepted_count`](../reference/gate-result-checks.md)가 추가되고,
**정책** 화면에 차단하지 않는 게이트가 막았을 커밋 수가 나옵니다. `gate`와 다른 필드의
값은 그대로이므로, 제공하는 템플릿처럼 `gate`를 읽는 빌드의 통과와 실패는 바뀌지 않습니다.
먼저 다음 세 가지를 확인하십시오.

- **직접 만든 파이프라인이 스캔을 지정하면 422로 거절될 수 있습니다.** `scan_id`나
  `release`로 지정하는 스캔은 프로젝트의 현재 결과, 요청에 준 `ref`의 현재 결과, 요청에
  준 `commit_sha`의 가장 새 스캔 중 하나여야 합니다
  ([스캔 지정](../reference/gate-result-checks.md#pinning)). 방금 끝난 브랜치 스캔도 `scan_id`만
  보내면 거절되므로, 그 브랜치의 `ref`나 `commit_sha`를 함께 보내십시오. 스캔을 지정하지 않을 때도 `ref`는
  보내야 합니다. `ref`가 없으면 요청한 브랜치가 아니라 기본 브랜치의 결과로 판정합니다.
- **이제 `commit_sha`를 읽습니다.** 40자나 64자 16진수로 된 전체 커밋 id여야 하며, 다른
  값은 422입니다.
- **`overall`은 `gate`와 같은 값이 아닙니다.** 예외나 게이트 정책에 따라 하나는 통과이고
  다른 하나는 실패일 수 있습니다([두 값이 다른 경우](../reference/gate-result-checks.md#disagree)).
  파이프라인이 읽는 값을 `gate`에서 `overall`로 바꾸기 전에 읽어 보십시오.

0.31.1 템플릿에서 커밋 고정(`TRUSTEDOSS_PIN_COMMIT`, `pin-commit`)을 켰다면, 같은 커밋의
나중 스캔이 먼저 끝났을 때 잡이 422로 거절됩니다. 이때는 잡을 다시 실행합니다. 모르는
필드를 거부하는 클라이언트는 새 필드를 허용해야 합니다.

응답을 전과 같게 두려면 `GATE_CHECKS_ENABLED=false`(Helm은 `env.gateChecks=false`)로
설정하고 백엔드를 다시 시작합니다. 저장하는 것이 없으므로 언제든 바꿀 수 있습니다. 빈
값도 끕니다. Helm에서 `--reuse-values`를 쓰면 이전 차트의 `false`가 남습니다. 새 기본값을
쓰려면 `--reset-then-reuse-values`로 업그레이드하십시오.

## 0.32.0으로 올릴 때: 코드 호스트 연결이 켜집니다 {#vcs-connections-default}

`VCS_CONNECTIONS_ENABLED`가 기본으로 켜집니다. 슈퍼 관리자에게
[연결](../admin-guide/vcs-connections.md)을 관리하는 **코드 호스트 연결**
화면과 API가 생깁니다. 연결을 등록하거나 GitHub App에 커밋 상태 게시를 허용하고
`GATE_VERDICTS_ENABLED`도 켜야 게시를 시작하며, 이 설정은 그대로 꺼져 있습니다. 머지 리퀘스트 코멘트는 계속 `GITHUB_TOKEN`과
`GITLAB_TOKEN`을 씁니다.

- **전에 켰다가 끈 설치.** 그때 저장한 연결과 게시를 허용한 GitHub App 자격 증명을 다시
  씁니다. `GATE_VERDICTS_ENABLED`가 켜져 있으면 업그레이드한 뒤 커밋 상태를 게시하기
  시작하고, 브랜치 규칙이 이 상태를 필수로 요구하면 실패한 동안 병합이 막힙니다. `.env`에서
  이 줄을 지운 설치는 업그레이드와 함께 켜집니다. 아래 순서를 따르십시오.
- **`false`로 적어 둔 값은 그대로입니다.** `.env`에 `VCS_CONNECTIONS_ENABLED=false`나 빈 값이
  있으면 계속 꺼져 있습니다. Helm의 `env.vcsConnections=false`도 같습니다. Helm에서
  `--reuse-values`를 쓰면 이전 차트의 `false`가 남습니다. 새 기본값을 쓰려면
  `--reset-then-reuse-values`로 업그레이드하십시오.
- **토큰을 저장하려면 암호화 키가 필요합니다.** 운영 설치는
  [`GITHUB_APP_ENCRYPTION_KEY`](./docker-compose.md#after-the-wizard)를 설정해야 연결을
  저장합니다.

연결을 켠 적이 있다면 상태를 게시하기 전에 저장된 내용을 확인합니다. 연결을 계속 꺼 두려면
업그레이드하기 전에 `VCS_CONNECTIONS_ENABLED=false`를 적습니다.

1. `.env`에 `GATE_VERDICTS_ENABLED=false`(Helm은 `env.gateVerdicts=false`)를 적고
   업그레이드합니다. 이 상태에서는 아무것도 게시하지 않습니다.
2. **코드 호스트 연결** 화면에서 연결마다 그룹과 허용한 네임스페이스를 확인하고, 게시를
   허용한 GitHub App도 확인합니다.
3. 더 이상 쓰지 않는 연결은 삭제하고, 코드 호스트에서 그 토큰을 폐기합니다. 연결을
   삭제해도 토큰은 폐기되지 않습니다.
4. `GATE_VERDICTS_ENABLED`를 원래 값으로 되돌리고 백엔드, 작업자, beat 프로세스를 다시
   시작합니다.

## 0.32.0으로 올릴 때: 새 조직에서는 정책 완화에 승인이 필요 {#policy-change-approval}

0.32.0부터 새로 만드는 조직은 `policy_change_approval`이 `loosening_only`입니다. 게이트
정책, 서비스 속성, 조직의 변경 설정을 약하게 만드는 변경은 두 번째 사람이 승인하는
[변경 요청](../user-guide/approvals.md#change-requests)이 됩니다. 라이선스 정책과 그 예외,
그룹 이동은 지금처럼 바로 적용됩니다.
[승인을 기다리는 변경](../reference/change-requests-api.md#what-waits)을 참고하십시오.
마이그레이션 `0146`은 기본값만 바꿉니다.

**기존 조직은 바뀌지 않습니다.** 조직마다 지금 값을 유지하며, 바꾼 적이 없으면
`off`입니다. 이때 완화는 전처럼 바로 적용됩니다. 업그레이드한 포털에서 달라지는 점은
다음과 같습니다.

- `CHANGE_REQUESTS_ENABLED`와 `CHECK_POLICIES_WRITE_ENABLED`가 기본으로 켜집니다.
  **정책** 화면에 **검사별 게이트 정책** 표가, **승인** 화면에 **변경 요청** 탭이
  생깁니다. 정책을 새로 쓰기 전에는 게이트 결과가 바뀌지 않습니다. `.env`에 `false`나
  빈 값을 적어 두었으면 꺼진 상태를 유지합니다.
- 팀 관리자가 자기 그룹의 검사별 정책을 쓸 수 있고, 조직 구성원 모두가 조직 행의 정책과
  변경 설정을 읽을 수 있습니다. 그룹 행은 그 그룹을 볼 수 있는 사람만 읽습니다.
  둘 다 전과 같게 두려면 업그레이드하기 전에 `CHECK_POLICIES_WRITE_ENABLED=false`(Helm은 `env.checkPoliciesWrite=false`)로 설정하십시오.
- Helm에서는 `--reset-then-reuse-values`(Helm 3.14 이상)로 업그레이드하십시오. 새 차트의
  기본값을 쓰고 직접 지정한 값은 유지합니다. `--reuse-values`를 쓰면 두 키에
  0.31.2 차트의 `false`가 남습니다. 0.31.2보다 앞선 차트에서는 업그레이드가 멈춥니다.
- 업그레이드 뒤에 가입한 사람은 자기 조직을 새로 받으므로 그 조직은
  `loosening_only`입니다. 관리자가 본인뿐이라 요청은 슈퍼 관리자가 결정합니다.

기존 조직에서 승인을 켜려면 슈퍼 관리자가 `GET /v1/admin/organizations`로 조직 id를
확인하고 [조직 설정](../reference/check-policies-api.md#settings)에
`{"policy_change_approval": "loosening_only"}`를 보냅니다.

되돌리려면 `"off"`를 보냅니다. 이 설정을 낮추는 것도 완화이므로 202로 응답하고 다른
슈퍼 관리자가 승인해야 합니다. 이때 `CHANGE_REQUESTS_ENABLED`와
`CHECK_POLICIES_WRITE_ENABLED`가 모두 켜져 있어야 합니다. 이 설정은 검사 정책 API에 있고,
승인은 변경 요청으로 처리하기 때문입니다. `CHANGE_REQUESTS_ENABLED=false`로는 되돌아가지 않습니다.
승인이 필요한 변경이 거절될 뿐입니다(409 `change_requests_disabled`).

새로 설치한 포털에는 슈퍼 관리자가 한 명이고, 자기 요청은 승인할 수 없습니다.
[관리자가 한 명인 배포](../reference/change-requests-api.md#one-administrator)를
참고하십시오.

## 0.32.0으로 올릴 때: 모든 화면에서 같은 게이트 판정 {#one-gate-verdict}

승인된 예외로 풀린 critical 결과를 빌드 게이트가 세지 않을지를 이제 조직마다
`gate_reflects_exceptions` 설정으로 정합니다. 마이그레이션 `0154`가 이 설정을 추가합니다.

**기존 조직은 바뀌지 않습니다.** 기존 조직에서는 이 설정이 꺼져 있으므로, 예외가 있는 결과
때문에 실패하던 빌드는 계속 실패합니다. 0.32.0부터 만든 조직은 처음부터 켜져 있으며, 새로
가입한 사람이 받는 자기 조직도 마찬가지입니다.

`GATE_FIELD_REFLECTS_EXCEPTIONS`는 그대로 쓸 수 있고 이 설정보다 우선합니다. `true`는 새
조직을 포함한 모든 조직에서 켜고, `false`는 모두 끕니다. Helm에서 `--reuse-values`를 쓰면 이전
차트의 `false`가 남습니다. 조직마다 정하게 하려면 `--reset-then-reuse-values`로
업그레이드하십시오.

기존 조직에서 켜려면 슈퍼 관리자가 [조직 설정](../reference/check-policies-api.md#settings)에
`{"gate_reflects_exceptions": true}`를 보냅니다([명령](../reference/check-policies-api.md#turn-on-gate-exceptions)).
화면에서는 켤 수 없습니다. 실패하던 빌드가 통과할 수 있는 변경이므로, 완화에 승인을 요구하는 조직에서는 다른 슈퍼 관리자가 승인해야 합니다. `false`를 보내면 다시
꺼집니다. 모든 변경에 승인을 요구하는 조직(`all`)에서만 이 변경도 승인을 기다립니다.

설정이 켜진 조직에서는 프로젝트 헤더, 릴리스 탭, 릴리스 비교가 게이트 결과와 같은 판정을
보여 줍니다. 켜기 전에 다음을 확인하세요.

- **지난 릴리스의 표시가 차단에서 통과로 바뀔 수 있고**, 예외가 끝나면 다시 차단으로
  돌아갑니다. 릴리스의 게이트는 릴리스 당시의 기록이 아니라, 화면을 여는 시점의 정책과
  예외로 계산한 값입니다. 화면에 이 사실과 예외로 풀린 critical 결과의 수가 나옵니다.
- 유일한 차단 사유가 예외로 풀린 프로젝트는 차단된 빌드 목록에서 빠집니다. 새 스캔이
  없어도 `gate_blocked_count`가 줄 수 있습니다.
- `GET .../gate-result`, `.../governance`, `.../releases`, `.../diff`에 풀린 수를 담는
  필드가 추가됩니다. [판정이 나오는 곳](../reference/gate-result-checks.md#same-verdict)을
  참고하세요.

설정이 꺼져 있으면 화면과 응답은 이전과 같습니다.

## 0.32.0으로 올릴 때: 승인 대기열이 페이지로 나뉩니다 {#approval-queue-pages}

`GET /v1/transition-approvals`는 기다리는 요청을 한 번에 모두 돌려주었습니다. 이제는
가장 오래된 50건을 돌려주고 `items` 옆에 `page`와 `page_size`가 있습니다. `total`은
돌려준 행 수가 아니라 대기열 전체의 건수입니다.

- 파라미터 없이 호출해 모든 행을 기대하는 스크립트는 50건이 넘으면 `page`를 넘겨 읽어야
  합니다. `page * page_size`가 `total`보다 작은 동안 다음 페이지를 읽거나, `page_size`로
  최대 200건까지 요청하세요.
- 읽으면서 요청을 결정하는 스크립트는 결정한 뒤 같은 페이지를 다시 읽어야 합니다. 결정한
  요청은 대기열에서 빠지고 뒤의 요청이 앞으로 당겨지므로, 바로 다음 페이지로 넘어가면
  건너뛰는 요청이 생깁니다.
- 기다리는 요청이 50건 이하이면 받는 행은 전과 같습니다.
- 파라미터 없는 호출의 응답이 달라지는 것은 이 호출뿐입니다. `GET /v1/change-requests`도
  페이지로 나뉘지만 0.32.0에서 처음 기본으로 켜집니다. 그 전에 직접 켜 두었다면 이
  호출에도, 승인 대기열의 `change_requests` 목록(가장 오래된 50건)에도 똑같이 적용됩니다.

## 0.32.0으로 올릴 때: 이미 익명화한 계정 {#anonymised-audit-rows}

이제 사용자를 익명화하면 수행자가 없는 감사 기록 가운데 그 사람의 가입, 세션, 외부 로그인 연결, 비밀번호 재설정에 관한 행에서도 접속 주소와 브라우저 정보를 지웁니다. 업그레이드 자체는 감사 기록을 바꾸지 않습니다. 전에 익명화한 계정은 익명화 요청을 새로 열어 다른 슈퍼 관리자의 승인을 받은 뒤, 그 계정의 `SUBJECT_USER_ID`로 명령을 다시 실행하세요. 진행 중인 조사가 있으면 필요한 행을 먼저 따로 보관하세요. [수행자가 없는 감사 기록](../admin-guide/user-anonymisation.md#rows-without-an-actor)을 참고하세요.

업그레이드 전에 승인받고 아직 실행하지 않은 요청은 업그레이드한 뒤 거부됩니다. 그 승인은 새로 지우는 행까지 포함하지 않기 때문입니다. 이런 요청은 `GET /v1/user-anonymisation/awaiting-execution`으로 확인합니다. 미룰 수 있는 요청은 [취소](../admin-guide/user-anonymisation.md#cancelling)하고, 업그레이드한 뒤 새 요청을 열어 승인받으세요. 그러면 명령을 한 번만 실행해도 모두 지워집니다. 미룰 수 없는 요청은 업그레이드하기 전에 명령을 실행하세요. 이 계정은 위에서 설명한 전에 익명화한 계정과 같으므로, 남은 행을 지우려면 업그레이드한 뒤 새 요청이 필요합니다. 아직 결정되지 않은 요청에는 영향이 없습니다.

## 0.32.0으로 올릴 때: 차단된 빌드 목록과 게이트의 판정 일치 {#blocked-list-parity}

대시보드의 **차단된 빌드** 행과 `gate=blocked`로 거른 프로젝트 목록에는 이제 설정과 관계없이
게이트 결과가 `fail`인 프로젝트가 나옵니다. 새 스캔이 없어도 업그레이드 직후 숫자가 바뀔 수
있습니다.

- **게이트와 같은 스캔을 봅니다.** 기본 브랜치의 최신 성공 스캔이고, 기본 브랜치에 없으면
  모든 브랜치 가운데 최신 성공 스캔입니다. 기본 브랜치를 정하지 않은 프로젝트는 `main`을
  기본 브랜치로 봅니다. 기능 브랜치를 더 나중에 스캔해도 그 때문에
  프로젝트가 목록에 들어가거나 빠지지 않습니다.
- **게이트 정책을 적용합니다.** 조직이나 팀에 정한 EPSS 기준값, 도달 가능한 critical만 막는
  설정, 악성 패키지 차단 설정이 목록에도 적용됩니다.
- **켜 둔 조건을 모두 봅니다.** `GATE_REACHABLE_CRITICAL_ONLY`, `GATE_MALICIOUS_ENABLED`,
  `GATE_KEV_ENABLED`, `GATE_EOL_ENABLED`, `GATE_INCOMPLETE_SCAN_ENABLED`와, 판정할 데이터가
  없을 때 막는 설정이 해당합니다.

`GET /v1/dashboard/action-queue`의 `gate_blocked_by`는 원인별 프로젝트 수를 주고,
`gate_blocked`의 항목마다 `kev_gate_count`, `eol_gate_count`, `blocked_by`, `reason`이
추가됩니다. 조직의 `gate_reflects_exceptions`가 켜져 있으면 유일한 차단 사유가 승인된 예외로 풀린
프로젝트는 목록에서 빠지고, `gate_released_count`에 그 수가 나옵니다.

## 0.32.0으로 올릴 때: 대시보드와 프로젝트 목록이 현재 스캔을 집계 {#current-scan-counts}

아래 숫자는 이제 프로젝트의 현재 스캔에서 읽습니다. 빌드 게이트와 프로젝트의 개요가 읽는 것과
같은 스캔으로, 기본 브랜치의 최신 성공 스캔이고, 기본 브랜치에 없으면 모든 브랜치 가운데 최신
성공 스캔입니다. 전에는 어느 브랜치든 더 새로운 스캔이 있으면 그것을 읽었습니다.

- 대시보드의 **취약점 심각도**, 라이선스 건수, 팀별 프로젝트 표
- 대시보드의 **KEV 기한** 행과 `kev_due=1`로 거른 프로젝트 목록
- 프로젝트 목록의 심각도 열과 라이선스 열, 그 값을 쓰는 필터와 정렬
- **기간별 위험 추이**의 *미해결 치명*과 *미해결 KEV*. 지난 날의 값도 남아 있는 스캔과 지금
  설정된 기본 브랜치를 써서 같은 규칙으로 다시 계산하므로, 업그레이드 전과 선의 모양이 다를 수
  있습니다. *신규와 해소*는 여전히 모든 브랜치의 스캔을 셉니다

이 동작을 바꾸는 설정은 없습니다. 다음 프로젝트는 새 스캔이 없어도 업그레이드 직후 숫자가 바뀔 수
있습니다.

- 풀 리퀘스트처럼 기본 브랜치가 아닌 브랜치도 스캔하는 프로젝트
- 기본 브랜치를 스캔한 적이 있고 그 뒤로는 브랜치를 적지 않은 스캔만 한 프로젝트. 더 오래된
  기본 브랜치 스캔이 현재 스캔이 됩니다

두 번째 경우에는 다음에 **스캔** 버튼이나 예약으로 시작한 스캔이 프로젝트를 최신 상태로 만들 수
있습니다. [다음 절](#fetched-branch)을 참고하십시오. ref 없이 보낸 업로드와 컨테이너 스캔은 기본
브랜치 스캔을 대신하지 않습니다.

한 브랜치만 스캔하는 프로젝트의 숫자는 그대로입니다.

매일 보내는 `vuln_sla_breach` 알림과 시작 로그 `vuln_sla.overdue_at_boot`의 초과 건수도 현재
스캔을 읽습니다. 그래서 로그의 건수는 업그레이드할 때 바뀔 수 있고, 보관된 프로젝트는 더
이상 세지 않습니다.

기본 설정에서는 다른 태스크가 기한 초과 알림을 보내고, 그 태스크는 전부터 기본 브랜치
스캔을 기준으로 삼았습니다. 프로젝트가 지금의 기한 규칙으로 옮겨 오기 전(0.31.0으로
업그레이드할 때)에 이미 기한이 지난 결과만, 옮긴 뒤 7일 안에 알림이 달라질 수 있습니다. 예를
들어 더 오래된 버전에서 0.32.0으로 바로 업그레이드하는 경우입니다.

`SECURITY_FINDING_STATES_ENABLED`를 끈 설치에서는 알림 수가 늘 수도 줄 수도 있습니다. 다른
브랜치에만 있는 동안 기한이 지난 결과는 이제 알리지 않으며, 기본 브랜치에 병합된 뒤에도
마찬가지입니다. `?sla=overdue` 목록에서 확인하십시오. [초과 알림](../user-guide/vulnerability-deadlines.md#breach-alerts)을
참고하십시오.

## 0.32.0으로 올릴 때: ref 없는 스캔도 현재 스캔이 될 수 있습니다 {#fetched-branch}

**스캔** 버튼, 예약 스캔, `metadata.ref` 없는 API 호출은 저장소의 기본 브랜치를 스캔합니다. 이제
포털은 실제로 받은 브랜치의 이름을 기록합니다(`fetched_branch`). 프로젝트의 **기본 브랜치**(비어
있으면 `main`)를 지정해 성공한 소스 스캔이 있는 프로젝트에서는, 같은 브랜치를 받은 스캔도 그
브랜치의 스캔으로 셉니다. 그중 가장 새로운 스캔이 현재 스캔이 되고, `?ref=` 없는 빌드 게이트, 개요,
대시보드가 그 스캔을 읽습니다.

달라지는 프로젝트는 한 종류입니다. CI가 기본 브랜치의 소스 스캔을 보낸 적이 있고, 그 뒤에 **스캔**
버튼이나 예약 스캔으로 기본 브랜치를 스캔한 프로젝트입니다. 지금까지는 CI 스캔이 현재 스캔으로
남았습니다. 이런 프로젝트의 게이트 판정은 통과나 차단으로 바뀔 수 있으며, 업그레이드하는 동안이
아니라 이런 스캔이 다음에 끝날 때 바뀝니다. 업그레이드 전의 스캔에는 기록된 브랜치가 없으므로
전과 같이 셉니다.

나머지는 그대로입니다. 기본 브랜치를 지정해 성공한 소스 스캔이 없는 프로젝트는 전과 같이
판정하므로, CI가 SBOM이나 컨테이너 스캔만 보내는 프로젝트는 계속 그 스캔으로 판정합니다. 브랜치, 태그, 풀 리퀘스트를 지정한 스캔, 웹훅 스캔, 업로드,
`gate-result?ref=`도 달라지지 않습니다. 보관 정리는 이제 프로젝트의 현재 스캔을 기간과 상관없이 남깁니다. API에서 `metadata.ref`를 `null`이나
빈 문자열로 보내면 브랜치를 기록하지 않으므로, 키를 아예 보내지 마십시오.

프로젝트를 확인하려면 **개요**를 여십시오. **빌드 게이트** 카드에 판정한 스캔으로 가는 링크가 있고,
그 스캔의 화면에 브랜치가 나옵니다. API에서는 `GET /v1/scans/{id}`의 `fetched_branch`를 읽습니다.
저장소의 기본 브랜치 이름을 바꾸면 **프로젝트 설정**의 **기본 브랜치**도 바꾸고, 이어서
`metadata.ref`에 새 브랜치 이름을 적어 한 번 스캔하십시오. 그 소스 스캔이 성공하기 전에는, 새 이름을
받기만 한 스캔을 기본 브랜치의 스캔으로 세지 않습니다.

## 0.32.0으로 올릴 때: Go 취약점의 도달 가능성 변경 {#go-reachability}

[도달 가능성 분석](../reference/analysis-types.md#reachability-detail)이 cgo를
끄고 실행되어 더 많은 Go 모듈을 분석합니다. 표준 라이브러리의 `net` 패키지를
쓰는 모듈도 여기에 들어갑니다. 이런 프로젝트를 다음에 소스 스캔하면 **미분석**이던
Go 취약점이 **도달 가능**이나 **도달 불가**로 바뀔 수 있습니다. 그 스캔 전까지는
달라지지 않습니다.

- **도달 불가를 저장하는 조건.** 모듈 자체의 코드를 모두 분석했고, 모듈과 의존성에
  cgo가 필요한 코드가 없으며, 취약한 버전이 빌드에 들어 있을 때만 저장합니다. 그래서 **도달 불가**이던 취약점이 다음 스캔
  뒤에 **미분석**으로 나올 수 있으며, 많은 저장소가 여기에 해당합니다. 다른
  운영체제용 파일, `//go:build ignore`가 붙은 생성 스크립트, 빌드 태그가 붙은
  `tools.go`가 있는 모듈에는 **도달 불가**를 저장하지 않습니다. Go 표준
  라이브러리의 취약점에도 저장하지 않습니다.
- **Go 모듈이 여럿인 저장소.** `go.work` 파일이 있거나 모듈 폴더 밖에 Go 파일이
  있는 저장소도 같습니다. 모듈 하나만 분석하므로 **도달 불가**를 더는
  저장하지 않습니다. 이전 스캔에서 저장한 값은 프로젝트를 다음에 스캔할 때까지
  남고, 그 뒤에는 **미분석**으로 나옵니다.
- **우선순위.** 취약점 우선순위를 켠 설치에서는 도달 가능한 취약점의 순위가
  올라가고, 도달할 수 없는 취약점의 순위가 내려갈 수 있습니다. **도달 불가**에서
  **미분석**으로 바뀐 취약점은 순위가 올라갈 수 있습니다.
- **빌드 게이트.** `GATE_REACHABLE_CRITICAL_ONLY`나 정책의
  `reachable_critical_only`를 켰다면 **도달 불가**인 Critical 취약점은 빌드를
  차단하지 않습니다. 분석하지 못한 취약점은 계속 차단합니다. 그래서 이런 취약점이
  **도달 불가**에서 **미분석**으로 바뀌면 통과하던 빌드가 다음 스캔 뒤에 차단될 수
  있습니다.
- **개요.** 도달 가능성 분석이 실패하거나 시간을 넘기면 끝까지 실행되지 않은
  단계로 표시합니다. 코드 일부만 분석해 판정이 없는 Go 취약점이 있을 때도
  같습니다.

## 0.32.0으로 올릴 때: 로그인 실패를 집계합니다 {#sign-in-failure-counts}

[로그인 실패](../admin-guide/users-and-teams.md#sign-in-failures) 화면은 비어 있는 상태로
시작해 업그레이드한 뒤의 실패부터 집계합니다. 따로 켤 것은 없습니다. 이제 포털이 실패한
로그인의 클라이언트 주소를 90일 동안 보관하므로, 개인정보 처리 안내를 두고 있다면 이
내용을 추가하십시오.

backend 컨테이너는 종료할 때 55초를 받습니다. 처리 중인 요청을 끝내고 마지막 집계를
저장하는 시간입니다. backend의 `stop_grace_period`나 `terminationGracePeriodSeconds`를 직접
지정했다면 이 값 이상으로 두십시오.

## 0.31.2로 올릴 때 {#upgrade-0-31-2}

0.31.2에는 데이터베이스 마이그레이션이 없습니다. 기존 방식 소스 스캔의 빌드 도구와 Go 도달 가능성 분석을 실행하는 컨테이너 `worker-build`([빌드 작업자](../admin-guide/scan-engine.md#build-worker))와 Docker 네트워크 `trustedoss-scan-build`가 하나씩 늘어납니다. Docker가 이 네트워크를 만들 수 없으면 `scripts/upgrade.sh`는 실행 중인 서비스를 건드리기 전에 멈춥니다.

해당하는 항목을 업그레이드 전에 처리하십시오.

| 해당하는 경우 | 업그레이드 전에 할 일 |
|---|---|
| 포털이 `GITHUB_TOKEN`이나 `GITLAB_TOKEN`으로 풀 리퀘스트나 머지 요청에 코멘트를 게시함 | [저장소를 적습니다](#comment-repositories-0-31-2). 적기 전에는 코멘트를 게시하지 않습니다 |
| 슈퍼 관리자가 발급한 `team`이나 `project` API 키 하나를 파이프라인이 여러 팀에 씀 | [팀마다 키를 발급합니다](#scoped-keys-0-31-2) |
| Docker Compose로 설치함 | 다른 서비스가 쓰는 메모리 외에 `worker-build`의 빌드가 쓸 메모리를 6GB까지 확보합니다. 메모리가 적은 호스트에서는 `WORKER_BUILD_MEMORY_LIMIT`으로 상한을 낮춥니다. 이때 그보다 많이 쓰는 빌드는 실패합니다. 빌드하는 동안 소스 사본이 디스크에 네 벌까지 있을 수 있습니다. Docker 네트워크를 하나 더 만들 수 있어야 합니다 |
| 덮어쓰기 파일에서 `worker-scan`을 바꿈(프록시, 인증서, 패키지 레지스트리 파일) | `worker-build`에도 같은 항목을 추가합니다. 추가하지 않은 덮어쓰기 파일은 `scripts/upgrade.sh`가 알려 줍니다. git clone용 `.netrc`는 `worker-scan`에 그대로 두고, 패키지용은 `worker-build`에 둡니다 |
| `SCAN_ENGINE=inprocess` | 빌드는 한 번에 하나씩 실행됩니다. 스캔이 기다리면 [컨테이너를 늘립니다](./docker-compose.md#build-worker-capacity). 의존성은 스캔마다 다시 받습니다. `.env`에서 `SCAN_SOFT_TIME_LIMIT_SECONDS`를 늘렸다면 `WORKER_BUILD_JOB_SECONDS`(90분)도 함께 늘립니다. 컴포넌트가 약 40,000개를 넘는 아주 큰 저장소는 [SBOM 크기 상한](../admin-guide/scan-engine.md#build-worker)에 걸릴 수 있습니다 |
| `SCAN_EXECUTOR=local_docker` | `SCAN_WORKSPACE_VOLUME`과 `SCAN_SIDECAR_NETWORK`를 설정하고 Docker Engine 26 이상을 씁니다. 그렇지 않으면 `worker-build`에서 빌드합니다. `SCAN_SIDECAR_NETWORK`에는 포털 컨테이너가 쓰는 네트워크를 적을 수 없습니다. `SCAN_VOLUMES_FROM_ACK`와 `SCAN_WORKER_CONTAINER`는 더 이상 읽지 않습니다 |
| 데이터베이스나 Redis가 compose 밖에 있거나 호스트 방화벽 규칙을 따로 씀 | 빌드가 연결할 수 있는 주소를 정합니다. `worker-build`는 전용 네트워크 `trustedoss-scan-build`에서 연결하므로 다른 네트워크에 맞춘 규칙은 적용되지 않습니다. [이 네트워크의 규칙](../admin-guide/scan-engine.md#build-worker)을 참고하십시오 |
| Helm으로 설치함 | [네트워크 정책을 켜고 `worker-build`에 필요한 설정을 넣습니다](#helm-0-31-2) |
| `SCANOSS_ENABLED=true` | 스캔 대상 저장소의 `scanoss.json`은 더 이상 적용하지 않습니다 |
| `docker-compose.dev.yml`을 씀 | PostgreSQL과 Redis는 `127.0.0.1`에서만 연결을 받습니다. 다른 장비에서는 SSH 터널을 씁니다 |

업그레이드한 뒤 이미 악성으로 표시된 컴포넌트가 있는지 한 번 확인하십시오. 매주 하는 새로 고침은 새로 표시한 패키지만 알립니다. 표시된 전체 수는 **관리 > 시스템 상태**에 나옵니다. 하나라도 있으면 프로젝트 목록을 `?gate=blocked`로 열고(이런 패키지는 기본 설정에서 빌드 게이트를 막습니다) 각 프로젝트의 개요에서 **알려진 악성 패키지**를 확인하십시오.

볼륨 `worker-scan-cache`와 `worker-default-cache`는 더 이상 쓰지 않습니다. 자동으로 지우지 않으므로, 목록을 확인하고 이전 버전으로 되돌릴 계획이 없을 때 지우십시오.

<!-- docs-uat: id=upgrade-0-31-2-old-volumes kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker volume ls --filter name=worker-scan-cache --filter name=worker-default-cache
```

이전 릴리스로 되돌리려면 [롤백](#롤백)처럼 그 릴리스의 compose 파일과 `IMAGE_TAG`를 함께 쓰십시오. 0.31.2의 파일에 이전 이미지를 쓰면 `worker-build`가 시작하지 않고 그 이유를 로그에 남깁니다.

### Helm의 네트워크 정책과 빌드 작업자 설정 {#helm-0-31-2}

- **values.** values 파일이나 `--reset-then-reuse-values`(Helm 3.14 이상)로 업그레이드하십시오. `--reuse-values`를 쓰면 이전 values에 `worker.build`가 없어 업그레이드가 멈추며, 바뀌는 것은 없습니다.
- **네트워크 정책.** `networkPolicy.enabled`가 꺼져 있으면 `true`로 설정하십시오. 기본값대로 `worker.build.enabled`가 켜져 있는 동안 필요하며, 정책을 적용하는 CNI도 있어야 합니다. BomLens 엔진을 쓰는 설치에서는 이미 켜져 있습니다.
- **빌드에 필요한 설정.** `worker-build`는 `env.extraEnv`, `env.extraEnvFrom`, `env.extraVolumes`, `worker.scan.extraEnv`, `worker.scan.extraVolumes`의 값을 받지 않습니다. 빌드에 필요한 것은 아래 자리에 다시 적으십시오.

  | 설정 | 적을 곳 |
  |---|---|
  | 프록시(`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`), 인증서(`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`), `GOPROXY`, `GOSUMDB`, `PIP_INDEX_URL`, `npm_config_*`, `MVN_ARGS` | `worker.build.extraEnv` |
  | 위 설정이 가리키는 파일과 `.netrc`, `.npmrc`, `pip.conf`, `settings.xml` | `worker.build.extraVolumes`와 `extraVolumeMounts` |
  | 사내 네트워크의 주소 | `networkPolicy.workerBuild.extraEgress` |

  이 값은 스캔 대상 프로젝트의 빌드도 읽을 수 있습니다. 패키지를 읽기만 할 수 있는 계정을 쓰고 포털의 자격증명은 옮기지 마십시오. 다른 곳에만 설정된 항목은 `helm upgrade`가 출력하는 안내에 값 없이 이름으로 나옵니다.
- **메모리와 디스크.** 상한은 `worker.build.resources.limits.memory`(6GiB)입니다. 노드에는 소스 사본을 둘 디스크 여유가 필요합니다.

[Helm의 빌드 작업자](./helm.md#build-worker)를 참고하십시오.

### 코멘트를 받을 저장소 {#comment-repositories-0-31-2}

`PR_COMMENT_REPOSITORIES`에는 포털이 자체 토큰으로 코멘트할 수 있는 저장소와 프로젝트가 속한 그룹을 짝지어 적습니다. 기본값은 비어 있으며, 이때 포털은 코멘트를 게시하지 않습니다. `GITHUB_TOKEN`, `GITLAB_TOKEN`이나 `TRUSTEDOSS_`로 시작하는 같은 변수를 설정한 설치에 해당합니다. `.env`(Helm은 `env.extraEnv`)에 추가하십시오.

```ini
PR_COMMENT_REPOSITORIES=github:acme/shop=<그룹 id>,gitlab:platform=<그룹 id>
```

그룹 id는 super_admin이 `GET /v1/admin/teams?search=<그룹 이름>`으로 확인합니다. 토큰마다 그 호스트의 항목을 적고, 경로에 호스트 이름은 넣지 마십시오. 설정하기 전에도 CI 작업은 실패하지 않고 이유를 출력합니다. [토큰으로 코멘트할 수 있는 저장소](../admin-guide/vcs-connections.md#comment-repositories)를 참고하십시오.

### 슈퍼 관리자가 발급한 team, project 키 {#scoped-keys-0-31-2}

이 키는 자기 범위 안에서 팀 관리자(읽기 전용 키는 viewer) 권한으로 동작합니다. 키 하나를 여러 팀에 쓰는 파이프라인이 있으면 업그레이드 전에 팀이나 프로젝트마다 키를 발급하거나 `org` 키로 바꾸십시오.

상위 그룹이 소유한 서비스의 배포를 보고할 때는 그 그룹의 `team` 키나 `org` 키를 쓰십시오. 하위 그룹의 키와 그 그룹에 속한 프로젝트의 키는 404를 받습니다. [API 키](../admin-guide/api-keys.md)를 참고하십시오.

## 0.31.1로 올릴 때 {#upgrade-0-31-1}

0.31.1에는 새 데이터베이스 마이그레이션이 없습니다. 0.31.0에서 올린다면 아래 표에서 해당하는
행을 확인하고 [2단계](#2단계--업그레이드-래퍼-실행)를 실행하십시오.

0.30.1이나 0.30.2에서는 0.31.1로 바로 올릴 수 있습니다. 먼저
[판정 옮기기를 끝내고](#sca-verdict-contract), 0.31.0 절에서 설치할 버전으로 0.31.0을 적은
곳에는 0.31.1을 쓰십시오. 0.31.0 절과 0.31.1 절을 모두 읽어야 합니다. 그보다 오래된 설치는
[0.30.2를 거칩니다](#upgrade-0-31-0-from-older).

| 해당하는 경우 | 업그레이드 전에 할 일 |
|---|---|
| Docker Compose로 설치 | [이제 적용되는 `.env` 설정 확인](#settings-now-passed) |
| GitHub, Google, OIDC로 로그인 | [콜백 주소 등록](#settings-now-passed) |
| `.env`에 `SCAN_BOMLENS_IMAGE`나 `SCAN_BOMLENS_DEEP_LICENSE_IMAGE`가 있음 | [1.19.0 이미지를 복사하고 두 값을 변경](../admin-guide/offline-install.md#bomlens-engine-images) |
| `worker-engine`에 `PIP_INDEX_URL` 같은 패키지 저장소 변수가 있음 | [값 확인](../admin-guide/scan-engine.md#engine-registries). 형식이 잘못된 값이 있으면 모든 소스 스캔이 실패합니다 |
| `COSIGN_KEY_PATH`를 설정함 | [공개 Rekor 로그에 기록할지 정하고 검증하는 사람에게 알리기](#signing-public-log) |
| CI가 풀 리퀘스트나 머지 요청에 코멘트를 달거나, 스크립트가 상태를 일괄 변경함 | [Git URL과 스크립트 확인](#automation-0-31-1) |
| 스크립트가 프로젝트의 저장소 URL을 바꿈 | [토큰을 함께 보내도록 수정](#repository-url-scripts) |
| `cve_detected`를 지정한 알림 규칙이 있음 | 수신자 확인. 이제 이 규칙은 새 Critical, High CVE도 알립니다 |
| CI에서 빌드 게이트를 사용함 | 문제가 없던 컴포넌트가 [새 악성 패키지 목록](../release-notes/v0.31.1.md#engine)에 따라 악성으로 표시되면 게이트가 빌드를 막습니다 |
| 기본 브랜치가 아닌 브랜치도 스캔함 | 디스크 여유 확인. 이런 프로젝트는 [소스 보관본을 하나 더](../release-notes/v0.31.1.md#before) 유지할 수 있습니다 |

업그레이드한 뒤에는 커밋을 지정하는 CI 템플릿을 다시 복사하고, 비밀번호 재설정 링크를 다시
요청하고, 이미 익명화한 계정을 정리하십시오. 자세한 내용은
[릴리스 노트](../release-notes/v0.31.1.md#after)에 있습니다.
[형식 호환](#format-compat-default)과 [기록 스위치](#record-switches)의 기본값도 바뀝니다.

## 0.31.1로 올릴 때: 이제 적용되는 `.env` 설정 {#settings-now-passed}

Docker Compose에서는 문서에 있는 설정 가운데 약 서른 개가 컨테이너에 전달되지 않아 `.env`에 적어도 효과가 없었습니다. 0.31.1부터는 전달하므로, 전에 적어 둔 값이 업그레이드할 때부터 적용됩니다. 업그레이드하기 전에 적어 둔 값을 확인하고 필요 없는 것은 지우세요.

<!-- docs-uat: id=upgrade-settings-now-passed kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
grep -nE '^(DISK_GUARD_EXTRA_PATHS|DISK_HARD_LIMIT_PCT|EOL_|JSONB_ROW_SIZE_LIMIT_BYTES|NOTIFICATION_HTTP_TIMEOUT_SECONDS|OAUTH_|PASSWORD_RESET_|(PIPELINE_)?WEBHOOK_(RATE|MAX)|REFRESH_RATE_LIMIT|REGISTRATION_RATE_LIMIT|SBOM_AUTHOR|SCAN_SCOPE_FILTER_|SMTP_(FROM|TIMEOUT|USE_)|TRIVY_TIMEOUT_SECONDS|WEBSOCKET_AUTH)' .env
```

특히 다음을 확인하세요.

- `TRIVY_TIMEOUT_SECONDS`: `1800`보다 작은 값은 지우세요. 전에는 문서가 기본값을 `300`으로 적고 `600`~`900`을 권했지만 실제 제한은 늘 30분이었습니다. 이제 이런 값은 제한 시간을 줄입니다. Helm의 `env.trivy.timeoutSeconds`는 여전히 읽지 않으며, 키는 `env.trivy.sbomTimeoutSeconds`입니다.
- `*_RATE_LIMIT`: `5/minute` 형식으로 적고 0은 쓰지 않습니다. 다른 형식이면 `upgrade.sh`가 컨테이너를 다시 만들기 전에 멈춥니다.
- `DISK_HARD_LIMIT_PCT`: 디스크 사용률이 이 값에 이르면 새 스캔을 막습니다. 설정하지 않으면 `95`입니다. 장애 대응 런북이 `98`을 안내한 적이 있는데, 그 값이 `.env`에 남아 있으면 이제 보호 기준이 느슨해집니다. `95`보다 낮은 값은 지금보다 일찍 스캔을 막습니다.
- `SMTP_USE_STARTTLS=false`: 메일과 메일 서버 비밀번호가 암호화되지 않은 채 전송됩니다.
- `OAUTH_*`, `PASSWORD_RESET_BASE_URL`: `localhost` 주소는 지우세요. 이제 비워 두면 포털의 주소를 씁니다.

GitHub, Google, OIDC로 로그인한다면 제공자에 등록한 콜백 주소를 확인하세요. 이제 포털은 `https://<도메인>/auth/oauth/<제공자>/callback`을 보냅니다(`PORTAL_PUBLIC_URL`을 설정했으면 `https://<도메인>` 대신 그 주소). 전에는 TLS를 끝내는 프록시 뒤에서 `http://`로 보냈으므로, 업그레이드하기 전에 `https://` 주소를 등록해 두지 않으면 제공자가 로그인을 거부합니다. 콜백 주소를 하나만 등록할 수 있는 GitHub OAuth 앱은 두 주소를 함께 둘 수 없으므로 업그레이드하는 시점에 바꾸세요.

`PORTAL_PUBLIC_URL`이 사용자가 접속하는 주소와 다른 호스트이면 콜백도 그 주소로 바뀌므로 그 주소를 등록하세요. 다른 호스트에서 시작한 제공자 로그인은 먼저 공개 주소로 옮겨 가서 그곳에서 끝나므로, 사용자가 공개 주소에 접속할 수 있어야 합니다. `DOMAIN`과 `PORTAL_PUBLIC_URL`을 모두 설정하지 않으면 요청의 주소를 쓰지 않고, 제공자를 통한 로그인은 503을 반환합니다. 포털을 `http://`로 연다면 메일의 링크가 동작하도록 `PORTAL_PUBLIC_URL`에 그 주소를 설정하세요. Helm에서 `ingress.tls.enabled`가 `false`이면 이 경우에 해당하는지 확인하세요. 제공자를 통한 로그인에는 `https://`가 필요합니다. `http://` 포털에서는 브라우저가 로그인 쿠키를 보관하지 않습니다.

## 0.31.1로 올릴 때: 자동화와 코멘트 {#automation-0-31-1}

- `POST /v1/projects/{id}/vulnerabilities:bulk-transition`으로 SCA 결과 여러 건의 상태를 바꾸는 자동화는 `exploitable`, `not_affected`, `false_positive`로 바꿀 때 10자 이상의 `justification`을 보내야 합니다. 거부된 행이 있어도 응답은 HTTP 200이므로 `failed`와 각 행의 `error`(`justification_required`)를 확인하세요.
- 풀 리퀘스트와 머지 요청 코멘트는 프로젝트의 **Git URL**에 적힌 저장소에 달고, 다른 저장소에는 `422`로 답합니다. 코멘트를 받는 프로젝트의 Git URL을 확인하세요. 프로젝트가 같은 GitLab의 다른 호스트 이름으로 클론한다면 그 이름을 `GITLAB_HOST_ALIASES`에 적으세요([GitLab CI](../ci-integration/gitlab-ci.md)).

## 0.31.1로 올릴 때: 저장소 URL을 바꾸는 스크립트 {#repository-url-scripts}

프로젝트에 저장한 Git 토큰은 저장소 URL이 가리키는 서버에만 씁니다. 토큰이 저장된 프로젝트의 `git_url`을 `PATCH /v1/projects/{id}`로 다른 스킴, 호스트, 포트로 바꾸거나 비우는 스크립트는 같은 요청에 `git_credential`이나 `clear_git_credential: true`를 함께 보내야 합니다. 둘 다 없으면 API는 `reason: "git_credential_required"`가 담긴 `422`를 반환하고 아무것도 바꾸지 않습니다. 토큰이 있는지는 프로젝트 응답의 `has_git_credential`로 알 수 있습니다. 같은 서버 안에서 경로만 바꿀 때는 더 보낼 것이 없습니다. [사설 저장소](../user-guide/projects.md#사설-저장소)를 참고하세요.

## 0.31.1로 올릴 때: BomLens 업로드 형식 호환이 켜짐 {#format-compat-default}

`BOMLENS_FORMAT_COMPAT_ENABLED`의 기본값이 켜짐이므로, 업로드한 BomLens SBOM과 가져온
VEX 문서를 엔진이 직접 수행한 스캔과 같은 방식으로 읽습니다
([BomLens 1.15.13 이상이 작성한 SBOM](../ci-integration/sbom-upload.md#bomlens-format)).
기본값은 이 설정이 어디에도 적혀 있지 않을 때만 적용됩니다. 다음 두 값이 있으면 꺼진 채로
남습니다. 하나는 `.env`에 직접 적은 `BOMLENS_FORMAT_COMPAT_ENABLED=false`이고, 다른 하나는
0.31.0 차트로 설치한 Helm 릴리스를 `--reuse-values`로 올릴 때 유지되는
`env.bomlensFormatCompat: false`입니다. 이 값을 지우거나 `true`로 바꾸면 켜집니다. 0.30.1과 0.30.2
차트에는 이 값이 없으므로 `--reuse-values`로 올려도 켜집니다.
`.env.example`의 줄은 주석이므로 `upgrade.sh`가 `.env`에 아무것도 더하지 않습니다.

## SBOM을 키로 서명하는 배포를 올릴 때 {#signing-public-log}

`COSIGN_KEY_PATH`를 설정한 배포에 해당합니다. 0.31.0까지는 키로 만든 SBOM 서명과
attestation을 모두 공개 Rekor 로그에도 기록했습니다. 업그레이드한 뒤에는 따로
설정하지 않으면 기록하지 않습니다.

- **계속 기록하려면** 업그레이드하기 전에 `.env`에
  `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true`를 넣습니다. Helm에서는 `env.extraEnv`에
  `COSIGN_KEY_REKOR_UPLOAD_ENABLED: "true"`를 넣습니다.
- **검증자에게 알리십시오.** 업그레이드한 뒤에 서명한 스캔은 cosign 명령에
  `--insecure-ignore-tlog=true`가 필요하고, 서명을 만든 시각을 보여 주는 로그
  기록이 없습니다. 맞는 명령은 번들마다 들어 있는 `VERIFY.md`에 나옵니다.
  업그레이드하기 전에 만든 서명은 이 옵션이 있든 없든 전과 같이 검증됩니다.
- **이미 로그에 올라간 기록은 그대로 남습니다.** 아무도 지울 수 없고,
  업그레이드하거나 서명을 꺼도 달라지지 않습니다. 기록에는 서명, 공개 키, SBOM의
  SHA-256 다이제스트가 들어 있습니다.
- 인터넷에 접속할 수 없는 배포는 지금까지 서명할 수 없었습니다. 업그레이드한 뒤
  실행하는 소스 스캔부터 서명됩니다.

keyless 서명(`COSIGN_KEYLESS=true`)은 바뀌지 않습니다.
[공개 Rekor 로그](../ci-integration/sbom-signature-verification.md#rekor)를 참고하십시오.

## 0.31.1로 올릴 때: 기록 스위치 기본 켬 {#record-switches}

`FINDING_HISTORY_ENABLED`와 `POSTURE_SNAPSHOTS_ENABLED`는 0.31.1부터 기본으로
켜집니다. 처음 도는 매시 작업이 그때 열려 있는 결과마다 회차를 열고, 첫 스냅샷은 올린
날 기록합니다. 아직 이 기록을 읽는 곳은 없습니다. 계속 꺼 두려면 `.env`에서 변수를
`false`로 정하십시오. Helm에서 `helm upgrade --reuse-values`는
이전 릴리스의 values를 그대로 쓰므로 `env.findingHistory`와 `env.postureSnapshots`는
꺼진 채 남습니다. `true`로 정하거나 `--reset-then-reuse-values` 또는 values 파일로 업그레이드하십시오.

큰 SBOM을 처음 처리하는 시간이 조금 늘고, 업그레이드한 뒤 처음 도는 작업이 이미 있는
취약점의 이력을 채웁니다. 시험 서버(`worker-scan` CPU 4개, PostgreSQL CPU 2개)에서
구성요소 58,725개와 취약점 15,671건이 있는 SBOM의 첫 업로드는 45초에서 약 51초로
늘었고, 취약점 62,684건의 이력을 채우는 데 16초가 걸렸습니다. 실제 시간은 서버와
데이터에 따라 다릅니다.

## 0.31.0으로 올릴 때 {#upgrade-0-31-0}

| 지금 버전 | 올리는 순서 |
|---|---|
| 0.30.1 또는 0.30.2 | [판정 옮기기를 마친 뒤](#sca-verdict-contract) 0.31.0으로 올립니다. 0.30.1에서 0.30.2를 거치지 않아도 됩니다. 0.30.1에서 올린다면 [바꿔야 하는 저장소 토큰](../release-notes/v0.30.2.md#replace-tokens)을 확인하십시오 |
| 0.30.0 이하 | [먼저 0.30.2로](#upgrade-0-31-0-from-older) 올리고, 그곳에서 판정 옮기기를 마친 뒤 0.31.0으로 올립니다. 0.30.2 전의 버전은 `upgrade.sh` 한 번으로 건너뛸 수 있습니다([버전 점프](#skipping-versions)) |

### 0.30.0 이하에서 0.30.2를 거쳐 올리기 {#upgrade-0-31-0-from-older}

이때는 0.30.2의 `upgrade.sh`를 실행합니다. 0.31.0의 스크립트와 세 가지가 다릅니다.

- **`docker-compose.override.yml`을 스스로 읽지 않습니다.** 그 파일에 둔 사설 인증서, 프록시,
  볼륨 설정이 새로 만드는 컨테이너에서 빠집니다. 이 파일이 있고 `.env`에 `COMPOSE_FILE`이
  없다면 아래 코드의 첫 줄들이 `COMPOSE_FILE`을 추가합니다.
- **`.env`의 `WORKER_CPU_LIMIT`를 덮어씁니다.** 호스트의 CPU 수로 바꾸며 최대 4입니다. 다른
  값을 쓰고 있었다면 적어 두었다가 0.31.0으로 올리기 전에 다시 넣으십시오. 0.31.0은 그 값을
  유지합니다.
- **데이터베이스 역할을 나눈 설치에서는 끝까지 실행되지 않습니다.** `.env`의
  `DATABASE_URL_APP`과 `DATABASE_URL_OWNER`에 적힌 데이터베이스 사용자가 다르면, 이 스크립트를
  [실행하기 전에 마이그레이션을 먼저](#upgrade-0-31-0-separate-roles) 하십시오. 그러지 않으면 포털이
  내려간 채 멈춥니다.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2 kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
through=0.30.2
# override 파일이 있고 .env에 COMPOSE_FILE이 없을 때만 줄을 추가
if [ -f docker-compose.override.yml ] && ! grep -q '^COMPOSE_FILE=' .env; then
  echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml' >> .env
fi

git fetch --tags &&
  git checkout "v$through" &&
  sed -i "s/^IMAGE_TAG=.*/IMAGE_TAG=$through/" .env
```

[데이터베이스 역할을 나눈 설치](#upgrade-0-31-0-separate-roles)는 여기서 멈추고, 다음
블록을 실행하지 말고 그 절을 따르십시오. 나누지 않았다면 다음을 실행합니다.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-run kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
bash scripts/upgrade.sh
```

#### 데이터베이스 역할을 나눈 설치 {#upgrade-0-31-0-separate-roles}

`grep '^AUTO_MIGRATE=' .env`가 `AUTO_MIGRATE=false`를 출력하는지 확인하십시오. 다른 값이
나오거나 아무것도 나오지 않으면 `.env`에 이 줄을 넣으십시오. 그러지 않으면 backend가 런타임
역할로 마이그레이션을 시도하다가 멈춥니다. `.env`의
`IMAGE_REGISTRY`가 `ghcr.io/trustedoss`이면 `ghcr.io/bomlens`로 직접 바꾸십시오. 여기서는
`docker-compose pull`을 직접 실행하므로, `upgrade.sh`가 옛 이름을 바꿔 주기 전에 이미지를
받습니다. 위의 첫 블록을 실행한 뒤 아래 명령을 실행합니다. 두 번째 블록이 첫 블록의 `owner` 변수를 쓰므로 두 블록을 같은 셸 세션에서 실행하십시오. 소유자 주소는 `.env`의 `DATABASE_URL_OWNER`이며, 비어 있으면 `DATABASE_URL`입니다([데이터베이스 설정](../reference/env-variables.md#database)). 두 번째 블록은 첫 블록이 준비되었다고 알린 뒤에만 실행하십시오. `stop`부터 두 번째 블록이 끝날 때까지 포털을 쓸 수 없습니다.
PostgreSQL이 실행 중이어야 합니다. 꺼져 있으면 먼저 `docker-compose start postgres`를, 컨테이너가
없으면 `docker-compose up -d postgres`를 실행하십시오.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-roles kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
owner="$(grep -E '^DATABASE_URL_OWNER=.+' .env | tail -1 | cut -d= -f2- | sed -E "s/^(['\"])(.*)\1\$/\2/")"
[ -n "$owner" ] || owner="$(grep -E '^DATABASE_URL=.+' .env | tail -1 | cut -d= -f2- | sed -E "s/^(['\"])(.*)\1\$/\2/")"
[ -n "$owner" ] && echo "owner address found"

if [ -z "$owner" ]; then
  echo "소유자 주소 없음: .env에 DATABASE_URL_OWNER를 넣고 이 블록을 다시 실행하십시오"
elif bash scripts/backup.sh &&
  docker-compose pull &&
  docker-compose stop backend beat worker-default worker-engine worker-scan worker-security-check; then
  echo "두 번째 블록을 실행할 수 있습니다"
else
  owner=
  echo "백업, 이미지 받기 또는 중지 실패: 두 번째 블록을 실행하지 마십시오"
fi
```

블록이 실패로 끝나면 안내 문구 위의 마지막 줄들을 확인하십시오. 백업이나 이미지 받기가
실패하면 이전 컨테이너는 계속 실행 중입니다. `stop`이 실패하면 일부만 멈췄을 수 있으니, 다시
시작한 뒤 원인을 고치고 블록을 다시 실행하십시오.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-roles-start-again kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose start
docker-compose ps
```

여기서 `docker-compose up -d`는 실행하지 마십시오. 새 태그로 컨테이너를 다시 만듭니다.
업그레이드를 그만두려면 `IMAGE_TAG`도 되돌리고 이전 릴리스를 체크아웃하십시오.

0.21.0 이하라면 지금 `worker` 컨테이너 하나를 멈추십시오. `docker ps`로 이름을 찾아
`docker stop <이름>`을 실행합니다. 더 새로운 릴리스는 여기서 멈출 것이 없습니다.
그다음 두 번째 블록을 실행합니다.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-roles-migrate kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
[ -n "$owner" ] || echo "owner가 비어 있음: 첫 블록이 끝나지 않았으니 다시 실행하십시오"
[ -n "$owner" ] \
  && DATABASE_URL="$owner" docker-compose run --rm --no-deps -T -e DATABASE_URL backend alembic upgrade head \
  && bash scripts/upgrade.sh
```

- `upgrade.sh`는 마이그레이션 뒤에 백업을 한 번 더 받습니다. 되돌릴 때는 스크립트가 끝에 무엇을
  안내하든 첫 번째 백업을 쓰십시오. [롤백 명령](#롤백)을 실행하기 전에 0.31.0 태그를 체크아웃하십시오.
  0.30.2의 `restore.sh`는 덤프에서 오류가 나도 계속 진행하고, `docker-compose.override.yml`을 읽지 않습니다.
- 0.25.0 이상에서 올리다 마이그레이션이 실패하면 스키마는 그대로이므로, `docker-compose start`로 이전
  컨테이너를 다시 시작하십시오. 0.24.0 이하에서 올리는 중이면 마이그레이션 일부가 이미 적용됐을 수
  있으니 이전 릴리스를 시작하지 마십시오. 원인을 고치고 두 번째 블록을 다시 실행하거나, 첫 번째 백업으로
  되돌립니다.
- `upgrade.sh`를 먼저 실행해 backend가 unhealthy인 채 멈췄다면 `owner`가 나오는 세 줄을 실행한 뒤 두 번째
  블록을 실행하십시오. 되돌릴 때 쓸 백업은 그 실행이 받은 것입니다.

### 0.30.2로 올린 다음 {#upgrade-0-31-0-after-0-30-2}

그다음 [판정 옮기기를 마치고](#sca-verdict-contract) [2단계](#2단계--업그레이드-래퍼-실행)와 같이 0.31.0으로 올립니다.

`COMPOSE_FILE` 줄은 0.31.0에서도 그대로 두어도 됩니다. 0.31.0이 원래 읽는 파일과 같습니다.
다만 override 파일을 없앨 때는 이 줄도 지우십시오. `docker-compose`는 적힌 파일이 없으면
멈춥니다.

0.30.1이나 0.30.2에서 올릴 때는 0.31.0의 `upgrade.sh`를 실행하므로 이 절차가 필요하지
않습니다.

**마이그레이션.** 0.31.0은 스키마를 `0116`에서 `0145`로 올리는 마이그레이션 28개를
실행합니다. `0117`과 `0119`~`0145`이며 `0118`은 없습니다. 모두 한 트랜잭션에서 실행하므로
하나라도 실패하면 스키마는 `0116`에 그대로 있고, 이전 릴리스를 다시 시작할 수 있습니다.

**소요 시간.** 대부분 빈 테이블이나 빈 열을 추가합니다. 다음은 데이터베이스 크기에 따라
달라집니다.

| 마이그레이션 | 하는 일 | 측정값 |
|---|---|---|
| `0117` | 스캔 결과를 한 번 읽고 판정이 있던 행을 복사합니다 | 큰 데이터베이스에서는 측정하지 않았습니다 |
| `0123` | `security_findings`에 인덱스를 만듭니다 | 결과 1,000,000건에 약 0.11초 |
| `0128` | `security_check_runs`에 인덱스를 만듭니다 | 실행 기록 1,000,000건에 약 0.3초 |
| `0132` | 보존 기간이 지나 결과가 지워진 업로드를 표시합니다 | 그런 업로드 200,000건에 약 6초 |

로컬에서 측정한 값이며 디스크가 느리면 더 걸립니다. 관련 테이블은 마지막 마이그레이션이
끝날 때까지 잠깁니다. `upgrade.sh`는 이때 작업자를 멈춘 상태입니다.

Helm 업그레이드는 이전 파드가 요청을 처리하는 동안 마이그레이션을 실행합니다. `0117`은 스캔
결과를 읽는 것도 막으므로, 마이그레이션이 끝날 때까지 취약점 화면, 게이트 조회, 스캔이
기다립니다. 그 뒤에도 이전 파드는 없어진 열을 찾기 때문에, 새 파드가 준비될 때까지 이전
파드의 취약점 화면, 게이트 조회, 스캔이 실패할 수 있습니다. 진행 중인 스캔이 없을 때
올리십시오. 그동안 실행된 CI 잡은 다시 실행해야 할 수 있습니다.

**업그레이드가 거부되거나 마이그레이션이 실패하면** 스키마는 바뀌지 않으므로 이전 릴리스를
다시 실행할 수 있습니다. `.env`의 `IMAGE_TAG`를 이미 0.31.0으로 바꿨다면, 스택을 시작하기 전에
이전 릴리스로 되돌리고 그 태그를 체크아웃하십시오. 그대로 두면 다음에 시작할 때 0.31.0이
실행되어 마이그레이션을 다시 시도합니다.

**업그레이드를 마친 뒤 되돌리기.** 마이그레이션은 취소할 수 없습니다. [롤백](#롤백)에 따라 `upgrade.sh`가 받아 둔
백업을 이전 릴리스에서 복원하십시오. 업그레이드 뒤에 쓴 내용은 사라집니다. Helm에서는
`helm rollback`이 데이터베이스를 되돌리지 않으므로, 업그레이드 전에 백업을 받아 두었다가 이전
차트 버전으로 복원하십시오.

**0.30.2 이하로 되돌린 뒤.** [롤백 명령](#롤백)은 0.31.0의 `restore.sh`와 `-f` 없는
`docker-compose`를 쓰므로 `docker-compose.override.yml`이 그대로 적용됩니다. 이전 릴리스의
스크립트는 이 파일을 읽지 않습니다. 그 릴리스의 `upgrade.sh`를 실행하기 전에는
[위의](#upgrade-0-31-0-from-older) `COMPOSE_FILE` 줄을 추가하십시오. `restore.sh`는 이 줄도
읽지 않습니다. 그 릴리스에서 복원했다면(예전 백업을 0.30.2에서 복원할 때도 같습니다)
`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`를 차례로 실행해
override가 적용된 컨테이너를 다시 만드십시오.

**풀 리퀘스트 코멘트를 올리는 API 키.** 키를 발급한 사람이나 서비스 계정이 프로젝트의
그룹에서 `developer`보다 낮은 역할이면, 빌드는 실패하지 않고 잡 로그에 경고만 남은 채
코멘트가 올라오지 않으므로 업그레이드 뒤에 그 역할을 확인하십시오
([프로젝트를 바꿀 수 있는 역할](../release-notes/v0.31.0.md#changes)).

그 밖에 달라지는 점은 아래 절에 있습니다.

## 0.31.0으로 올릴 때: 스캔 결과의 판정 열 삭제 {#sca-verdict-contract}

0.31.0은 스캔 결과의 판정, 담당자, 티켓, 처음 탐지 열을 지웁니다(마이그레이션
0117). 판정은 0.30.0부터 결과 기록에 있습니다. 0.30.1이 보관된 프로젝트를 포함해
결과가 있는 모든 프로젝트와 검사를 옮기거나 마감했고, 스캔 결과를 가리키는 두
사람 승인 요청이 더는 없는 데이터베이스에만 설치할 수 있습니다. 이것은 0.30.1이나 0.30.2의
`python -m scripts.sca_verdict_cutover --check`가 알려 주므로 먼저 그곳에서
확인하십시오.

<!-- docs-uat: id=upgrade-sca-contract-check kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
# Docker Compose, 0.30.1이나 0.30.2에서
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
# Helm, 0.30.1이나 0.30.2에서
kubectl -n <namespace> exec deploy/<release>-trustedoss-backend -- \
  python -m scripts.sca_verdict_cutover --check
```

`pairs_left: 0`과 `approvals_left_finding_id: 0`을 출력하고 0으로 끝나면
진행하십시오. 1로 끝나면 그곳에서 옮기기를 마칩니다. 먼저 `--arm`을 할 필요는 없습니다.
`--arm`은 백그라운드 작업을 시작시킬 뿐이고, 아래 명령이 판정을 직접 옮깁니다. `--dry-run`의
출력을 읽은 뒤에 다음 명령을 실행하십시오. 단계마다 무엇이 바뀌는지는
[릴리스 노트](../release-notes/v0.31.0.md#upgrade-action)에 있습니다. Docker Compose에서는
다음을 실행합니다.

<!-- docs-uat: id=upgrade-sca-contract-finish-compose kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
```

출력을 읽은 다음, 옮기고 `--finalize`로 마감할 것을 미리 봅니다.

<!-- docs-uat: id=upgrade-sca-contract-finish-compose-move kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize --dry-run
```

미리 보기를 읽은 다음, 마감하고 확인합니다.

<!-- docs-uat: id=upgrade-sca-contract-finish-compose-finalize kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

Helm에서는 다음을 실행합니다.

<!-- docs-uat: id=upgrade-sca-contract-finish-helm kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
backend=deploy/<release>-trustedoss-backend
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --dry-run
```

출력을 읽은 다음, `backend` 변수가 있는 같은 셸에서 옮기고 남은 것을 미리 봅니다.

<!-- docs-uat: id=upgrade-sca-contract-finish-helm-move kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --finalize --dry-run
```

미리 보기를 읽은 다음, 마감하고 확인합니다.

<!-- docs-uat: id=upgrade-sca-contract-finish-helm-finalize kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --finalize
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --check
```

`fullnameOverride`를 설정했다면 이름은 `<fullnameOverride>-backend`와
`<fullnameOverride>-sca-verdict-check`입니다.

`--finalize`만 실행하면 옮길 수 있는 프로젝트와 검사(`pending`)는
그대로 남습니다. 0.30.1보다 오래된 설치는 먼저 0.30.1의 내용을 담은 0.30.2로 올립니다.

끝나지 않은 데이터베이스에서 업그레이드가 진행되지 않도록 세 곳에서 확인합니다.

- <strong>`upgrade.sh`</strong>는 백업과 이미지 받기 전에 데이터베이스의 스키마 리비전을
  읽습니다. `0117` 이상이면 확인할 것이 없습니다. `0116` 미만(0.30.1보다 오래됨)이면
  바로 멈춥니다. 그 밖에는 실행 중인 백엔드에서, 스택이 내려가 있으면 멈춘 백엔드의
  이미지로 한 번 `--check`를 실행하고, 0이 아닌 값으로 끝나면 할 일을 알리고
  멈춥니다. 스크립트가 없는 릴리스는 0.30.1보다 오래된 것이므로 역시 멈춥니다.
  확인 자체를 실행할 수 없으면(멈춘 백엔드의 이미지가 없거나 이 compose 파일이
  다른 이미지를 가리키면) 옮기기가 끝나지 않았다고 하지 않고 그 이유를 알리며
  멈춥니다. 멈출 때는 백업도 이미지 받기도 하지 않습니다. 멈춰 있던 postgres를
  리비전을 읽으려고 시작하는 것만 예외입니다.
- **Helm**은 같은 `--check`를 새 백엔드 이미지로, 마이그레이션 Job 전에
  pre-upgrade 훅 Job `<release>-trustedoss-sca-verdict-check`에서 실행합니다. 위와
  같이 스키마 리비전으로 판단하고, 이유를 로그에 남기며 릴리스를 실패시킵니다
  (`kubectl logs job/<release>-trustedoss-sca-verdict-check`). 새 설치에는 옮길 것이
  없으므로 pre-install 훅이 아닙니다.
- **마이그레이션**은 무엇이든 바꾸기 전에 같은 조건을 확인하고,
  `the SCA verdict cutover is not finished`와 같은 안내로 실패합니다. 스키마는
  `0116`에 그대로 있으므로 0.30.1을 다시 시작할 수 있습니다.

업그레이드가 하는 일은 다음과 같습니다.

- 스캔 결과에 있던 값을 `vulnerability_finding_verdict_archive`에 복사하고(상태가
  `new`가 아니거나 분석, 담당자, 기한, 티켓이 있던 스캔 결과마다 한 행) 그 열과
  색인, 0.30.0의 쓰기 금지 트리거, `transition_approvals.finding_id`를 지웁니다. 테이블
  잠금마다 최대 10초만 기다리고 스캔 저장을 뒤에 줄 세우지 않고 실패합니다.
  실패하면 덜 바쁜 때에 `upgrade.sh`를 다시 실행하십시오.
- 전환 beat, 전환 스크립트의 `--dry-run`, `--arm`, `--finalize`(`--check`는
  남습니다), 되돌리기 스크립트, 설정 `SCA_VERDICT_CUTOVER_ENABLED`와
  `SCA_VERDICT_FINALIZE_AFTER_DAYS`(Helm은 `env.scaVerdictCutover`,
  `env.scaVerdictFinalizeAfterDays`)를 없앱니다. `.env`와 values 파일에서
  지우십시오. 남아 있어도 읽지 않습니다.
- 처음 보는 프로젝트와 검사는 설정과 상관없이 첫 스캔에서 마감한 상태로
  시작합니다. 취약점의 두 사람 승인 요청은 여전히 스캔 결과의 id(`finding_id`)를
  받습니다. 요청은 그 스캔 결과가 연결된 결과에 저장하고, 응답에는
  `security_finding_id`가 채워져 돌아옵니다.
- Redis에 남아 있던 전환 작업(`trustedoss.sca_verdict_cutover`)은 0.31.0이 더는
  등록하지 않으므로 작업자가 등록되지 않은 작업으로 버립니다. 업그레이드 전에 모든
  프로젝트와 검사를 옮기거나 마감했으므로 잃는 것은 없습니다.

0.31.0 전에 받은 백업은 백업을 받은 릴리스나 0.30.2에서 복원하고 그곳에서 마감한
뒤에 올립니다([복원 직후](../admin-guide/security-check-uploads.md#after-a-restore)).

## 0.31.0으로 올릴 때: 업로드한 SBOM도 재매칭 {#rematch-uploads}

0.30.2까지 [자동 재매칭](../admin-guide/vulnerability-data.md#re-detection)은 업로드한 SBOM을 제외했고, 저장된 SBOM이 없는 스캔이 50개 이상 기다리면 다른 스캔도 처리하지 못했습니다. 0.31.0부터는 둘 다 재매칭하므로 처음 며칠 동안 다음과 같은 변화가 있습니다.

- **예전 결과의 취약점이 늘어납니다.** 몇 달 전에 업로드한 SBOM에는 그동안 공개된 CVE가 한 번에 추가됩니다. 그 프로젝트의 게이트 결과와 위험 점수, SLA 건수도 함께 바뀝니다.
- **알림이 늘어납니다.** 새로 찾은 심각(Critical)과 높음(High) CVE를 알립니다. 스캔 하나는 채널마다 최대 10건과 요약 1건을 보내고, 한 번의 실행(6시간마다)은 최대 `VULN_REMATCH_BATCH_SIZE`개(기본 50)의 스캔을 처리합니다. 알림을 나눠 받으려면 업그레이드 전에 이 값을 낮췄다가 나중에 다시 올리십시오.
- **`/admin/health`에 `degraded` 행이 보입니다.** **CVE 재매칭** 행은 아직 기다리는 스캔을 셉니다. 기본값으로 하루에 200개씩 처리하면서 없어집니다. 대상 스캔이 약 600개를 넘으면 계속 남을 수 있습니다. 이때는 `VULN_REMATCH_BATCH_SIZE`를 올리고(Helm은 `env.extraEnv`에 설정) 작업자 컨테이너를 다시 만드십시오.

브랜치나 태그마다 가장 최근에 업로드한 SBOM만 재매칭하므로, 릴리스 라벨이 있어도 예전 업로드는 제외합니다. 이 SBOM들은 다시 업로드하지 않아도 됩니다. 마이그레이션 0143은 `scans`에 NULL을 허용하는 열 두 개를 추가합니다.

## 0.31.0으로 올릴 때: 한 저장소를 등록한 여러 프로젝트의 Webhook {#webhook-delivery-key}

마이그레이션 0144는 `webhook_deliveries`의 unique 인덱스를 바꿔 중복 전송을 프로젝트마다 따로 확인하게 합니다. 기존 행은 그대로 남고 따로 할 일은 없습니다. 새 인덱스를 만드는 동안에는 이 테이블에 쓸 수 없지만, 최근 `WEBHOOK_DELIVERY_RETENTION_DAYS`(90)일의 전송만 들어 있어 금방 끝납니다.

[여러 프로젝트가 한 저장소를 등록](../ci-integration/webhooks.md#shared-repository)했고 Git 호스트에 프로젝트마다 Webhook이 있다면, 이제 푸시할 때마다 모든 프로젝트를 스캔합니다. 전에는 그중 하나만 스캔했습니다. 이런 저장소에서는 스캔이 늘어납니다.

## 0.31.0으로 올릴 때: 감사 로그에 이미 남은 계정 이름 {#audit-plaintext-rows}

0.31.0부터 감사 로그는 레지스트리, 티켓 시스템, 코드 호스트 연결의 계정 이름과 소셜 로그인의 프로필 사진 링크, 제공자 ID, 증빙 링크에 든 자격 증명을 가려서 기록합니다. 비밀번호에 인코딩하지 않은 `/`가 있으면 가리지 못합니다. 업그레이드 전에 기록된 행은 바뀌지 않습니다. 감사 행은 수정할 수 없고, `AUDIT_LOG_RETENTION_DAYS`만으로는 삭제되지도 않습니다. [내보낸 행을 직접 정리](../admin-guide/audit-log.md#retention)할 때까지 남아 있습니다. 이런 행이 몇 개인지 세는 쿼리는 [계정 이름과 주소](../admin-guide/audit-log.md#account-names)에 있습니다. 이렇게 기록된 토큰은 폐기하세요.

## 마이그레이션 0123 이후로 올릴 때: 결과 우선순위 저장 {#priority-columns}

마이그레이션 `0123`은 `security_findings`에 우선순위 열 다섯 개, 검사 제약 네 개, 인덱스
하나를 더합니다. 데이터는 바꾸지 않으며, `PRIORITY_STORAGE_ENABLED`를 켜기 전에는 이 열에
아무것도 쓰지 않습니다([우선순위를 계산하는 때](../user-guide/devsecops-findings.md#priority-storage)).

이 마이그레이션은 첫 문장부터 커밋할 때까지 `security_findings`의 읽기와 쓰기를 모두
막습니다. 인덱스를 만들면서 그 잠금 아래에서 표 전체를 읽기 때문입니다. 결과 1,000,000건
(587 MB)인 표에서 캐시가 데워진 상태로 로컬에서 측정했을 때 잠금을 잡은 시간은 약 0.11초였고,
캐시가 비어 있으면 표를 한 번 읽는 시간이 더 듭니다. 이 작업은 `upgrade.sh`처럼 작업자를
멈춘 업그레이드 시간에 실행합니다. 잠금은 최대 10초까지만 기다리고, 오래 걸리는 읽기 뒤에서
기다리는 대신 실패합니다. 실패하면 한가한 때에 업그레이드를 다시 실행합니다.

## 0.30.0으로 올릴 때: 취약점 판정 옮기기 {#sca-verdict-cutover}

0.29.x까지는 취약점에 대한 사람의 판정(상태, 분석, 담당자, 티켓, 최초 발견)을
스캔마다 그 스캔의 결과에 저장합니다. 0.30.0부터는 패키지와 취약점마다 결과 하나에
저장하고, 각 스캔의 결과는 그 결과에 연결됩니다. 기본 브랜치 스캔은 그 결과를 스스로
해결하고 다시 엽니다. 옮기는 일은 업그레이드 중이 아니라 업그레이드 뒤에 프로젝트와
검사(`sca`, `container`)마다 이루어집니다. 자세한 내용은
[0.30.0으로 올릴 때: 취약점 판정 옮기기](#sca-verdict-cutover)에,
사용자에게 보이는 변화는
[자동 해결과 재발](../user-guide/triage.md#finding-lifecycle)에
있습니다.

### 업그레이드가 하는 일

- **마이그레이션 세 개, 데이터 마이그레이션은 없습니다.** `0113`은 포털 스캔
  기록에 스캔을 시작한 사람을 기록하고, `0114`는 옮긴 프로젝트와 검사의 스캔
  결과에서 옮긴 열을 쓰는 일을 거부하는 트리거를 붙이며, `0115`는 프로젝트와
  검사마다 거부 기록과 beat를 켜는 표식을 추가합니다. 각각 테이블 잠금을 최대
  10초까지 기다리고, 그 안에 얻지 못하면 쓰기를 뒤에 쌓아 두지 않고 실패합니다.
  실패하면 덜 바쁜 시간에 `upgrade.sh`를 다시 실행하십시오. 다시 쓰는 테이블은
  없습니다.
- **옮기기 beat는 켜져 있지만 아직 아무것도 옮기지 않습니다.**
  0.30.0부터 `SCA_VERDICT_CUTOVER_ENABLED`(Helm은 `env.scaVerdictCutover`)의
  기본값은 `true`입니다. 그래도 운영자가 이 설치에서 아래 미리 보기를 한 번
  실행하기 전까지 beat는 기다립니다. 그때까지 beat는 실행할 때마다 `not_armed`로
  건너뛴 실행으로 기록되고, 읽기와 쓰기는 0.29.x와 같습니다.

### 옮기기를 미리 보고 beat 켜기

업그레이드한 뒤 모든 프로젝트를 대상으로 미리 보기를 실행합니다. 미리 보기만으로는
beat가 켜지지 않습니다.

<!-- docs-uat: id=upgrade-sca-cutover-preview kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_verdict_cutover --dry-run
```

Helm에서 배포 이름은 `<release>-trustedoss-backend`이고, 차트의
`fullnameOverride`를 설정했으면 `<fullnameOverride>-backend`입니다.

미리 보기는 프로젝트와 검사마다 옮기기를 끝까지 해 본 뒤 되돌리고,
`armed: no (preview only; rerun with --arm to arm)`로 끝납니다. 판정은 바꾸지 않고,
쓰는 것은 찾은 거부 사유뿐입니다. 다음 건수를 확인하십시오.

- `pairs_cut_over`: 지금 실행하면 옮길 프로젝트와 검사의 수입니다. 남길 것은
  `skipped_<reason>`으로 셉니다(상태 목록은
  [0.30.0으로 올릴 때: 취약점 판정 옮기기](#sca-verdict-cutover)에 있습니다).
- `verdicts_transferred`와 `conflicts`: 옮길 사람의 판정 수와, 스캔마다 판정이
  달랐던 결과의 수입니다. 가장 최근 판정을 남깁니다. 그런 결과의 감사 항목에는 밀린
  판정 중 가장 최근 20개를 적고 나머지는 수만 셉니다.
- `first_resolution_fixed`와 `fixed_reopened`: 현재 기본 브랜치 스캔이 더는
  보고하지 않아 해결할 결과의 수와, 그 스캔이 아직 보고해서 다시 열 `fixed` 판정의
  수입니다.
- `gate_read_changes`와 `gate_fixed_read_new`: 풀 리퀘스트 스캔처럼 기본 브랜치
  스캔이 아닌 스캔에서 빌드 게이트 결과가 달라지는 결과의 수와, 그중 그 스캔에서
  열린 것으로 읽히는 `fixed` 판정의 수입니다.
- 프로젝트의 이미지, SBOM 주제, 소스마다 `unit` 줄이 하나씩 나옵니다. 가장 최근
  기본 브랜치 스캔이 결과를 한꺼번에 너무 많이 잃었으면 `held=empty_scan`이나
  `held=drop`이 붙고, 그 단위는 그대로 둡니다.

건수가 예상과 맞으면 같은 미리 보기에 `--arm`을 붙여 beat를 켭니다.

<!-- docs-uat: id=upgrade-sca-cutover-arm kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run --arm --operator <your-name>
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_verdict_cutover --dry-run --arm --operator <your-name>
```

`armed: yes`로 끝나면 beat를 켜는 표식과 감사 항목을 남깁니다. 옮기기는 beat의
다음 실행, 곧 15분 안에 시작됩니다. 실패했거나 잠금을 얻지 못했거나 시간 예산을 넘긴
프로젝트와 검사가 있으면(다시 실행하거나 `--pair-seconds 0`을 주어 실행합니다), 또는
`SECURITY_FINDING_STATES_ENABLED`가 꺼져 있으면 `armed: no`로 끝나고 종료 코드 1을
돌려줍니다. `--arm`은 모든 프로젝트를 대상으로 한 `--dry-run`에만 쓸 수 있고,
`--project`와 함께 쓰거나 `--dry-run` 없이 쓰면 사용법 오류(종료 코드 2)로 멈춥니다.

켜기 전이든 뒤든 beat를 멈추려면 `.env`에 `SCA_VERDICT_CUTOVER_ENABLED=false`를
설정하고(Helm은 `env.scaVerdictCutover=false`) 컨테이너를 다시 만듭니다
(`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`.
docker-compose 1.29는 컨테이너를 제자리에서 다시 만들지 못합니다). 어느 쪽이든 0.31.0으로
올리기 전에 옮기기를 끝내야 합니다(아래 참고).

### 옮기는 상황 확인하기

**/admin/health**의
[취약점 판정 패널](../admin-guide/disk-and-health.md#sca-verdict-cutover-panel)에서
상태별 프로젝트와 검사의 수, beat를 켰는지와 누가 켰는지, 기본 브랜치를 정해야 하는
프로젝트, 시간을 계속 넘기는 프로젝트, 마지막 일일 정합 점검 결과를 볼 수 있습니다.
같은 내용이 관리자 상태에도 있습니다.

<!-- docs-uat: id=upgrade-sca-cutover-status-api kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
```
GET /v1/admin/sca-verdict-cutover
```

`--check`는 아직 남은 프로젝트와 검사와 그 이유를 보여 주고, 하나라도 남아 있으면
종료 코드 1을 돌려줍니다.

<!-- docs-uat: id=upgrade-sca-cutover-check kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

기본 브랜치 스캔이 없거나(`no_baseline_scan`) 오래된 것만 있는(`stale_baseline_scan`)
프로젝트는 기본 브랜치를 정하고 스캔할 때까지 남습니다. 프로젝트 개요 화면이
구성원에게 이를 알립니다.

0.30.x에서는 `python -m scripts.sca_verdict_reverse_sync`로 프로젝트와 검사를
스캔 결과로 되돌릴 수 있었습니다(먼저 beat를 꺼야 합니다. 그러지 않으면 다음
실행에서 다시 옮깁니다). 0.31.0은 이 기능을 없앴습니다
([없어진 되돌리기 기능](#sca-verdict-reverse-sync)).

### 0.30.1은 반드시 거쳐야 하는 버전입니다 {#sca-verdict-cutover-required}

0.31.0은 스캔 결과의 판정 열을 없앱니다. 보관된 프로젝트를 포함해
옮기지도 마감하지도 않은 프로젝트와 검사가 남아 있거나, 아직 스캔 결과를 가리키는
두 사람 승인 요청이 있으면 그 릴리스의 마이그레이션은 멈춥니다. 그 릴리스의
`upgrade.sh`와 Helm 업그레이드는 먼저 설치에서 `--check`를 돌려 종료 코드가
1이면 멈춥니다([0.31.0으로 올릴 때](#sca-verdict-contract)). 0.30.0만으로는 부족합니다. 0.30.1로 올리고
옮기기와 마감이 끝나 `--check`가 `pairs_left: 0`과 `approvals_left_finding_id: 0`을
출력하고 0으로 끝난 뒤에 다음으로 넘어가십시오. 여러 버전을 한 번의 `upgrade.sh`로
건너뛸 때도 0.30.1을 빠뜨리지 마십시오. 0.30.2는 0.30.1의 내용을 모두 담고 있어
대신 쓸 수 있습니다.

아무것도 옮길 수 없는 프로젝트와 검사는 마감합니다. 0.30.1의
`python -m scripts.sca_verdict_cutover --finalize`는 첫 해결과 기한 없이 판정을
옮기고, 켜진 beat는 같은 상태로 `SCA_VERDICT_FINALIZE_AFTER_DAYS`(기본 30일) 동안
남은 프로젝트와 검사를 마감합니다. 마감한 프로젝트와 검사는 옮긴 것으로 세므로
`upload_only`, `no_baseline_scan`, `stale_baseline_scan`이 더는 업그레이드를 막지
않습니다. 일반 실행이나 `--finalize`가 두 사람 승인 요청도 옮깁니다. beat의 대기보다
빨리 끝내려면 미리 보기 뒤 `--finalize`를 한 번 실행하십시오.
[마감한 검사](#sca-verdict-finalize)를
보십시오.

**에어갭 설치.** 0.30.2의 [오프라인 번들](../admin-guide/offline-install.md)을 만들어
업그레이드합니다. 그곳에서 미리 보기와 옮기기를 실행하고, 옮기지 못한 것은 `--finalize`로
마감해 `--check`가 0으로 끝난 뒤에 0.31.0의 번들을 들여오십시오. 옮기기는 데이터베이스만 읽으므로 네트워크
접근이 필요 없습니다. `upgrade.sh`는 이미지를 받아 오므로, 호스트가 접근할 수 있고 해당 이미지가
있는 레지스트리가 필요합니다.

<span id="컨테이너-스캔-식별자-교정-이후"></span>

## 컨테이너 스캔 식별자 교정 이후 (v0.21.0) {#container-scan-identity}

지금까지 컨테이너 스캔은 이미지에 무엇이 들어 있든 모든 패키지를 Alpine 패키지로 기록했습니다. `pkg:apk/{이름}@{버전}`에 패키지 타입 `apk` 였습니다. Rocky 이미지의 rpm도, Debian 이미지의 deb도, Python 이미지 안의 pip도 모두 잘못된 생태계로 목록에 올랐습니다. 취약점을 놓치지는 않았기 때문에 개수는 맞고 값만 틀린 상태였습니다.

이제는 스캐너가 알려 주는 생태계를 그대로 기록합니다. rpm이나 deb 기반 이미지를 스캔한 적이 있는 배포에 한해 두 가지가 달라집니다.

- 기존에 저장된 행은 다시 쓰지 않습니다. 지난 스캔은 그때 저장한 식별자를 그대로 유지합니다. 그 스캔이 실제로 본 값이기 때문입니다. 교정된 목록을 보려면 이미지를 다시 스캔하세요.
- 다시 스캔하면 그 프로젝트의 취약점 판정이 초기화됩니다. 최초 발견 시각과 분석가가 내린 판정(수용, 오탐 등)은 컴포넌트를 기준으로 이어지는데, 교정된 패키지는 다른 컴포넌트이기 때문입니다. rpm·deb 이미지를 다시 스캔하면 취약점이 새로 발견된 것으로 나오고 판정을 다시 입력해야 합니다.

Alpine 이미지만 스캔해 온 배포는 영향이 없습니다. 그 값은 원래 맞았습니다.

## 업그레이드 뒤 패키지 식별 {#package-identity-backfill}

`sca`와 `container` 결과는 패키지와 취약점으로 식별합니다. 이번 릴리스부터는
SARIF 업로드와 포털 자체 스캔이 패키지를 같은 방식으로 읽습니다. rpm의 `epoch`
한정자는 버전에 남기고(`pkg:rpm/rocky/openssl@1:3.0.7-24.el9`), 이름, 네임스페이스,
버전 안에 있는 `/`, `@`, `%`는 퍼센트 인코딩합니다. 그래서 서로 다른 두 패키지가
같은 식별을 갖는 일이 없습니다. 사용자 이름이나 토큰이 든 URL
(`git+https://user:token@host/...`)이 들어 있는 purl은 그 부분을 빼고 읽습니다.
이때 경로를 디코딩한 뒤 사용자 이름과 토큰을 빼고 다시 읽으므로, 인코딩 방식만 다른
두 purl이 같은 식별을 가질 수 있습니다. 자격 정보를 결과에 남기지 않으려고 이 점을
감수합니다.
업그레이드 전에 저장한 결과도 새 방식으로 옮기므로,
업로드와 스캔이 함께 보고한 패키지는 결과 하나로 남고, 이 변경 때문에 결과가 새로
생기거나 해결된 것으로 보이지 않습니다. 바뀌는 결과는 epoch가 있는 rpm 패키지와,
이름에 그런 문자가 든 드문 패키지의 결과뿐입니다.

이 일은 `worker-security-check`에서 15분마다 실행하는 작업
`trustedoss.sca_identity_backfill`이 맡으므로 따로 할 일은 없습니다. 이 작업은 스캔
당시 연결하지 못한 스캔 결과도 연결합니다(같은 프로젝트와 검사의 업로드가 판정
잠금을 오래 잡고 있었던 경우). 남은 일이 없으면 한 번 실행할 때 데이터베이스를 짧게
두 번 읽을 뿐입니다. 프로젝트와 검사마다 [판정 잠금](../admin-guide/security-check-uploads.md#findings-workflow-lock)을
잡은 트랜잭션 하나로 옮깁니다. 작업이 아직 옮기지 않은 검사에 업로드가 들어오면
업로드 처리가 먼저 옮깁니다. 아직 없는 결과에 연결해야 하는 스캔은 그 트랜잭션이
끝난 뒤 연결 작업이 다시 연결합니다. 그래서 업로드가 잠금을 잡은 채 스캔 전체를 다시
연결하는 일은 없습니다.

업로드한 결과는 마지막 업로드가 보낸 purl로 옮기며, 포털은 이 purl을 결과와 함께
보관합니다. 그 purl이 너무 커서 보관하지 못했다면 결과는 예전 식별을 그대로
유지합니다(작업 로그의 `no_raw_input`). 그 결과가 epoch가 있는 rpm 패키지라면 다음
업로드가 새 결과를 만들고, 예전 결과는 더 이상 보이지 않아 해결된 것으로 처리됩니다.
새 결과에 연결해야 하는 스캔 결과는 연결 작업이 연결할 때까지(그 작업이 실행되지
않으면 이 작업의 다음 실행 때까지) 연결을 풀어 둡니다.

업로드의 결과와 스캔의 결과가 같은 패키지로 밝혀지면 결과 하나로 합칩니다.
업로드의 결과가 id, 상태, 담당자, 예외, 승인, 감사 이력을 그대로 지니고, 스캔
결과는 그 결과에 연결하며, 다른 행은 지웁니다. 바뀌거나 합친 결과는 모두 감사
로그에 사유 `fingerprint_recompute`로 남습니다(프로젝트와 검사마다 500행까지 남기고,
넘는 수는 요약 행에 건수로 남깁니다). 두 결과가 모두 상태나 결정을 이미 갖고 있으면(예를 들어 두 업로드가 같은 rpm
패키지를 `bash@5.1?epoch=1`과 `bash@1:5.1`로 적은 경우) 어느 쪽도 지우지 않습니다.
두 결과는 각자의 식별을 유지하고, 그 프로젝트와 검사의 나머지는 옮기며, 충돌은 감사
로그와 로그(`sca_identity_backfill.merge_conflict`)에 한 번만 남습니다. 그 패키지의
다음 업로드는 이미 새 방식으로 저장된 결과와 만나고, 업로드가 이전에 판정한 예전 결과는
더 이상 보이지 않아 자동으로 해결 처리됩니다. 예전 결과의 상태와 이력은 그대로
남습니다. 아래 점검 명령은 두 결과가 모두 남아 있는 동안 충돌을 열린 것으로 셉니다. 이런
경우가 생기면 BomLens Portal 프로젝트에 이슈로 알려 주십시오.

지금 바로 실행하거나 남은 일이 있는지 보려면 아래 명령을 씁니다. 옮기지 않은
프로젝트와 검사, 연결하지 않은 스캔 결과, 열린 충돌 중 하나라도 남아 있으면 종료
코드 1로 끝납니다.

<!-- docs-uat: id=sca-identity-backfill-script kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_identity_backfill
docker-compose exec backend python -m scripts.sca_identity_backfill --check
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_identity_backfill --check
```

## 취약점 판정 옮기기: 0.31.0이 없애는 열 {#sca-verdict-cutover-removal}

프로젝트의 `sca`, `container` 취약점의 상태, 분석, 담당자, 티켓, 처음 탐지 시각은
각 스캔의 결과가 연결된 결과 하나에 둡니다. 0.30.x까지는 검사를 그곳으로
옮기거나(0.30.0의 전환) 마감하기(0.30.1) 전까지 스캔마다 그 스캔의 결과에
두었습니다. 0.31.0은 스캔 결과에서 그 열을 지우고(마이그레이션 0117), 옮기는 기능도
함께 없앴습니다. beat `trustedoss.sca_verdict_cutover`, 켜기 전 미리 보기,
`--finalize`, 되돌리기 스크립트, 설정 `SCA_VERDICT_CUTOVER_ENABLED`와
`SCA_VERDICT_FINALIZE_AFTER_DAYS`가 없어졌습니다. 0.31.0으로 올릴 때는 모든
프로젝트와 검사를 먼저 옮기거나 마감했는지 확인합니다
([0.31.0으로 올릴 때](./upgrade.md#sca-verdict-contract)).

새 프로젝트의 첫 스캔이나 기존 프로젝트의 첫 컨테이너 스캔처럼 처음 보는
프로젝트와 검사는 첫 스캔이 결과를 저장할 때 마감한 상태(`new_pair`)로
시작합니다. 그 뒤 첫 기본 브랜치 스캔이 보고한 결과를 열고 기한을 시작합니다
([마감한 검사](#sca-verdict-finalize)).

0.31.0이 열을 지울 때 스캔 결과에 있던 값은 테이블
`vulnerability_finding_verdict_archive`에 남깁니다. 상태가 `new`가 아니거나 분석,
담당자, 기한, 티켓 중 하나라도 있던 스캔 결과마다 한 행이며, 스캔 결과와 그
스캔, 프로젝트, 연결된 결과, 지운 열을 모두 담습니다. 옮길 때 남긴 감사 로그
항목은 결과마다 서로 다른 판정을 20개까지만 적고 분석 출처와 VEX 출처를 빼지만, 이
테이블에는 모두 있습니다. 포털은 이 테이블을 읽지 않으며 감사를 위해 둡니다.
프로젝트를 지우면 그 행도 지우고, 사용자를 지우면 다른 곳과 같이 이름을 비웁니다.

`bomlens_portal_sca_verdict_pairs`, 관리자 상태, 프로젝트 페이지는 지금도
프로젝트와 검사마다 어디에 있는지 읽습니다. 스캔이 있는 프로젝트와 검사는 모두
`cut_over`이고, 마감한 것은 마감한 이유가 된 상태별로 `finalized`에도 셉니다.

스크립트에 남은 동작은 업그레이드가 실행하는 `--check` 하나입니다(업그레이드
안내 참고). 0.31.0에서는 열이 이미 없으므로 0으로 끝납니다.

<!-- docs-uat: id=sca-verdict-contract-check kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

작업 `trustedoss.sca_verdict_consistency`는 매일 03:25 UTC에 판정마다 한 곳에만
있는지 점검합니다. 결함 종류는 [메트릭 수집](../admin-guide/disk-and-health.md#metrics)의
`bomlens_portal_sca_verdict_consistency_defects` 설명에 있습니다. 결함을 찾은
날에는 모든 슈퍼 관리자가 결함 수와 프로젝트·검사 수를 알림으로 받습니다. 관리자
상태는 프로젝트별로 보여 줍니다.

<!-- docs-uat: id=sca-verdict-cutover-status kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
```
GET /v1/admin/sca-verdict-cutover
```

프로젝트의 현재 스캔 취약점 목록은 그 스캔이 기본 브랜치 스캔일 때만 기본
브랜치의 자동 해결을 보여 줍니다. 가장 최근 스캔이 풀 리퀘스트 스캔이나 업로드한
압축 파일이면 지난 스캔처럼 사람의 판정을 보여 줍니다.

### 마감한 검사 {#sca-verdict-finalize}

마감한 프로젝트와 검사(0.30.1의 `--finalize`나 beat가 마감한 것, 또는 새로 생긴
`new_pair`)는 옮긴 검사처럼 판정을 결과 기록에 두지만, 옮길 때 더하던 일은
없습니다.

- **첫 해결이 없습니다.** 기본 브랜치 스캔으로 열거나 해결한 것이 없으므로, 상태가
  없던 결과는 풀 리퀘스트 스캔만 보고한 결과처럼 계속 상태가 없습니다. 취약점
  목록, 결과 드로어, CSV 내보내기, 빌드 게이트는 사람의 판정을 보여 주고, 아무도
  정하지 않은 결과는 `new`로 보여 줍니다. 사람이 정한 `fixed`는 풀 리퀘스트
  스캔처럼 기본 브랜치가 아닌 스캔에서 열림으로 읽힙니다.
- **기한이 없습니다.** 조치 기한이 시작되지 않았으므로 기한 초과 수와 기한 알림에
  들어가지 않고, 드로어에도 기한이 없습니다. 기본 브랜치가 아닌 스캔의 취약점
  목록은 지난 스캔처럼 처음 탐지 시각과 약속한 날짜로 계산한 기한을 보여 줍니다.

마감한 검사의 다음 기본 브랜치 스캔은 옮긴 검사와 같이 판정합니다. 보고한
결과를 사람의 판정이 있으면 그 판정으로 열고 기한을 시작하며, 그 뒤 스캔이 더는
보고하지 않는 결과는 해결합니다. 기본 브랜치 스캔이 없는 프로젝트의 검사는 그런
스캔이 생길 때까지 마감한 상태로 있습니다. 프로젝트의 기본 브랜치를 스캔이
가리키는 브랜치로 정하거나 저장소를 git으로 스캔하십시오.

### 없어진 되돌리기 기능 {#sca-verdict-reverse-sync}

0.30.x에서는 프로젝트와 검사를 스캔 결과로 되돌릴 수 있었습니다
(`python -m scripts.sca_verdict_reverse_sync`). 0.31.0은 판정을 담던 열을 지웠고 그
스크립트도 함께 없앴습니다. 옮기기 전 상태로 돌아가려면 옮기기 전에 받은 백업을
그 백업을 받은 릴리스에서 복원하십시오([복원 직후](../admin-guide/security-check-uploads.md#after-a-restore)).

## 흔한 문제

### `KeyError: 'ContainerConfig'`

docker-compose 1.29가 Docker Engine 26 이상에서 컨테이너를 재생성할 때 발생합니다. 0.23.1까지의 래퍼는 여기서 멈추며 일부 서비스가 이전 버전으로 남습니다. 새 릴리스를 체크아웃하고 `bash scripts/upgrade.sh`를 다시 실행하세요. 설정을 바꾼 뒤 직접 `docker-compose up -d`를 실행할 때는 `docker-compose stop`과 `docker-compose rm -f`를 먼저 실행합니다.

### `alembic upgrade head`가 제약 조건 위반으로 실패

대개 실제 데이터 문제입니다. 기본값보다 앞선 행이 있는데 NOT NULL 컬럼이 추가된 경우 등입니다. 백업을 복원하고 문제 행을 분석한 후 이슈 트래커에 마이그레이션 문제를 보고하세요.

### Health 프로브가 60초 후 타임아웃

풀이 더 긴 워밍업이 필요한 서비스를 다운시켰을 수 있습니다(예: JRE 업그레이드 후 워커). 로그를 확인하세요.

<!-- docs-uat: id=upgrade-tail-logs kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose -f docker-compose.yml logs --tail=200 backend worker-scan worker-build worker-default worker-engine worker-security-check
```

backend는 떠 있는데 worker가 떠 있지 않으면 스캔이 큐에 쌓이기만 합니다. 기본 엔진에서는 스캔이 `worker-engine`에서 실행됩니다. 워커를 수동으로 재시작:

<!-- docs-uat: id=upgrade-restart-workers kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose -f docker-compose.yml restart worker-scan worker-build worker-default worker-engine worker-security-check beat
```

### 이미지 풀 거부 (403 / 401)

레지스트리 자격증명이 만료되었습니다. 재인증:

<!-- docs-uat: id=upgrade-registry-login kind=shell ctx=host tier=manual waiver=registry-credentials-placeholder -->
```bash
docker login <your-registry>
```

이후 `bash scripts/upgrade.sh`를 다시 실행합니다.

## 함께 보기

- [백업·복원](../admin-guide/backup-and-restore.md)
- [시스템 상태 대시보드](../admin-guide/disk-and-health.md)
- [릴리스 노트](https://github.com/bomlens/bomlens-portal/releases)
