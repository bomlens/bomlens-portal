---
id: docker-compose
title: Docker Compose 설치
description: docker-compose V1과 번들 설치 마법사로 Linux 호스트에 BomLens Portal을 설치하는 단계별 안내.
sidebar_label: Docker Compose
---

# Docker Compose 설치

자체 호스팅 환경에 권장하는 설치 경로입니다. `scripts/install.sh` 마법사가 이미지 풀, 비밀값 생성, 첫 `super_admin` 사용자 생성을 일괄 수행합니다. Alembic 마이그레이션은 backend 컨테이너가 기동 시 자동 적용하므로(`AUTO_MIGRATE`, 기본 `true`), 아래 두 경로 모두 수동 `alembic upgrade head`가 필요 없습니다. Docker 캐시가 따뜻한 상태라면 보통 10분 이내에 끝납니다.

:::note 대상 독자
Linux 호스트에서 `sudo` 권한을 가진 운영자. `docker-compose`와 기본 셸 사용에 익숙해야 합니다. 최종 사용자 대상은 아닙니다. 설치 완료 후 URL을 안내하세요.
:::

## 사전 요구사항

- **Linux 호스트** (Ubuntu 22.04 LTS, Debian 12, RHEL 9에서 검증). macOS는 개발용으로만 작동하며 프로덕션 대상이 아닙니다.
- **Docker Compose.** `docker-compose`(V1, 하이픈)가 프로젝트 표준입니다. `install.sh` 마법사는 V1이 없으면 `docker compose`(V2) 플러그인으로 대신 동작하지만, `scripts/backup.sh`, `scripts/restore.sh`, `scripts/upgrade.sh`는 V2만 있는 호스트에서 "docker-compose (V1) is required."를 내고 멈추므로 cron 백업이 매일 밤 실패합니다. 운영 호스트에는 V1 1.29.2를 설치하십시오(아래). [V1/V2 안내](#왜-docker-compose-v1-인가) 참고.
- **`python3`**: `install.sh`와 `upgrade.sh`가 호스트에서 `.env`를 고치는 데 씁니다.
- **`openssl`**: SECRET_KEY와 데이터베이스 비밀번호 생성에 사용.
- **`curl`**: 설치 후 health 프로브에 사용.
- **외부 HTTPS 접근**: 포털 이미지 **및** Trivy DB가 게시되는 GitHub Container Registry(`ghcr.io`)에 도달 가능해야 합니다. air-gapped 운영은 Trivy DB를 사내 OCI 레지스트리에 미러링하는 방식으로 지원합니다. [취약점 데이터 — Air-gapped 운영](../admin-guide/vulnerability-data.md#air-gapped) 참조.
- **디스크**: 50 GB 이상 여유. 어림값으로 포털과 스캔 엔진 이미지가 약 13 GB이고, 스캔하는 언어마다 받는 cdxgen 이미지가 하나당 3~6 GB입니다. 업그레이드하면 이전 이미지를 지울 때까지 두 릴리스의 이미지가 함께 남습니다. 여기에 데이터베이스, 작업 공간, 최소 7일치 백업이 더해집니다. 백업에는 작업 공간 전체가 들어가므로 바쁜 설치에는 더 두십시오.
- **CPU/RAM**: 최소 4 vCPU / 8 GB RAM. 실제 소스 스캔(cdxgen + scancode)은 워커에서 ~6 GB까지 사용하므로 여유를 확보해 두세요. 평가용 스택의 사양은 [빠른 시작](../quickstart.md)이 기준입니다.

환경 검증:

```bash
docker-compose --version           # Compose 1.x (권장)
# …V2 플러그인만 있다면 마법사가 다음으로 폴백합니다:
docker compose version             # Compose v2.2.3 이상
openssl version
curl --version
python3 --version
df -h /                            # 50 GB 이상 여유
```

Docker Engine을 설치한 뒤 Compose V1(버전 고정)을 설치하려면 다음과 같이 합니다.

```bash
sudo curl -L "https://github.com/docker/compose/releases/download/1.29.2/docker-compose-$(uname -s)-$(uname -m)" \
  -o /usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
docker-compose --version    # docker-compose version 1.29.2
```

## 평가용 설치 (dev 스택)

프로덕션 호스트를 준비하기 전에 BomLens Portal을 *체험*하고 싶으신가요?
**dev 스택**(`docker-compose.dev.yml`)은 클론에서 포털을 띄우고 현실적인 데모
데이터를 시드합니다. 클론·마이그레이션·`up`·시드·로그인 계정까지의 절차는
[빠른 시작](../quickstart.md)이 단일 기준입니다. [실제 저장소 첫
스캔](../quickstart.md#first-real-scan)으로 끝납니다. 본 페이지는 빠른 시작이
다루지 않는 것만 담습니다: 프로덕션 사양, TLS, 그리고 아래의 설치 마법사.

:::note 언제 사용하나
노트북이나 일회용 클라우드 VM. 필요한 사양과 첫 시작에 걸리는 시간(이미지를 빌드합니다)은 빠른 시작에 있습니다. 실제 배포에는
[설치 마법사](#2단계--설치-마법사-실행)를 사용하세요. dev 스택은 프로덕션
하드닝(TLS, 역할 분리, 6 GB 스캔 워커)을 첫 체험의 낮은 마찰과 맞바꿉니다. 공개
인터넷에 노출하지 마세요.
:::

### 취약점이 보이는 경로

시드된 데모 데이터셋은 finding을 직접 제공하며, 워커는 인터넷 egress가 있으면
첫 부팅에 Trivy DB를 다운로드합니다. Trivy와 DB는 모두 워커 컨테이너 내부에
있으므로 호스트에 외부 취약점 엔진이 필요 없습니다.

air-gapped 평가(`ghcr.io` egress 없음)는 [취약점 데이터 — Air-gapped 운영](../admin-guide/vulnerability-data.md#air-gapped) 참조.

:::warning dev 스택 ≠ 프로덕션
실제 소스 스캔(cdxgen + scancode)은 워커에서 ~6 GB까지 치솟습니다. dev 스택은
**시드된 데이터 탐색**용이지 프로덕션 스캔용이 아닙니다. 작은 스캔은 가능하지만
큰 레포에서는 어렵습니다. dev 스택은 TLS와 L1 DB 역할 분리도 생략하므로 공개
인터넷에 노출하지 마세요. 첫 체험 이상의 용도에는
[설치 마법사](#2단계--설치-마법사-실행)를 사용하세요.
:::

다 사용한 뒤의 정리는 [빠른 시작 - 스택 종료](../quickstart.md#스택-종료)를
참고하세요.

## HTTPS 배포의 사전 요구사항 {#prerequisites-for-https-deployments}

마법사를 실행하기 전에 호스트가 다음 세 가지 조건을 만족하는지 확인하세요.
마법사는 이를 검증하지 않으며, 하나라도 누락되면 Traefik이 조용히 실패합니다.

- **DNS**: 사용할 도메인(예: `oss.acme.com`)의 `A` 레코드(또는 `CNAME`)가
  호스트의 공개 IP를 가리켜야 합니다. `dig +short oss.acme.com`으로 확인합니다.
- **방화벽**: `80`번과 `443`번 포트가 공개 인터넷에서 도달 가능해야 합니다.
  Traefik은 `:80`에서 HTTP-01 챌린지를 사용해 Let's Encrypt 인증서를 발급하며,
  성공 후에는 모든 트래픽을 `:443`으로 리다이렉트합니다. UFW, 클라우드 제공자
  방화벽, 보안 그룹 모두 두 포트가 열려 있어야 합니다.
- **TLS_EMAIL**: 마법사는 공개 URL이 `https://...` 일 때 이 값을 수집합니다.
  Let's Encrypt가 만료 경고와 레이트 리밋 상승을 이 주소로 보내므로,
  실제로 확인하는 메일함을 사용하세요.

`https://localhost`로 시험 설치할 때는 위 셋이 적용되지 않습니다. 마법사는
TLS_EMAIL을 묻지 않고, Traefik은 자체 인증서를 쓰므로 브라우저가 경고를
표시합니다.

공개 URL은 `https://`로 시작해야 합니다. 운영 환경(`APP_ENV=prod`, 기본값)에서는
주소가 `http://`이면 backend가 시작하지 않으므로, 마법사는 아무것도 시작하기 전에
이런 주소를 거부합니다.

## 클론 없는 설치는 지원하지 않습니다 {#quick-install-no-clone}

레포를 클론하지 않고 compose 파일과 `.env.example`만 내려받아 설치하는 방식은 지원하지 않습니다. 운영용 `.env`에는 `SECRET_KEY`와 Postgres 비밀번호 외에도 `API_KEY_HMAC_SECRET`, 새 데이터베이스 비밀번호를 담은 `DATABASE_URL`, 런타임 DSN, 기본 스캔 엔진이 쓰는 스캔 볼륨과 네트워크가 필요합니다. [`scripts/install.sh`](https://github.com/bomlens/bomlens-portal/blob/main/scripts/install.sh)가 이 값을 모두 설정하고 엔진용 이그레스 네트워크 `trustedoss-scan-egress`도 만들므로 마법사를 사용하십시오.

클론은 마법사와 compose 파일을 얻는 용도일 뿐입니다. 호스트에서 이미지를 빌드하지 않습니다. 마법사가 GitHub Container Registry에 게시된 프로덕션 이미지(`ghcr.io/bomlens/bomlens-portal-backend`, `…/bomlens-portal-backend-worker`, `…/bomlens-portal-frontend`)를 익명으로 받습니다. [1단계](#1단계--레포-클론)와 [2단계](#2단계--설치-마법사-실행)로 진행하십시오.

마법사는 데이터베이스 마이그레이션과 첫 슈퍼 관리자 생성도 처리하며, 역할을 분리한(L1) 스택에서는 `AUTO_MIGRATE=false`를 기록하고 owner 역할로 직접 마이그레이션합니다. 스택이 스키마를 기다리는 방식은 다음 절에서 설명합니다.

### Liveness vs. readiness: 스택이 스키마를 기다리는 방식

backend는 인증이 필요 없는 health 엔드포인트를 **두 개** 노출합니다. 둘은 서로 다른 질문에 답하며, Compose / Kubernetes의 기동 게이트가 이 구분에 의존합니다.

| 엔드포인트 | 답하는 질문 | DB 접근? | 사용처 |
| --- | --- | --- | --- |
| `GET /health` | uvicorn **프로세스**가 떠서 요청을 받는가? (순수 liveness) | 아니오 | Kubernetes `livenessProbe`; liveness 전용 소비자 |
| `GET /health/ready` | Postgres **스키마가 Alembic HEAD** 인가, 즉 트래픽을 처리하고 워커를 띄워도 안전한가? (readiness) | 예 (`alembic_version`에 대한 읽기 전용 `SELECT`) | Compose backend `healthcheck`; Kubernetes `readinessProbe` |

`/health/ready`는 스키마가 HEAD와 일치할 때만 `200 {"status":"ready","redis":"ok"|"degraded"}`를 반환합니다. 그렇지 않으면 RFC 7807 `application/problem+json` 본문으로 리비전 불일치를 요약한 `503`을 반환하며(DSN 이나 자격 증명은 절대 노출하지 않습니다), 이때도 같은 `redis` 필드가 함께 들어 있습니다. 이 필드는 관측용일 뿐입니다. 로그인 시도 제한기와 요청 빈도 제한기 등 Redis를 사용하는 요청 경로 제어는 이미 Redis 장애 시 열어 두도록(fail open) 설계돼 있으므로, Redis 장애가 200 응답을 503으로 바꾸는 일은 없습니다. `degraded`로 표시될 때 무엇을 확인해야 하는지는 [온콜 런북](../admin-guide/oncall-runbook.md#redis-degraded)을 참고하십시오.

`backend` 서비스의 Compose `healthcheck`가 <strong>`/health/ready`</strong>를 검사하므로, `depends_on: backend (condition: service_healthy)`를 선언한 `worker-scan`·`worker-default`·`beat` 서비스는 **스키마가 마이그레이션된 뒤에야** 기동합니다. 두 토글 모두에서:

- **`AUTO_MIGRATE=true`**(단일 역할 기본값): backend 컨테이너가 기동 시 `alembic upgrade head`를 실행하고, 완료되면 `/health/ready`가 `200`으로 바뀝니다. 그 후 워커가 마이그레이션된 스키마 위에서 시작합니다. 일반 경로이며 운영자 조치가 필요 없습니다.
- **`AUTO_MIGRATE=false`**(L1 역할 분리 스택): uvicorn은 `/health`에 즉시 응답하지만, 외부에서 owner 역할로 `alembic upgrade head`(`install.sh` / `upgrade.sh`가 수행)를 실행해 스키마를 HEAD로 올릴 때까지 `/health/ready`는 `503`으로 남습니다(컨테이너는 `health: starting` 유지). 이는 의도된 동작입니다. 워커와 beat는 아직 마이그레이션되지 않은 DB 위에서 시작하는 대신 스키마를 기다립니다. L1 스택에서 마이그레이션을 깜빡하면 backend가 영영 healthy가 되지 않으니 `docker-compose logs backend`를 확인하고 owner 역할 마이그레이션을 실행하세요.

:::note 약 2분 30초보다 긴 마이그레이션은 컨테이너를 `unhealthy`로 만듭니다
backend healthcheck의 `start_period`는 60초이고, 그 뒤 15초 간격의 점검이 6번 실패하면 `unhealthy`가 됩니다. 마이그레이션이 약 2분 30초보다 오래 걸리면 컨테이너가 `unhealthy`가 되고, 이를 기다리던 서비스가 시작되지 않아 `docker-compose up -d`가 실패합니다. Docker는 이 상태의 컨테이너를 스스로 재시작하지 않습니다. `docker-compose logs backend`로 마이그레이션이 끝난 것을 확인한 뒤 `docker-compose up -d`를 다시 실행하십시오.
:::

:::tip 안내에 따라 설치하려면 마법사를 쓰십시오
아래 1~3단계의 `install.sh` 마법사는 비밀값 생성, health 대기 루프, 마이그레이션, 관리자 부트스트랩까지 위 작업을 대신 처리합니다. 또한 호스트에 V1이 없으면 Compose **V2** 플러그인(`docker compose`)으로도 동작합니다. 무인 설치에는 `bash scripts/install.sh --no-prompt`를 쓰며, 답은 `INSTALL_*` 환경변수로 받습니다(스크립트 맨 위에 목록이 있습니다). `.env`가 이미 있는 호스트에서는 `INSTALL_REUSE_ENV=1`을 지정합니다. 지정하지 않으면 스크립트가 기존 `.env`를 옮기고 새 비밀값을 만듭니다([`.env`를 새로 시작하기](#env를-새로-시작하기) 참고).
:::

## 1단계 — 레포 클론

```bash
git clone https://github.com/bomlens/bomlens-portal.git
cd bomlens-portal
```

포크를 운영한다면 포크 레포를 클론하세요. 재현 가능한 설치를 위해 릴리스 태그로 체크아웃합니다. `v0.31.2`는 이 글을 쓴 시점의 최신 릴리스이며, 가장 새 릴리스는 [릴리스 노트](../release-notes/index.md)에서 확인합니다.

```bash
git checkout v0.31.2
```

## 2단계 — 설치 마법사 실행

```bash
bash scripts/install.sh
```

마법사 동작 순서:

1. `docker-compose`(또는 V2 플러그인), `openssl`, `curl`이 PATH에 있는지 확인.
2. `.env`가 없으면 `.env.example`을 복사 (있다면 백업 후 교체 옵션).
3. 기본 스캔 엔진이 쓰는 볼륨과 네트워크 준비.
4. 64-hex `SECRET_KEY`, `API_KEY_HMAC_SECRET`과 강력한 PostgreSQL 비밀번호 생성.
5. 포털이 노출될 **공개 URL**(`https://`)을 입력받아 `.env`에 `CORS_ALLOWED_ORIGINS`와 `DOMAIN`을 기록.
6. **마이그레이션 정책 결정**: L1 역할 분리 스택(`DATABASE_URL_OWNER`가 설정돼 있고 런타임 DSN과 다름)을 감지하면 `.env`에 `AUTO_MIGRATE=false`를 기록해 런타임 컨테이너가 app 역할로 DDL을 시도하지 않게 합니다. 단일 역할 스택은 기본값 `true` 유지.
7. `docker-compose pull` — 고정된 이미지 풀.
8. 컨테이너를 띄우기 전에 설정을 한 번 검사합니다(backend 이미지에서 `python -m scripts.check_config`). 잘못된 값이 있으면 여기서 멈춥니다. 0.31.1부터는 이어서 클론에서 마운트한 파일을 컨테이너가 읽을 수 있는지 확인합니다([컨테이너가 클론의 파일을 읽지 못함](#unreadable-files) 참고).
9. `postgres`, `redis`, `backend`만 먼저 올리고, 백엔드 `/health`가 200 응답할 때까지 60초 폴링.
10. **owner** 역할(`DATABASE_URL_OWNER`)로 `alembic upgrade head`를 한 번 실행합니다. L1에서는 권위 있는 DDL 패스(런타임 컨테이너는 DML 전용 app DSN만 보유)이고, 단일 역할 스택에서 entrypoint가 이미 마이그레이션한 경우 멱등 재확인이므로 이미 적용된 리비전은 건너뜁니다.
11. `docker-compose up -d`로 나머지(워커, beat, frontend)를 기동.
12. 첫 슈퍼 관리자 이메일과 비밀번호(12자 이상, 확인 입력) 입력. 자동 마이그레이션은 사용자를 만들지 않으므로 이 단계는 항상 실행됩니다. `--no-prompt`에서 `INSTALL_ADMIN_PASSWORD`가 없으면 비밀번호를 생성해 한 번 출력합니다.
13. 최종 URL과 다음 단계 안내 출력.

### 마법사 직후에 정할 두 가지 {#after-the-wizard}

- **`GITHUB_APP_ENCRYPTION_KEY`.** 마법사는 이 키를 만들지 않으며, 운영 설치는 이 키가 설정되기 전에는 비공개 저장소 토큰, [코드 호스트 연결](../admin-guide/vcs-connections.md) 토큰, 웹훅 비밀값, 레지스트리 자격증명, 다중 인증 비밀값의 저장을 거부합니다(이름과 달리 이 모두를 덮습니다. [하드닝](../admin-guide/hardening.md) 참고). 한 번 생성해 `.env`에 넣고 [`.env` 변경 적용](#apply-env-changes)대로 컨테이너를 다시 만드십시오. 키 사본은 `.env` 백업과 함께 보관합니다.

  ```bash
  docker-compose exec -T backend python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```
- **자체 가입.** `AUTH_SELF_REGISTRATION`의 기본값은 `true`여서 `/register`를 열 수 있는 사람은 누구나 계정을 만들 수 있습니다. 사내 설치라면 `.env`에서 `false`로 두십시오. 그러면 `/auth/register`가 404로 응답합니다([하드닝](../admin-guide/hardening.md) 참고).

### 정상 종료 시 출력

`<your-host>`를 포털의 주소로 바꾸십시오.

```
Installation complete
✓ BomLens Portal is running at: https://<your-host>
  Login:           you@example.com
  Admin panel:     https://<your-host>/admin
```

## 3단계 — 로그인 및 검증

1. 마법사가 출력한 URL을 엽니다.
2. 슈퍼 관리자 자격증명으로 로그인.
3. **/admin/health** 방문. PostgreSQL, Redis, Celery 워커, 디스크, 실행 중 스캔, 최근 24시간 오류, CVE 재매칭이 모두 **녹색**이어야 합니다. 스캔을 실행하는 `worker-engine`과 `beat`의 행은 없으므로 `docker-compose ps`로 확인합니다. 워커는 첫 부팅에 Trivy DB를 다운로드(1~3분)하며, 다운로드가 끝나면 **데이터 피드** 상자의 **Trivy DB** 행이 녹색으로 바뀝니다.

Trivy DB 운영(갱신 주기, air-gapped 미러, 트러블슈팅)은 [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md) 참조.

## 4단계 — 백업 스케줄링

프로덕션에서 호스트 외부 백업은 선택이 아닙니다. cron 항목을 추가하세요.

```bash
sudo crontab -e
# m h dom mon dow command
PATH=/usr/local/bin:/usr/bin:/bin
0 3 * * *  cd <클론한 디렉터리> && bash scripts/backup.sh >> /var/log/trustedoss-backup.log 2>&1
```

`scripts/backup.sh`는 `backups/<타임스탬프>/`에 `postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz`, `manifest.json`을 작성합니다. 7일 이상 지난 백업은 자동 정리됩니다(`.env`의 `BACKUP_RETENTION_DAYS`로 변경).

백업에는 `.env`가 들어 있지 않습니다. 복원한 데이터를 읽으려면 `.env`의 키가 필요하므로 `.env`는 이 호스트 밖에 따로 보관하십시오. 백업을 호스트 밖으로 복사하려면 `scripts/backup-offsite.sh`를 쓰며, `rclone`과 `.env`의 `BACKUP_OFFSITE_REMOTE`가 필요합니다. 전체 복원 절차는 [백업·복원](../admin-guide/backup-and-restore.md)을 보세요.

## 스캔 용량 - 스캔 워커 크기 산정과 확장 {#scan-capacity-sizing-and-scaling}

Compose에는 오토스케일러가 없습니다. 큐를 지켜보다가 워커 컨테이너를
알아서 늘려 주는 계층이 없다는 뜻입니다. 이것은 의도한 선택입니다 -
Compose 배포에 오케스트레이터를 얹지 않기로 했고, 그래서 운영자가
미리 용량을 산정해 두고 부족해지면 직접 늘립니다.

**워커 서비스.** 스캔을 어느 서비스가 실행하는지는 스캔 엔진에 따라 다릅니다.
`docker-compose.yml`의 스택은 기본으로 BomLens 엔진(`SCAN_ENGINE=bomlens`)을
쓰며, 이때는 다음과 같습니다.

- **`worker-engine`** - 소스 스캔과 컨테이너 스캔을 실행합니다(큐
  `trustedoss.engine`). 스캔 처리량과 직결되는 것은 이 서비스의 용량입니다.
  동시에 도는 스캔 수는 `ENGINE_CONCURRENCY`(기본 2)에 `worker-engine`
  컨테이너 수를 곱한 값입니다. `ENGINE_CONCURRENCY`는 compose 파일만 읽으므로
  바꾸려면 `.env`에 추가하십시오. 실행 중인 스캔 하나는
  `SCAN_HARD_TIME_LIMIT_SECONDS`(기본 3900초, 65분)까지 엔진 컨테이너 하나를
  차지합니다.
- **`worker-scan`** - 스캔 파이프라인의 나머지(SBOM 반입, 도달 가능성 분석)를
  실행하고, `SCAN_ENGINE=inprocess`에서는 스캔 자체도 실행합니다.
- **`worker-build`** - `worker-scan`이 맡긴 빌드 도구(기존 방식 스캔의 빌드 준비와
  cdxgen, 그리고 govulncheck)를 실행합니다. 한 번에 빌드 하나만 하며 큐에서 작업을 가져오지 않습니다.
- **`worker-default`** - 그 밖의 백그라운드 작업(알림, 감사 반출, 티켓
  웹훅, 카탈로그 갱신 beat, 스캔 일정 폴링)을 실행합니다. 짧고 잦은
  작업이라 시간 단위로 도는 스캔 뒤에 절대 줄 서면 안 됩니다. 이
  서비스를 확장해도 스캔 처리량은 늘지 않습니다. 백업은 여기가 아니라
  `worker-security-check`에서 실행합니다.

**용량 계산식.** 스캔 슬롯 하나는 워커 프로세스 하나가 스캔 하나를 동시에
처리할 수 있는 자리입니다. 기본 엔진에서 슬롯 수는 다음과 같습니다.

```
슬롯 수 = (worker-engine 컨테이너 수) x ENGINE_CONCURRENCY
```

`SCAN_ENGINE=inprocess`에서는 `worker-scan`의 슬롯입니다.

```
슬롯 수 = WORKER_REPLICAS x CELERY_CONCURRENCY
```

`WORKER_REPLICAS`는 `worker-scan` 컨테이너 수이고, `CELERY_CONCURRENCY`는 컨테이너 하나가
스캔을 동시에 몇 건 처리하는지입니다(`.env`, 기본 2. cdxgen/scancode/Trivy
파이프라인 하나가 순간적으로 1.5~2GB를 쓰므로 낮게 유지하세요). `worker-scan`의
컨테이너 수는 `.env`의 `WORKER_REPLICAS`가 정하며(`docker-compose.yml`의
`deploy.replicas: ${WORKER_REPLICAS:-1}`), docker-compose 1.29는 `up`할 때 이를
적용합니다. 스캔 평균 소요를 분 단위로 `M`이라 하면
슬롯의 시간당 처리량은 다음과 같습니다.

```
시간당 처리 스캔 수 = 슬롯 수 x 60 / M
```

배포 기본값(컨테이너 1개, 동시성 2, `M` ≈ 20분)에서는
슬롯 2개, 시간당 6건입니다. 배포에 들어오는 스캔 요청(푸시, PR 갱신,
예약 스캔, 웹훅 트리거를 모두 합친 것)이 이보다 많으면 스캔 큐가
쌓입니다. `j`번째로 도착한 스캔은 대략 `floor((j-1) / 슬롯 수) x M`만큼
기다린 뒤 시작합니다. 기본 슬롯 2개에 스캔 10건이 한꺼번에 몰리면
마지막 스캔은 80분 가까이 기다립니다.

**확장하기.** 스캔을 실행하는 서비스의 컨테이너를 늘리고, 메모리가 허용하면 `.env`의
동시성도 올립니다. 기본 엔진에서 `worker-engine`은 전용 변수가 없습니다.
컨테이너 수는 덮어쓰기 파일(`docker-compose.override.yml`, 없으면 `docker-compose.yml`
옆에 만듭니다)에 적고 컨테이너를 다시 만듭니다.

```yaml
services:
  worker-engine:
    deploy:
      replicas: 4
```

```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

`SCAN_ENGINE=inprocess`에서는 `.env`에 `WORKER_REPLICAS=4`를 적어 `worker-scan`을 늘리고 `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`를 차례로 실행해 컨테이너를 다시 만듭니다([`.env` 변경 적용](#apply-env-changes) 참고).

`worker-default`를 늘려도 스캔
처리량은 늘지 않습니다. `up`에 `-f docker-compose.yml`을 붙이지 마십시오.
덮어쓰기 파일이 적용되지 않습니다. 명령줄의 `--scale`은 다음
`docker-compose up -d`(`scripts/upgrade.sh` 안의 것 포함)까지만 유효하고, 그 뒤에는
서비스가 설정된 개수로 돌아갑니다. 컨테이너를 늘리는 대신 동시성을 올려도 되지만,
컨테이너 쪽을 우선하세요. 컨테이너를 늘리면 cdxgen/scancode/Trivy가 쓰는
메모리가 여러 cgroup에 나뉘어 실리지만, 동시성만 올리면 한 컨테이너에
몰립니다. `worker-default`도 같은 방식으로 확장합니다
(`.env`의 `WORKER_DEFAULT_REPLICAS`). 이 서비스는 작업이 짧아 드물지만, 느린
티켓 웹훅처럼 하류 연동이 막히면 여기도 밀릴 수
있습니다.

:::danger `beat`은 절대 늘리지 마세요
확장 대상은 워커이지 스케줄러가 아닙니다. `beat`은 프로세스가 정확히
하나여야 합니다. Celery beat은 락을 잡지 않아서 beat 프로세스마다 자기
시계로 전체 스케줄을 발화합니다. 두 개가 뜨면 모든 주기 작업이 두 번씩
큐에 들어가고, 카탈로그 갱신과 보관 정리, 스캔 일정 폴링이 전부 두 배로
돕니다. 오류도 경고도 나지 않으므로 눈에 띄는 증상은 같은 일이 두 번
일어난다는 것뿐입니다.

겉보기가 다른 두 실수가 여기에 해당합니다. 하나는 `--scale beat=2`처럼
드러나는 경우입니다. 다른 하나는 같은 데이터베이스와 브로커를 바라보는
두 번째 호스트에서 이 compose 파일을 함께 띄우는 경우로, 호스트마다는
하나로 보이지만 스케줄러는 둘입니다. 가용성 때문에 예비 스케줄러가
필요하다면 RedBeat 같은 락을 쓰는 스케줄러가 있어야 하며, 이 배포는
그것을 포함하지 않습니다.
:::

**언제 확장해야 하는지 알기.** `QUEUE_BACKLOG_METRICS_ENABLED`를
켜면(`/metrics`에 `bomlens_portal_broker_queue_backlog`와
`bomlens_portal_scan_queue_wait_seconds`가 노출됩니다)
`QUEUE_BACKLOG_ALERT_ENABLED`를 함께 켤 수 있습니다. 큐 하나가
임계값을 넘은 채 일정 시간 지속되면 Slack/Teams로 알립니다(새 채널이
아니라 기존 알림 채널을 그대로 씁니다). 둘 다 기본은 꺼짐입니다.
임계값·쿨다운 설정은 [환경변수 - 큐 적체 알림](../reference/env-variables.md)을,
알림이 왔을 때 할 일은 [온콜 런북](../admin-guide/oncall-runbook.md)을
보세요.

### `worker-build`를 둘 이상 실행하기 {#build-worker-capacity}

기존 방식 소스 스캔은 한 번에 프로젝트 하나만 빌드하는 `worker-build`를 함께 쓰며, 이 컨테이너는 기본으로 하나입니다. 스캔은 차례를 `SCAN_SOFT_TIME_LIMIT_SECONDS`의 절반까지 기다린 뒤 실패합니다.

`worker-build`를 둘 이상 실행하려면 먼저 공개키를 넘겨야 합니다. 컨테이너가 여럿이면 공개키를 받아 시작한 것만 쓰므로, 공개키가 없으면 기존 방식 스캔은 이 설정의 이름을 적은 오류와 함께 실패합니다. 공개키는 다음 명령으로 출력합니다.

```bash
docker-compose exec -T worker-scan python -m integrations.build_worker.public_key
```

출력한 값을 `.env`에 `WORKER_BUILD_PUBLIC_KEY`로 적습니다. 비밀값이 아닙니다. 이 값은 현재 `SECRET_KEY`에 맞춰 만들어지므로 `SECRET_KEY`를 바꾸면 다시 출력해 함께 바꾸십시오. `worker-build`에는 `SECRET_KEY`를 설정하지 마십시오. 그다음 덮어쓰기 파일에 개수를 적고 컨테이너를 다시 만듭니다(`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`). 컨테이너마다 `WORKER_BUILD_MEMORY_LIMIT`(기본 6GB)까지 쓸 수 있으므로 둘이면 12GB까지 씁니다.

```yaml
services:
  worker-build:
    deploy:
      replicas: 2
```

## 종단 간 첫 성공 체크리스트 (30분)

`bash scripts/install.sh` 완료 후:

- [ ] `https://<your-host>` 열기 — 로그인 화면이 렌더링되고
  브라우저가 유효한 TLS 자물쇠를 표시(HTTPS 인 경우).
- [ ] 설치할 때 정한 슈퍼 관리자 이메일과 비밀번호로 로그인.
- [ ] 워커가 **첫 Trivy DB 다운로드**를 마치기를 대기 —
  `docker-compose logs --tail=100 worker-scan worker-default | grep trivy_db`
  가 첫 부팅 후 1~3분 내에 `trivy_db_download_complete`를 보여줍니다.
  완료 전에는 스캔이 실패하거나 다운로드를 기다립니다. [데이터베이스가 없거나 너무 오래되었을 때](../admin-guide/vulnerability-data.md#db-missing)를 참고하세요.
- [ ] `/admin/teams` → **새 팀**으로 이동 → 이름을 `engineering`
  으로 설정.
- [ ] 동료에게 `/register`에서 가입을 요청한 뒤,
  `/admin/teams`에서 팀을 열고 **멤버 추가**를 선택합니다. 이 폼은 사용자
  UUID를 요구합니다. [동료 온보딩](../admin-guide/users-and-teams.md#onboarding-teammates)을
  참고하세요. `/register`는 `AUTH_SELF_REGISTRATION`이 `true`인 동안에만
  동작합니다. (`/admin/users`의 멤버십은 읽기 전용입니다.)
- [ ] 동료 세션으로 전환 → `/projects` → **프로젝트 등록**에서 작은
  공개 레포(테스트용)로 프로젝트 생성.
- [ ] 스캔을 트리거; 우측 슬라이드 진행 드로어가 약 2~5분 안에
  단계를 차례로 지나가야 합니다.
- [ ] 프로젝트의 **취약점** 탭 열기 — 테스트 레포의 CVE 들이
  나열되어야 합니다.

어느 단계든 실패하면 아래 [트러블슈팅](#트러블슈팅)과
Admin → Health 대시보드를 보세요.

## `.env` 변경 적용 {#apply-env-changes}

Compose는 컨테이너를 만들 때 `.env`를 읽습니다. `docker-compose restart`는 이미 가진 환경 그대로 같은 컨테이너를 시작하므로 바뀐 값이 적용되지 않습니다. 다음 순서로 컨테이너를 다시 만드십시오.

```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

`rm`에 `-v`를 붙이지 마십시오. 데이터가 든 명명 볼륨이 삭제됩니다. `up`에 `-f docker-compose.yml`을 붙이지 마십시오. `docker-compose.override.yml`이 있다면 적용되지 않습니다. docker-compose 1.29에서 Docker Engine 26 이상을 쓰면 `docker-compose up -d`만으로는 `KeyError: 'ContainerConfig'`로 중간에 멈출 수 있습니다. `stop`은 실행 중인 스캔을 최대 70분 기다리고, `stop`부터 `up -d`가 끝날 때까지 포털을 쓸 수 없으므로 실행 중인 스캔이 없을 때 시작하십시오. Kubernetes에서는 Helm 값을 바꾸고 `helm upgrade`를 실행합니다.

## 트러블슈팅

### 80 또는 443 포트 사용 중

```text
Bind for 0.0.0.0:443 failed: port is already allocated
```

다른 프로세스가 포트를 점유 중입니다. 바인딩 목록을 확인하고 비웁니다.

```bash
sudo ss -tlnp | grep -E ':80|:443'
```

기존 리버스 프록시를 유지하려면 `docker-compose.yml`에서 Traefik 서비스를 제거하고 `/v1`, `/auth`, `/ws`, `/health`, `/health/ready`는 backend 컨테이너로, `/`는 frontend 컨테이너로 라우팅하도록 설정합니다.

### 백엔드가 healthy로 전환되지 않음

```text
backend did not answer /health. Run: docker-compose -f docker-compose.yml logs backend
```

백엔드는 떠 있지만 스키마가 현재 리비전에 이르지 못하면 마법사는 대신 `backend /health/ready never turned 200`을 출력합니다.

가장 흔한 원인:

- `DATABASE_URL`의 호스트가 컴포즈 네트워크에 없는 호스트입니다. 호스트 부분이 `postgres`(서비스명)인지 확인하세요. `localhost`나 `127.0.0.1` 금지.
- Postgres 컨테이너가 아직 healthy가 아닙니다. `docker-compose ps`에서 `postgres`가 `Up (healthy)`로 표시되어야 합니다. 재시작 중이라면 `docker-compose logs postgres`로 자격증명 불일치를 확인하세요.
- 자동 마이그레이션 실패. `AUTO_MIGRATE=true`(기본)일 때 backend는 기동 시 `alembic upgrade head`를 실행하며, 재시도 루프 후에도 실패하면 비정상 종료하므로 컨테이너가 healthy로 전환되지 않습니다. `docker-compose logs backend`의 alembic 트레이스백을 확인하세요. L1 역할 분리 스택에서는 런타임 DSN으로 DDL을 실행할 수 없으므로 `AUTO_MIGRATE=false`로 설정하고 owner 역할로 마이그레이션을 실행하세요(마법사 2단계가 이를 처리).

### 컨테이너가 클론의 파일을 읽지 못함 {#unreadable-files}

```text
the postgres container cannot read scripts/postgres-init.sh
```

제한적인 `umask`(예: 077)로 클론을 만들면 이렇게 됩니다. 컨테이너는 다른 계정으로 이 파일들을 읽기 때문입니다. 마법사는 아무것도 시작하지 않은 채 멈추고 파일마다 고치는 명령을 출력합니다. 권한을 직접 바꾸지는 않습니다. `scripts/postgres-init.sh`에는 비밀값이 없으므로 누구나 읽게 해도 됩니다. 서명 키와 패키지 레지스트리 파일에는 비밀값이 있으므로, 메시지에 나온 파일마다 워커의 그룹에만 읽기 권한을 주십시오. 일반적인 Docker에서는 호스트의 1000번 그룹이고(`getent group 1000`으로 다른 구성원을 확인), rootless Docker나 `userns-remap`에서는 번호가 다릅니다. `.env`는 소유자만 읽게 두십시오. 그다음 마법사를 다시 실행합니다.

0.31.0 이하의 마법사는 이 확인을 하지 않습니다. 데이터베이스 역할을 분리한 설치에서는 `backend did not answer /health`로 멈추고, backend 로그에 `password authentication failed for user "trustedoss_app"`가 남습니다. PostgreSQL은 첫 시작 때만 이 역할을 만드는데, 역할을 만드는 스크립트를 읽지 못했기 때문입니다. 파일 권한을 고치고 컨테이너 안에서 스크립트를 한 번 실행하십시오.

비밀번호는 첫 설치 때의 것이어야 합니다. 마법사를 다시 실행하면서 `.env`가 옮겨졌다면(`moved existing .env → .env.backup-<시각>`) 새 `.env`에는 데이터베이스가 모르는 비밀번호가 들어 있습니다. 첫 설치의 `.env.backup-<시각>`을 `.env`로 복사하고, PostgreSQL 컨테이너도 그 값을 갖도록 다시 만드십시오. 데이터베이스는 볼륨에 그대로 있습니다.

```bash
docker-compose stop postgres
docker-compose rm -f postgres
docker-compose up -d postgres
```

그다음 역할을 만듭니다. 데이터베이스의 데이터는 그대로 남습니다.

```bash
chmod o+rx scripts/postgres-init.sh
docker-compose exec -T postgres bash /docker-entrypoint-initdb.d/10-trustedoss-app-role.sh
```

그다음 지금의 `.env`를 유지한 채 마법사를 다시 실행합니다(물음에 **Y**로 답하거나, `--no-prompt`라면 `INSTALL_REUSE_ENV=1`을 지정). 데이터베이스 역할이 하나인 설치에는 빠진 것이 없습니다.

### 설치 중 디스크 부족

포털과 스캔 엔진 이미지가 약 13 GB이고, cdxgen 이미지가 여기에 더해집니다([사전 요구사항](#사전-요구사항) 참고). `/var/lib/docker`가 가득 차면 풀이 중단됩니다. 공간을 확보한 뒤 `docker-compose pull`과 `docker-compose up -d`를 다시 실행합니다.

### `.env`를 새로 시작하기

설정을 바꾸려면 `.env`를 고친 뒤 컨테이너를 다시 만들어 읽게 합니다. 세 명령과 이유는 [`.env` 변경 적용](#apply-env-changes)에 있습니다.

`.env`에 빠진 값을 채우려면 같은 방법으로 컨테이너를 멈추고 삭제한 뒤 마법사를 실행하고, `Existing .env detected` 질문에는 **Y**(기본값)로 답합니다. 마법사는 파일에 이미 있는 비밀값을 모두 유지하고 빠진 값만 채웁니다. 첫 슈퍼 관리자도 다시 묻는데, 이미 있는 슈퍼 관리자의 이메일을 입력합니다.

```bash
bash scripts/install.sh
```

`--no-prompt`에서는 `INSTALL_REUSE_ENV=1`을 지정합니다. 지정하지 않으면 스크립트가 `.env`를 `.env.backup-<시각>`으로 옮기고 새로 만듭니다.

:::warning `.env`를 치워 두고 새로 만들지 마십시오
새 `.env`는 새 `POSTGRES_PASSWORD`를 갖지만, 기존 PostgreSQL 볼륨은 처음 시작할 때의 비밀번호를 그대로 유지하므로 backend가 접속하지 못합니다. 새 `API_KEY_HMAC_SECRET`은 기존 API 키를 모두 `401`로 만들고, 이전 `GITHUB_APP_ENCRYPTION_KEY`가 없으면 저장된 자격증명을 읽지 못합니다. 새 `SECRET_KEY`는 모든 사용자를 로그아웃시킵니다.
:::

`.env`를 잃었다면 마법사를 실행하기 전에 따로 보관해 둔 `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`(데이터베이스 역할을 분리한 경우), `API_KEY_HMAC_SECRET`, `GITHUB_APP_ENCRYPTION_KEY`(설정했다면), `SECRET_KEY`를 먼저 되돌립니다. 각 값이 무엇을 지키는지는 [재해 복구 런북](../admin-guide/backup-and-restore.md#재해-복구-런북)의 표에 있습니다.

## 제거

데이터를 보존한 채 스택만 중단:

```bash
docker-compose -f docker-compose.yml down
```

**데이터베이스, workspace, 포털이 만든 백업을 포함해 모든 것을 제거**하려면 먼저 남길 것을 저장합니다. 다음 두 명령은 스택이 떠 있는 상태에서 실행합니다. 첫 명령은 호스트의 `backups/`에 백업을 쓰고, 둘째 명령은 포털이 직접 만든 백업(야간 작업과 관리자 화면)을 `backups-data` 볼륨에서 꺼냅니다. 그다음 둘 다 `.env`와 함께 이 호스트 밖으로 복사합니다. `.env`의 키(`GITHUB_APP_ENCRYPTION_KEY` 등, [재해 복구 런북](../admin-guide/backup-and-restore.md#재해-복구-런북)의 표 참고)가 없으면 백업에 든 자격증명을 읽을 수 없습니다.

```bash
bash scripts/backup.sh
mkdir -p backups-from-portal
docker cp "$(docker-compose -f docker-compose.yml ps -q backend)":/opt/trustedoss/backups/. ./backups-from-portal/
```

그다음 스택과 볼륨을 제거합니다.

```bash
docker-compose -f docker-compose.yml down -v
docker network rm trustedoss-scan-egress
```

:::warning 데이터 손실
`docker-compose down -v`는 명명 볼륨 `postgres-data`, `redis-data`, `traefik-acme`, `workspace`, **`backups-data`**(야간 백업과 관리자 화면에서 만든 백업), `security-checks-data`, `trivy-cache`, `worker-*-cache`를 삭제합니다. `backups-data`의 백업도 함께 사라지므로, 이 호스트 밖에 둔 사본이 유일한 복구 수단입니다.
:::

## 메인테이너 안내 — 이미지 게시 (조직 1회 설정)

포털 이미지는 [`release.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/release.yml) 워크플로우가 GitHub Container Registry에 게시하며, `vX.Y.Z` git 태그 push(또는 **Run workflow**에 태그 입력)로 트리거됩니다. 이 워크플로우가 push하려면 조직이 GitHub Actions의 패키지 쓰기를 허용해야 합니다: Org → Settings → Actions → Workflow permissions → *Read and write permissions* (또는 패키지의 *Manage Actions access*에서 해당 레포에 *Write* 부여). 워크플로우는 내장 `GITHUB_TOKEN`을 사용하며 별도 PAT는 필요 없습니다.

첫 push 이후 각 패키지 가시성을 **Public**(ghcr 패키지 → Package settings → Change visibility → Public)으로 바꾸면 운영자가 익명으로 `docker pull` 할 수 있고, 설치 마법사가 이에 의존합니다. 릴리스마다 불변 `X.Y.Z` 태그와 이동 가능한 `X.Y` 태그를 게시하며 `latest` 태그는 만들지 않습니다.

## 왜 docker-compose V1 인가

이 프로젝트는 Compose V1(`docker-compose`)로 개발하고 시험하며, 이 가이드의 명령도 V1을 씁니다. `install.sh` 마법사는 V2 플러그인(`docker compose`)으로도 동작하므로 V2만 있는 호스트에도 설치할 수 있습니다. 백업, 복원, 업그레이드 스크립트는 V1이 필요하므로 운영 호스트에는 V1 1.29.2를 설치하십시오([사전 요구사항](#사전-요구사항) 참고). compose 파일은 V1 파일 포맷을 쓰며 V2도 이를 읽습니다.

## 함께 보기

- [기존 설치 업그레이드](./upgrade.md)
- [환경변수 참고](../reference/env-variables.md)
- [아키텍처 개요](../reference/architecture.md)
- [하드닝](../admin-guide/hardening.md)
- [GitHub Actions](../ci-integration/github-actions.md)
- [GitLab CI](../ci-integration/gitlab-ci.md)
- [Postgres 크기 산정과 커넥션 튜닝](../admin-guide/postgres-tuning.md) - 이 페이지의 용량 계산식에 나오는 `worker-scan` 레플리카 수를 기준으로 `max_connections`를 산정합니다.
