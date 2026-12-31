---
id: env-variables
title: 환경 변수
description: BomLens Portal이 읽는 .env 키의 완전한 레퍼런스 — 기본값, 검증, 런타임 동작.
sidebar_label: 환경 변수
---

# 환경 변수

포털은 설정을 `.env`에서 읽습니다. 번들된 `.env.example`은 `docker-compose.yml`이 컨테이너에 전달하는 키를 열거합니다. 전달하지 않는 키는 아래 읽기 순서에 적었습니다. 설치 마법사(`scripts/install.sh`)가 필수 키를 강한 기본값으로 채워 주고 나머지는 필요에 따라 설정합니다.

:::note 대상 독자
배포를 튜닝하는 운영자. `.env` 파일과 Docker Compose의 변수 치환에 익숙해야 합니다.
:::

## 읽기 순서

1. 레포 루트의 `.env`를 `docker-compose`가 자동 로드합니다.
2. 백엔드 코드는 `os.getenv()`를 **런타임에** 호출하며, 모듈 import 시점에 읽지 않습니다. Compose는 컨테이너를 만들 때만 `.env`를 읽으므로, 값을 바꾼 뒤에는 `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`를 차례로 실행해 컨테이너를 다시 만듭니다([`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes) 참고). `docker-compose restart`는 이전 값을 그대로 씁니다. 재빌드는 필요 없습니다.
3. Compose는 `docker-compose.yml`의 `${VAR}` 참조를 `docker-compose up` 시점에 `.env`에서 치환합니다.
4. `.env`의 키는 `docker-compose.yml`이 해당 서비스의 `environment`에 적어 둔 경우에만 컨테이너에 전달됩니다. compose는 파일 전체를 넘기지 않습니다. 0.31.0에서는 `docker-compose.yml`에 없는 키를 `docker-compose.override.yml`에서 그 키를 읽는 서비스의 `environment`에 적습니다. 0.31.1부터는 `.env.example`의 키가 모두 백엔드, 워커, beat에 전달되고 API 요청에만 쓰는 키는 백엔드에만 전달됩니다. 다음 키만 의도적으로 제외합니다. compose가 직접 읽는 키(이미지 태그, 복제본 수, 큐, 호스트 경로, Traefik 설정), 이미지에 빌드 시점에 들어가는 빌드 정보(`TRUSTEDOSS_VERSION`, `TRUSTEDOSS_COMMIT`, `TRUSTEDOSS_BUILT_AT`, `CDXGEN_VERSION`, scancode 라이브러리 경로), 호스트 스크립트만 읽는 키(`BACKUP_RETENTION_DAYS`, `BACKUP_OFFSITE_*`), 데이터베이스 절에서 설명하는 DSN 구성 키와 `DATABASE_URL_OWNER`, 그리고 `docker-compose.dev.yml`만 전달하는 `RATELIMIT_DISABLED`입니다.
5. `docker-compose`를 실행하는 셸에 export된 값은 `.env`보다 우선합니다. 그래서 명령줄 도구용으로 export해 둔 개인 `GITHUB_TOKEN`이나 `GITLAB_TOKEN`이 포털에 전달되고, 포털은 그 토큰으로 풀 리퀘스트 코멘트를 게시합니다. 이 변수를 export하지 않은 셸에서 `docker-compose`를 실행하세요. 포털은 일반 이름을 먼저 읽으므로 `TRUSTEDOSS_GITHUB_TOKEN` / `TRUSTEDOSS_GITLAB_TOKEN`을 설정해도 해결되지 않습니다.
6. 요청 횟수 제한은 `5/minute`, `100/hour`처럼 횟수와 기간으로 적습니다. 기간은 `second`, `minute`, `hour`, `day`, `month`, `year` 중 하나입니다. 다른 형식(`5`, `5/min`, `off`)이면 포털은 기본값을 쓰고 로그에 `config.rate_limit_invalid`를 남깁니다. `install.sh`, `upgrade.sh`, Helm 훅이 시작 전에 돌리는 설정 검사는 실패하고 그 키를 알려 줍니다.

아래 모든 키는 백엔드 코드(`apps/backend/core/config.py`와 열에 적힌 모듈), `docker-compose.yml`, `scripts/*` 중 한 곳에서 읽습니다. 어디서 읽는지는 **읽는 위치** 열에 적혀 있습니다. 이 페이지는 운영자가 설정할 만한 키를 싣습니다. 내부 조정용 키와, 해당 기능의 페이지에만 설명된 일부 운영 키는 모두 싣지 않았습니다.

## 필수 키 {#required-keys}

다음 키는 반드시 존재해야 하며 비어 있어선 안 됩니다. 마법사가 설정합니다. 마법사 없이 `.env`를 직접 작성한다면 여섯 개를 모두 설정하세요.

| 키 | 설정자 | 읽는 위치 | 비고 |
|---|---|---|---|
| `SECRET_KEY` | 마법사(`openssl rand -hex 32`) | `config.py` | JWT 서명 키 (HS256). 비-dev에서 최소 32자. 회전 시 모든 refresh token 무효. |
| `DATABASE_URL` | 마법사 | `config.py`, `docker-compose.yml` | `postgresql+asyncpg://user:pass@postgres:5432/trustedoss`. compose 서비스명 `postgres` 호스트 사용. |
| `CORS_ALLOWED_ORIGINS` | 마법사 | `config.py` | 콤마 분리. 프로덕션은 origin을 명시적으로 열거해야 하며 `allow_credentials=true`와 함께 `*` 사용 시 부팅에서 거부됩니다. |
| `DOMAIN` | 마법사 | `docker-compose.yml`, `config.py` | Traefik의 host-rule이 쓰는 호스트명입니다. 0.31.1부터는 다른 주소를 설정하지 않았을 때 포털이 보내는 링크에도 씁니다. scheme과 path는 뺍니다. |
| `API_KEY_HMAC_SECRET` | 마법사 | `config.py` | 저장된 API 키를 보호하는 키. 32자 이상. `APP_ENV`가 `dev`가 아니면 필수이며, 없으면 백엔드가 시작을 거부합니다. 값을 바꾸면 이전 값으로 발급한 API 키가 인증되지 않으므로 한 번 정하고 유지하세요. |
| `POSTGRES_PASSWORD` | 마법사 | `docker-compose.yml` | 번들 `postgres` 서비스의 PostgreSQL 슈퍼유저(소유자 역할) 비밀번호. `trustedoss`는 자리 표시 값일 뿐이므로, 마법사 없이 `.env`를 작성한다면 실제 값을 정하세요. `$`와 공백은 피합니다. |

## 애플리케이션

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `APP_ENV` | `dev`(코드 기본값). 번들 Compose 파일과 Helm 차트는 `prod` | `config.py` | `dev`, `staging`, `prod` 중 하나입니다. CORS와 로그 기본값 외에 비밀값 시작 검사(`dev`가 아니면 `API_KEY_HMAC_SECRET`이 없을 때 백엔드가 시작하지 않음), refresh 쿠키의 `Secure` 속성(`prod`에서만 붙음), `Origin` 헤더가 없는 WebSocket 핸드셰이크 허용 여부(`dev`에서만 허용)를 정합니다. |
| `LOG_LEVEL` | `INFO` | `config.py` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `LOG_MAX_SIZE` | `20m` | `docker-compose.yml` | 컨테이너 로그 파일이 회전하는 크기. |
| `LOG_MAX_FILE` | `5` | `docker-compose.yml` | 컨테이너마다 보관하는 회전 파일 수. 기본 크기와 합치면 서비스당 100 MB입니다. |
| `DEMO_READ_ONLY` | `false` | `config.py` | 켜면(`1`/`true`/`yes`/`on`) 백엔드가 읽기 전용 데모로 동작합니다. 인증을 뺀 모든 변경 요청(POST/PUT/PATCH/DELETE)을 RFC 7807 형식의 `403`으로 거절합니다. `GET /health`에도 나타나 화면에 안내 배너가 표시됩니다. [읽기 전용 데모](../installation/live-demo.md)를 참고하십시오. |
| `IMAGE_TAG` | 릴리스 버전(설치 프로그램이 `.env`에 씁니다) | `docker-compose.yml` | `ghcr.io/bomlens/bomlens-portal-backend`, `…/bomlens-portal-backend-worker`, `…/bomlens-portal-frontend`의 핀 태그. |
| `DOCKER_SOCKET_PROXY_IMAGE` | *(설정 안 함)* | `docker-compose.yml` | 엔진 워커가 쓰는 Docker API 프록시의 다른 이미지 참조입니다. 설정하지 않으면 `docker-compose.yml`에 고정된 다이제스트를 씁니다. `scripts/install.sh --offline`은 번들에 든 태그로 설정합니다. 고정된 다이제스트로 돌아가려면 이 줄을 지웁니다. |
| `UVICORN_WORKERS` | `4` | `Dockerfile.prod`(uvicorn CLI), `config.py` | 백엔드 컨테이너가 띄우는 uvicorn 워커 프로세스 수. 값을 올리면 컨테이너를 늘리는 대신 컨테이너 하나가 쓰는 CPU 코어 수가 늘어나며, 값을 올리기 전에 아래 커넥션 예산 계산식에도 반영해야 한다. |

## 데이터베이스 {#database}

`DATABASE_URL`(위 표)이 표준 설정입니다. 아래 합성 대안은 데이터베이스 비밀번호를 비밀값 저장소에 두고 시작할 때 접속 문자열을 조립하는 배포를 위해 제공됩니다. **`DATABASE_URL`** 또는 **네 개의 `DB_*` 키 중 하나만** 설정하고, 둘 다 설정하지 마세요. compose 파일은 `DATABASE_URL`과 `DATABASE_URL_APP`만 전달하므로, compose 배포에서는 `DB_*` 키를 설정해도 효과가 없습니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `DATABASE_URL` | — | `config.py`, `docker-compose.yml` | 위 참고. |
| `DB_USER` | — | `config.py` | 합성 DSN: 사용자명. 결과 DSN에서 URL 인코딩됨. |
| `DB_PASSWORD` | — | `config.py` | 합성 DSN: 비밀번호. URL 인코딩으로 `@`, `:`, `/`, `#`, `%`가 파싱을 통과합니다. |
| `DB_HOST` | — | `config.py` | 합성 DSN: 호스트. Cloud SQL Auth Proxy 유닉스 소켓 경로(`/cloudsql/...`)도 가능. |
| `DB_PORT` | `5432` | `config.py` | 합성 DSN: 포트. |
| `DB_NAME` | — | `config.py` | 합성 DSN: 데이터베이스명. |
| `POSTGRES_USER` | `trustedoss` | `docker-compose.yml` | postgres 컨테이너 init이 사용. `DATABASE_URL`과 일치해야 함. |
| `POSTGRES_PASSWORD` | — | `docker-compose.yml` | 마법사가 생성. |
| `POSTGRES_DB` | `trustedoss` | `docker-compose.yml` | 데이터베이스명. |
| `DATABASE_URL_OWNER` | 미설정 시 `DATABASE_URL`로 폴백 | `config.py` | L1 역할 분리: DDL 권한을 가진 슈퍼유저 DSN. `alembic upgrade head`와 시작 시 역할 점검에만 쓰임. |
| `DATABASE_URL_APP` | 미설정 시 `DATABASE_URL`로 폴백 | `config.py` | L1 역할 분리: 백엔드와 Celery 워커가 평상시 연결에 쓰는 DML 전용 런타임 DSN. |
| `POSTGRES_APP_PASSWORD` | — | `docker-compose.yml` | 설정하면 Compose가 첫 부팅 시 `trustedoss_app` 역할을 만들 때 쓰는 비밀번호. 위 두 DSN을 선언하는 것만으로는 부족하고, Compose에서 L1을 실제로 돌리려면 이 값도 필요. |
| `REQUIRE_DB_ROLE_SEPARATION` | `false` | `core/db_role.py` | `true`면 연결된 역할에 여전히 DDL 권한이 있을 때 경고 대신 시작을 거부. L1 역할 분리 전체 설정은 [하드닝](../admin-guide/hardening.md) 참고. |

`DB_*` 네 키 중 하나라도 설정되면 **모두** 설정해야 합니다 (그렇지 않으면 합성 분기에서 부팅 시 raise). 포털은 async SQLAlchemy + `asyncpg`를 사용합니다. 커넥션 풀 크기(`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_SYNC_POOL_SIZE`, `DB_SYNC_MAX_OVERFLOW`)는 `.env.example`의 "Postgres connection budget" 절에 정리되어 있습니다. FastAPI 풀 값에 uvicorn 워커 수와 백엔드 레플리카 수를 곱하고 Celery 워커·beat 풀을 더한 값이 Postgres `max_connections` 이내여야 하며, 배포 형태가 이 예산을 넘으면 백엔드가 부팅 시 경고를 남깁니다.

## Redis & Celery

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `REDIS_URL` | `redis://redis:6379/0` | `config.py` | 브로커 + 결과 백엔드. |
| `CELERY_CONCURRENCY` | `2` | `docker-compose.yml` | worker 프로세스 수. 슬롯당 피크 시 ~2 GB RAM 필요. |

## 인증 {#authentication}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SECRET_KEY` | — | `config.py` | [필수 키](#required-keys) 참고. HS256 서명. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | `config.py` | JWT access token 수명. |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | `config.py` | Refresh token 수명. 회전 + 재사용 탐지 활성화. |
| `AUTH_REGISTER_CREATES_TEAM` | `true` | `auth_service.py` | 자가 가입이 그 사람의 조직과 팀을 함께 만들지 정합니다. 관리자가 팀을 배정하는 설치에서는 `false`로 둡니다. |
| `REGISTRATION_RATE_LIMIT` | `5/minute` | `config.py` | bcrypt 비밀번호 해시를 수행하는 `POST /auth/register`의 IP별 slowapi 한도. |
| `REFRESH_TOKEN_RETENTION_GRACE_DAYS` | `1` | `tasks/auth_token_retention.py` | refresh token 행이 자신의 `expires_at`을 지난 뒤 며칠까지 남아 있다가 매일 도는 정리 작업에서 삭제되는지. 회전·로그아웃·재사용 탐지로 폐기된 행도 `expires_at` 값 자체는 바뀌지 않으므로, `REFRESH_TOKEN_EXPIRE_DAYS` 한 주기 안에 같은 조건으로 함께 삭제됩니다. 폐기 시각을 따로 추적하는 경로는 두지 않았습니다. |
| `PASSWORD_RESET_TOKEN_RETENTION_GRACE_DAYS` | `1` | `tasks/auth_token_retention.py` | 비밀번호 재설정 토큰 행이 자신의 `expires_at`을 지난 뒤 며칠까지 남아 있다가 삭제되는지. 위 refresh token 항목과 같은 방식입니다. |
| `AUTH_SELF_REGISTRATION` | `true` | `config.py` | 가입 화면에서 누구나 계정을 만들 수 있는지 정합니다. 기본값은 켜짐입니다. `AUTH_AUTO_REGISTER`만 끄면 막히지 않습니다. 회사 메일 주소로 직접 가입한 뒤 회사 인증 공급자로 로그인하면 그 계정에 연결되기 때문입니다. 기업 배포에서는 둘 다 끄십시오. 끄면 404로 답합니다. |
| `AUTH_AUTO_REGISTER` | `false` | `config.py` | 자체 인증 공급자로 인증한 모르는 사람을 사용자로 등록할지 정합니다. 끄면 거절되고, 관리자가 한 명씩 또는 일괄로 추가합니다. 사내 디렉터리에 연결하면 회사의 모든 사람이 인증할 수 있지만 계정이 필요한 사람은 일부이므로 기본값이 꺼짐입니다. GitHub와 Google 로그인은 이 설정의 영향을 받지 않고, 첫 로그인 때 계정을 만듭니다. |
| `DEFAULT_MEMBER_ROLE` | (빈 값) | `config.py` | 역할을 따로 정하지 않은 사람에게 줄 역할입니다. 역할을 적지 않은 일괄 등록 행과, `OIDC_GROUP_ROLE_MAP`을 설정하지 않은 배포에서 자체 인증 공급자로 처음 로그인하는 경우에 쓰입니다. 그룹 매핑을 설정하면 매핑만으로 역할을 정하고, 어느 그룹에도 맞지 않으면 이 설정과 상관없이 `viewer`가 됩니다. 비워 두면 경로마다 기존 역할을 씁니다. 관리자가 추가한 계정은 `developer`, 첫 로그인은 개인 팀의 팀 관리자입니다. 알 수 없는 값은 경고를 남기고 `viewer`로 처리합니다. `super_admin`은 적어도 받아들이지 않습니다. |
| `PERMISSION_CACHE_TTL_SECONDS` | `0`(꺼짐) | `config.py` | 확인한 사용자와 권한을 다시 읽지 않고 쓰는 시간(초)입니다. 기본값은 꺼짐이라 인증된 요청마다 사용자와 소속을 읽습니다. 값을 정하면 권한 회수가 그 시간만큼 늦게 적용될 수 있습니다. 강등된 사람은 이전 역할을, 비활성화된 사람은 세션을 그동안 유지합니다. 최대 300초로 제한되고, 양의 정수가 아니면 꺼짐으로 봅니다. |

## 취약점 데이터 {#vulnerability-data}

포털은 SBOM을 로컬 **Trivy DB**(NVD, OSV, GHSA 권고를 묶은 데이터베이스)에 대조합니다. EPSS 점수와 CISA KEV 카탈로그는 이 안에 없고 포털이 따로 동기화합니다([KEV 카탈로그](#kev-catalog), [EPSS](#epss-scores) 참고). 라이프사이클은 [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md) 참조.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `TRIVY_DB_REPOSITORY` | `ghcr.io/aquasecurity/trivy-db` | `integrations/trivy.py` | Trivy DB를 받아오는 OCI 저장소. air-gapped 사내 미러로 오버라이드 — [Air-gapped 운영](../admin-guide/vulnerability-data.md#air-gapped) 참조. |
| `TRIVY_DB_REFRESH_HOURS` | `168` (주간) | `integrations/trivy.py` | 갱신 일정이 아닙니다. Celery beat 태스크 `trivy_db_refresh`는 이 값과 관계없이 일요일 03:00에 실행됩니다. 이 값은 상태 화면의 다음 갱신 시각과, BomLens 엔진 스캔이 허용하는 데이터베이스의 최대 나이(일 단위로 올림한 간격의 2배에 2일을 더한 값, 최대 30일, 기본 16일)를 정합니다. `TRIVY_DB_BOOTSTRAP_ON_START=false`이면 재매칭 대기열 판단에도 쓰입니다. 일정을 바꾸지 않고 이 값만 낮추지 마세요. 데이터베이스가 허용 기간을 넘기면 스캔이 실패합니다. [취약점 데이터](../admin-guide/vulnerability-data.md)를 참고하세요. |
| `TRIVY_CACHE_DIR` | `/var/lib/trivy` | `integrations/trivy.py` | DB가 풀리는 디렉터리. 공유 `trivy-cache` 볼륨이 뒷받침 — 워커(rw)와 backend(ro)가 함께 마운트해 관리자 health/disk 패널이 DB 상태를 읽을 수 있다. |
| `TRIVY_TIMEOUT_SECONDS` | `1800` | `config.py` | 0.31.1부터 `trivy sbom` 한 번에 허용하는 최대 시간(초)이며 60에서 21600까지입니다. 0.31.0에서는 1800초로 고정되어 있습니다. in-process 소스 스캔과 SBOM 업로드의 취약점 매칭, 재매칭에 적용합니다. 스캔 자체의 시간 제한(`SCAN_SOFT_TIME_LIMIT_SECONDS`)도 그대로 적용됩니다. `3000`을 넘기면 기본 워커가 멈출 때 기다리는 시간(`docker-compose.yml`에서 `worker-default`의 `stop_grace_period`, Helm은 `worker.default.terminationGracePeriodSeconds`, 둘 다 3900초)도 이 값에 900을 더한 값 이상으로 올리세요. 그러지 않으면 재시작할 때 재매칭이 중간에 끊기고 처음부터 다시 실행됩니다. BomLens 엔진은 `SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS`를 씁니다. |

### KEV 카탈로그 {#kev-catalog}

포털은 Trivy DB 번들과 별개로 [CISA KEV(Known Exploited Vulnerabilities, 알려진 악용 취약점) 카탈로그](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)를 하루 한 번 취약점 카탈로그에 동기화합니다(Celery beat 태스크 `trustedoss.kev_catalog_refresh`, 약 1,600건, 등재 해제 포함). KEV 등재 결과는 배지와 대응 기한을 표시하고 기본 **우선순위** 정렬을 구동합니다 — [취약점 — KEV](../user-guide/vulnerability-signals.md#kev) 참고.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `KEV_FEED_URL` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `config.py` | 일일 refresh가 KEV 피드를 내려받는 URL. 사내 미러를 쓰려면 CISA JSON의 미러 주소로 오버라이드하십시오. |
| `KEV_REFRESH_ENABLED` | `true` | `config.py` | 일일 refresh 토글. 피드에 접근할 수 없는 air-gapped 배포는 `false`로 설정하십시오 — refresh를 끄면 KEV 데이터가 로드되지 않으므로 **KEV 배지와 대응 기한이 표시되지 않고**, Priority 정렬은 사실상 심각도 → EPSS로 동작합니다. |
| `KEV_REFRESH_TIMEOUT_SECONDS` | `30` | `config.py` | CISA 피드 다운로드의 아웃바운드 HTTP 타임아웃. |

### EPSS 점수 {#epss-scores}

EPSS 점수는 Trivy DB가 아니라 FIRST 피드에서 오며, 별도의 일일 beat 태스크가 동기화합니다. 동기화는 **기본으로 꺼져 있으므로** 새로 설치한 환경에는 운영자가 켜기 전까지 EPSS 점수가 없습니다. 점수가 없으면 EPSS 정렬과 선택적 [EPSS 빌드 게이트](#build--policy-gate)가 읽을 값이 없습니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `EPSS_REFRESH_ENABLED` | `false` | `config.py` | 일일 EPSS 내려받기를 켭니다. `1`, `true`, `yes`, `on`만 켭니다. 꺼 두면 외부 통신을 하지 않고 모든 `epss_score`가 빈 채로 남습니다. |
| `EPSS_FEED_URL` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | `config.py` | EPSS CSV를 내려받는 주소입니다. 내부 미러를 쓰려면 바꿉니다. |

### 취약점 SLA {#vuln-sla}

심각도별 조치 SLA 기간으로, 결과의 프로젝트 단위 **최초 탐지** 시각(재스캔·재매칭을 거쳐도 승계)부터 계산합니다. 취약점 목록은 이 기간으로 기한과 `overdue` / `imminent` / `ok` 상태를 계산하고, 일일 sweep은 미해결 결과가 기한을 넘기면 인앱 알림을 발행합니다. [취약점 — 조치 SLA와 경과시간 추적](../user-guide/vulnerability-deadlines.md#sla) 참고.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `VULN_SLA_DAYS_CRITICAL` | `7` | `config.py` | Critical 결과의 조치 기간(일). 1에서 3650 사이의 정수가 아닌 값은 시계를 끄거나 범위를 넘기는 대신 기본값으로 되돌아갑니다. |
| `VULN_SLA_DAYS_HIGH` | `30` | `config.py` | High 결과의 조치 기간(일). 대체 규칙은 위와 같습니다. |
| `VULN_SLA_DAYS_MEDIUM` | `90` | `config.py` | Medium 결과의 조치 기간(일). 대체 규칙은 위와 같습니다. |
| `VULN_SLA_DAYS_LOW` | `180` | `config.py` | Low 결과의 조치 기간(일). 대체 규칙은 위와 같습니다. `Info` / `Unknown` 심각도에는 기간도 키도 없습니다 — SLA를 부여하지 않습니다. |
| `VULN_SLA_ALERTS_ENABLED` | `true` | `config.py` | 매일 보내는 두 가지 기한 초과 알림 가운데 Celery beat 태스크 `trustedoss.vuln_sla_sweep`(02:45 UTC)을 켜고 끕니다. `SECURITY_FINDING_STATES_ENABLED`가 켜져 있는 동안(기본값) 알림을 보내는 `trustedoss.security_finding_sla_sweep`(03:05 UTC)에는 적용되지 않습니다. [알림 끄기](../user-guide/vulnerability-deadlines.md#turn-breach-alerts-off)를 참고하십시오. sweep은 외부 송신이 없는 순수 내부 계산이며, 정확히 `false` / `0` / `no` 토큰만 비활성화합니다. |

:::note 창을 좁히면 조용히 초과가 됩니다
이 값들은 호출 시점에 읽히므로 창을 바꾸려면 설정을 고치고 재시작해야 합니다. 새 창이 기한을 넘긴 것으로 만드는 finding은 전부 과거에 넘긴 것이고, SLA 스윕은 자기 창 안에서 넘은 것만 알리므로 어느 것도 통보되지 않습니다. 아무도 듣지 못하고, 그 변경은 나중에 `?sla=overdue` 목록이 길어진 것으로 드러납니다.

백엔드가 기동할 때마다 `vuln_sla.overdue_at_boot`에 적용 중인 창 값과 심각도별 초과 건수를 함께 남깁니다. 건수는 프로젝트마다 현재 스캔에서 셉니다. 재시작 전후의 두 줄을 비교하면 그 변경이 무엇을 했는지 보입니다. `high`가 30에서 7로, 초과가 40에서 380으로 같은 식입니다. 건수는 규모와 무관하게 정확합니다. 행을 훑는 대신 집계 하나로 세기 때문입니다. 훑는 방식이면 어딘가에서 멈춰야 하고, 그 지점을 넘어선 배포는 변경 전후에 같은 숫자를 보고하게 됩니다.

로그가 전부입니다. 알림은 없으니 사람이 봐야 하고, 이것을 남기는 이유는 몇 달 뒤에 밀린 것이 왜 이렇게 늘었는지 묻는 사람입니다.
:::

## 빌드 게이트 {#build--policy-gate}

CI 빌드 게이트는 기본으로 세 조건에서 빌드를 실패시킵니다. 열린 Critical 취약점, 금지 라이선스, 알려진 악성 패키지입니다. 앞의 두 조건은 환경변수로 바꾸지 않고, 세 번째는 `GATE_MALICIOUS_ENABLED`로 끌 수 있습니다. 아래 키는 선택 조건(EPSS, CISA KEV, 지원 종료, 불완전한 스캔)을 더하거나 Critical 조건을 좁힙니다. 모든 조건과 데이터가 없을 때의 동작은 [빌드 게이트가 세는 것](../user-guide/merge-gates.md#gate-conditions)에 있습니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `CHANGE_REQUESTS_ENABLED` | `true` | `config.py` | 정책 변경 요청입니다. 정책을 약하게 만드는 변경이 두 번째 사람의 승인을 기다립니다. 0.32.0부터 기본값은 켜짐이며 `true`, `1`, `yes`, `on`이 아닌 값은 빈 값까지 모두 끕니다. 꺼져 있는 동안 조직이 승인을 요구하는 변경은 거절되고(409 `change_requests_disabled`), [변경 요청 API](change-requests-api.md)는 없는 경로와 같이 404로 응답하고, 승인 대기열에는 `change_requests` 필드가 없으며, 한 시간마다 도는 만료 처리는 아무것도 하지 않습니다. |
| `CHECK_POLICIES_WRITE_ENABLED` | `true` | `config.py` | 게이트별 [검사 정책 API](check-policies-api.md)입니다. 그룹과 조직의 게이트별 정책, 조직의 변경 설정을 읽고 씁니다. 0.32.0부터 기본값은 켜짐이며 `true`, `1`, `yes`, `on`이 아닌 값은 빈 값까지 모두 끕니다. 꺼져 있는 동안 `/v1/check-policies` 아래 모든 경로는 없는 경로와 같이 404로 응답하고 OpenAPI 문서에서도 빠집니다. 이 정책은 [게이트별 검사](gate-result-checks.md)와 [게이트 판정](gate-verdicts-api.md)이 읽습니다. `gate-result`의 `gate` 필드는 읽지 않습니다. |
| `COMMIT_PINNED_SCANS_ENABLED` | `false` | `config.py` | [커밋 고정 스캔](commit-pinned-scans.md)입니다. 소스 스캔 요청에 `commit_sha`를 지정할 수 있고, 작업자는 정확히 그 커밋을 체크아웃하며 못 하면 스캔을 실패로 끝냅니다(기본 브랜치로 대신 스캔하지 않습니다). 웹훅은 전달된 이벤트가 가리키는 커밋을 고정합니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켭니다. 꺼져 있는 동안 `commit_sha`를 담은 요청은 값이 `null`이어도 모르는 필드와 같이 422로 거절되고 OpenAPI 문서에서도 이 필드가 빠집니다. 설정과 상관없이 git 소스 스캔은 체크아웃한 커밋을 기록합니다. |
| `COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS` | `10000` | `config.py` | [커밋 고정 스캔](commit-pinned-scans.md#request)에서 고정한 커밋을 ref의 몇 커밋 전까지 찾을지 정합니다. 작업자는 이 깊이까지 ref의 이력(커밋 객체만)을 가져오고, 더 오래된 커밋이면 "not within N commits of the ref"로 스캔을 실패시킵니다. 바이트가 아니라 커밋 수를 제한하므로, 커밋만 가져오는 필터를 거절하는 Git 서버는 그 커밋들을 파일까지 함께 보냅니다. 최소 1, 최대 1000000입니다. |
| `GATE_FIELD_REFLECTS_EXCEPTIONS` | (빈 값) | `config.py` | [`gate`의 예외 반영](gate-result-checks.md#exceptions-in-gate)입니다. `GET /v1/projects/{id}/gate-result`의 `gate`(와 이를 읽는 CI 템플릿의 종료 코드)가 critical 조건에서 승인된 예외로 풀린 critical 결과를 `checks`처럼 세지 않고, `critical_cve_count`와 `reason`도 이를 따릅니다. PR 코멘트와 SARIF 문서를 포함해 [게이트를 보여 주는 다른 자리](gate-result-checks.md#same-verdict)도 같은 판정을 알립니다. 다른 차단 조건은 그대로 게이트를 실패시킵니다. 값이 없거나 비어 있으면 조직마다 자기 [`gate_reflects_exceptions`](check-policies-api.md#settings)를 따릅니다. 0.32.0부터 만든 조직은 켜져 있고, 그 전에 만든 조직은 슈퍼 관리자가 켤 때까지 꺼져 있습니다. `true`, `1`, `yes`, `on`은 모든 조직에서 켜고, 다른 값은 모든 조직에서 끕니다. 값을 지정하면 시작할 때 `gate.exceptions_decided_by_deployment`를 기록합니다. |
| `GATE_CHECKS_ENABLED` | `true` | `config.py` | [게이트별 결과](gate-result-checks.md)입니다. `GET /v1/projects/{id}/gate-result`가 `checks`, `overall`, `excepted_count`를 더해 돌려주고 `commit_sha`를 받습니다. `scan_id`나 `release`로 지정하는 스캔은 현재 결과이거나 그 커밋의 스캔이어야 합니다(아니면 422). `gate`와 다른 기존 필드의 뜻은 그대로입니다. 0.32.0부터 기본으로 켜져 있으며, `true`, `1`, `yes`, `on`이 아닌 값은 빈 값을 포함해 모두 끕니다. 꺼져 있으면 이 필드와 매개변수가 응답과 OpenAPI 문서에 없고, 성공한 스캔이면 무엇이든 지정할 수 있습니다. |
| `DEPENDENCY_SCOPE_EXCLUDED_ENABLED` | `false` | `config.py` | [제외 컴포넌트](../user-guide/components-and-licenses.md#excluded-scope). CycloneDX `scope: excluded`를 `제외`로 표시하고, 빌드 게이트는 BomLens 엔진 스캔이 그렇게 표시한 Go 모듈의 취약점과 라이선스 정책 결과를 판정에 넣지 않습니다. 이 표시는 엔진이 빌드한 플랫폼(`GOOS`/`GOARCH`)을 기준으로 하므로, 다른 플랫폼용 바이너리도 배포하는 프로젝트는 끈 채로 둡니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켭니다. |
| `VCS_CONNECTIONS_ENABLED` | `true` | `config.py` | [코드 호스트 연결](../admin-guide/vcs-connections.md)입니다. super_admin이 GitHub나 GitLab 호스트용 액세스 토큰을 등록해 그룹에 연결하고, GitHub App 자격 증명이 커밋 상태를 게시하도록 허용합니다. 0.32.0부터 기본으로 켜져 있으며, `true`, `1`, `yes`, `on`이 아닌 값은 빈 값을 포함해 모두 끕니다. 꺼져 있는 동안 `/v1/admin/vcs-connections` 경로와 앱 자격 증명의 커밋 상태 허용 경로는 모두 404를 응답하고 OpenAPI 문서에서도 빠지며, 어떤 프로젝트도 연결을 쓰지 않습니다. 풀 리퀘스트 코멘트는 설정과 상관없이 지금처럼 `GITHUB_TOKEN`과 `GITLAB_TOKEN`을 씁니다. 켜져 있을 때 그 호스트의 연결이 저장되어 있으면, 시작할 때 `GITHUB_TOKEN`이나 `GITLAB_TOKEN`의 폐기 예정 경고를 기록합니다. 연결 호출은 환경의 프록시가 그 호스트에 적용되면(`HTTPS_PROXY`나 `ALL_PROXY` 설정, `NO_PROXY`에 없는 호스트) 프록시를 거치고, 그렇지 않으면 호스트 이름을 확인한 주소로 바로 접속합니다. |
| `DEPLOYMENT_RECORDS_ENABLED` | `false` | `config.py` | [배포 기록](deployment-records-api.md)입니다. 사람이나 CI가 어떤 서비스가 어느 환경에서 프로젝트의 어떤 스캔이나 릴리스를 돌리는지 보고합니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켭니다. 꺼져 있는 동안 배포 경로 두 개는 404를 응답하고 OpenAPI 문서에서도 빠지며, 기록은 쓰이지 않고, 결과 목록 필터는 `priority_reason=deployed_production`을 모르는 값처럼 거절하며, 저장된 우선순위는 지금처럼 모델 p1로 계산합니다. 모델 p2는 이 변수와 `SERVICES_ENABLED`가 모두 켜져 있을 때만 적용됩니다. 서비스가 꺼져 있으면 이 값과 상관없이 모델 p1 그대로입니다. 이때 `PRIORITY_STORAGE_ENABLED`도 켜져 있으면, 아직 연결된 서비스의 현재 기록이 운영에서 돈다고 보고한 스캔에 있는 결과는 근거 코드 `deployed_production`을 받고 등급이 한 단계 올라갑니다. 경로를 쓰려면 `SERVICES_ENABLED`도 켜야 합니다. 켜거나 끄면 모델이 바뀌고, 저장된 값은 다음 재계산 계기나 매일 도는 보강 작업 때 바뀐 모델로 다시 계산됩니다. |
| `GATE_VERDICTS_ENABLED` | `false` | `config.py` | [게이트 판정](gate-verdicts-api.md)입니다. `POST /v1/projects/{id}/gate-verdicts`가 커밋의 모든 게이트를 평가해 판정을 저장하고, 프로젝트의 코드 호스트 연결로 커밋 상태를 게시합니다. 게시하려면 `VCS_CONNECTIONS_ENABLED`도 켜야 하고, 연결이 없으면 판정만 저장하고 `posted: false`로 답합니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켭니다. 꺼져 있으면 이 경로는 404로 답하고 OpenAPI 문서에서 빠집니다. 결과를 모르거나 실패한 상태를 다시 게시하고 저장된 판정을 다시 평가하는 `trustedoss.gate_verdict_repost`(5분마다, 기본 일정에 포함)를 beat 프로세스가 돌려야 하며, beat 일정에 이 작업이 없으면 설정해도 꺼진 상태로 남고 로그에 설정 오류 `config.gate_verdicts_without_repost`를 남깁니다. [재평가와 재게시](gate-verdicts-api.md#reevaluation)를 봅니다. |
| `PORTAL_PUBLIC_URL` | _(비어 있음)_ | `policy_gate.py`, `portal_urls.py` | 코드 호스트에 보내는 링크에 쓰는 이 포털의 주소입니다. 머지 요청·풀 리퀘스트 코멘트의 프로젝트 링크와, 게이트 판정 커밋 상태에서 판정 화면으로 가는 링크에 씁니다. 커밋 상태 링크는 사용자 정보, 쿼리, 조각이 없는 https 주소일 때만 보냅니다. 비어 있으면 링크가 없습니다. 0.31.1부터는 비밀번호 재설정 메일과 로그인 뒤 돌아가는 주소에도 쓰며, `APP_ENV=dev`가 아닐 때 `http://` 주소이거나 주소 형식이 아니면 `python -m scripts.check_config`와 시작할 때의 백엔드 로그에 경고가 나옵니다. |
| `GITLAB_API_BASE` | `https://gitlab.com/api/v4` | `sca_comment.py` | 머지 요청 코멘트를 게시할 GitLab의 API 주소입니다. 자체 호스팅 GitLab이면 설정합니다. 프로젝트의 Git URL이 이 호스트에 있을 때만 코멘트를 게시합니다. [GitLab CI](../ci-integration/gitlab-ci.md)를 봅니다. |
| `GITLAB_HOST_ALIASES` | _(비어 있음)_ | `sca_comment.py` | 같은 GitLab의 다른 호스트 이름을 쉼표로 구분해 적습니다. 프로젝트가 다른 이름으로 클론할 때 씁니다. 호스트 이름만 적으며, 스킴·포트·경로가 붙은 항목은 빼고 로그에 경고 `gitlab_host_aliases_ignored`를 남깁니다. 다른 GitLab 서버는 적지 않습니다. 포트는 비교하지 않으므로 한 호스트의 GitLab 두 대는 구분하지 않습니다. |
| `PR_COMMENT_REPOSITORIES` | _(비어 있음)_ | `comment_repositories.py` | `GITHUB_TOKEN`과 `GITLAB_TOKEN`으로 코멘트할 수 있는 저장소와 그룹입니다. `github:owner/repo=<그룹 id>`나 `gitlab:group/project=<그룹 id>`를 쉼표로 구분해 적습니다. 소유자나 그룹을 적으면 그 아래 저장소가 모두 포함되고, id 자리에 `*`를 적으면 모든 그룹을 허용합니다. 비어 있으면 풀 리퀘스트와 머지 요청 코멘트를 게시하지 않습니다. [토큰으로 코멘트할 수 있는 저장소](../admin-guide/vcs-connections.md#comment-repositories)를 봅니다. |
| `HOST_TEXT_LANGUAGE` | `en` | `config.py` | 포털이 코드 호스트에 쓰는 글의 언어입니다. 게이트 판정 커밋 상태 설명, 머지 요청·풀 리퀘스트 코멘트, CI 잡 로그 요약에 적용합니다. `en` 또는 `ko`이며, 다른 값은 `en`으로 처리하고 한 번 로그에 남깁니다. 배포 전체에 하나의 값을 씁니다. 코멘트의 게이트 사유 줄과 탐지 결과의 값은 영어 그대로입니다. |
| `GATE_VERDICT_RATE_LIMIT` | `60/minute` | `config.py` | [게이트 판정](gate-verdicts-api.md#limits) 쓰기 횟수 한도입니다. API 키마다, 사용자 토큰이면 사람마다 세며 권한 확인 뒤에 검사합니다(429와 `Retry-After`). 쓰기 하나는 커밋 잠금을 기다리는 동안과 게시하는 동안 데이터베이스 연결 하나를 씁니다. |
| `COMMIT_STATUS_PENDING_ENABLED` | `false` | `config.py` | [대기 상태](../admin-guide/commit-status-guard.md)입니다. GitLab 파이프라인 훅이 `POST /v1/webhooks/gitlab/projects/{id}/pipeline`으로, GitHub App의 `pull_request` 이벤트가 `POST /v1/webhooks/github-app`으로 들어오면 파이프라인 커밋에 게이트 이름으로 `pending` 상태를 게시하고, 판정이 나오면 판정이 그 자리를 대신합니다. 이미 판정을 게시하고 차단 게이트가 있는 프로젝트에만 적용합니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켭니다. 꺼져 있으면 두 경로 모두 404로 답하고 OpenAPI 문서에서 빠집니다. `GATE_VERDICTS_ENABLED`가 적용 중이고 beat 프로세스가 `trustedoss.commit_status_guard`(5분마다, 기본 일정에 포함)를 돌릴 때만 켜진 것으로 봅니다. 이 작업은 첫 게시에 실패한 대기 상태도 다시 게시합니다. 조건이 맞지 않으면 꺼진 상태로 남고 로그에 설정 오류 `config.commit_status_guard_missing`을 남깁니다. |
| `COMMIT_STATUS_FORGERY_CHECK_ENABLED` | `false` | `config.py` | [위조 검사](../admin-guide/commit-status-guard.md#forgery)입니다. 5분마다 최근 헤드 커밋의 상태를 읽어, 다른 계정이 게이트 이름으로 쓴 상태가 있으면 우리 상태를 다시 게시하고 감사 동작 `commit_status.forged`를 기록하며 팀 관리자에게 알립니다. 기본값은 꺼짐이며 조건은 `COMMIT_STATUS_PENDING_ENABLED`와 같습니다. |
| `POSTURE_SNAPSHOTS_ENABLED` | `true` | `config.py` | [일별 보안 상태 스냅샷](../admin-guide/posture-snapshots.md): beat 작업 `trustedoss.posture_snapshot`(기본 일정에 포함, 매시 48분 UTC)이 보관되지 않은 프로젝트마다 성숙도 수준, 게이트 상태, 열린 결과, 기한 초과, 보류, 예외 적용 건수를 UTC 날짜마다 한 번 기록합니다. 0.31.1부터 기본값은 켜짐이며 `false`로 끕니다(`true`, `1`, `yes`, `on`만 켜진 값으로 봅니다). 꺼져 있으면 beat 작업이 아무것도 읽지 않고 끝나며 기록하지 않습니다. 아직 이 기록을 보여 주는 화면은 없습니다. |
| `GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT` | `4` | `config.py` | 한 프로젝트에서 동시에 진행할 수 있는 [게이트 판정](gate-verdicts-api.md#limits) 쓰기 수입니다. 모든 백엔드 프로세스를 합쳐 세며, 넘는 요청은 기다리지 않고 429로 거절합니다. 1에서 64 사이입니다. |
| `GATE_VERDICT_REPOST_WINDOW_DAYS` | `30` | `config.py` | 저장한 게이트 판정이 유효한 기간(일)입니다. 이 기간 안의 머리 판정은 다시 게시할 수 있고, 보존 정리는 그 판정의 근거인 스캔과 보안 검사 실행을 지우지 않습니다. 기간이 지나면 판정의 게이트별 결과만 남습니다. 1에서 3650 사이입니다. [데이터 보존 → 게이트 판정](../admin-guide/data-retention.md#gate-verdicts)을 참고하세요. |
| `BLOCK_PRIORITY_ENABLED` | `false` | `config.py` | 게이트별 검사 정책의 [우선순위 기준](check-policies-api.md#block-priority)입니다. 저장된 우선순위가 정책의 `block_priority` 이상인 결과도 게이트에 걸리며, 두 기준 중 하나라도 걸리면 차단합니다. `PRIORITY_STORAGE_ENABLED`가 필요합니다. 결과에 저장된 우선순위가 없는 게이트는 통과하지 않고 [기다리거나 근거가 없는 것으로 처리합니다](check-policies-api.md#block-priority). 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켭니다. 꺼져 있는 동안 [게이트별 결과](gate-result-checks.md)는 열에 무엇이 있든 심각도로만 세고, 검사 정책 API는 `block_priority`를 값이 `null`이어도 422로 거절하며 응답과 OpenAPI 문서에서 이 필드를 뺍니다. 쓰기는 행에 이미 있는 값을 그대로 둡니다. |
| `GATE_MALICIOUS_ENABLED` | `true` | `policy_gate.py` | 빌드 게이트가 알려진 악성 패키지를 차단할지 정합니다. 다른 `GATE_*` 설정과 달리 기본값이 켜짐입니다. 나머지는 이미 있는 신호를 얼마나 엄격히 읽을지 조정하지만 이것은 공격이 그대로 배포될지를 정하기 때문입니다. 심각도와 무관하게 차단합니다. 악성 패키지에는 올라갈 정상 버전이 없습니다. 끄면 `malicious_component_count`가 0이 되는데 이는 확인하지 않았다는 뜻이며 `malicious_gate_enforced`가 그것을 알려 줍니다. `false` / `0` / `no`만 끕니다. |
| `GATE_EPSS_THRESHOLD` | (미설정) | `policy_gate.py` | 선택적 EPSS 게이트. `0`~`1` 값. 설정 시 미해결 결과 중 `epss_score >= GATE_EPSS_THRESHOLD`인 것이 있으면 빌드 게이트도 실패하며, 게이트 결과에 `epss_gate_count` + `epss_threshold`가 실립니다. **미설정(기본)이면 EPSS 게이트는 비활성**이며 기존 Critical-CVE, 금지 라이선스, 악성 패키지 조건만 적용됩니다. EPSS 값이 없는 결과는 게이트를 트리거하지 않습니다. EPSS 값은 별도의 EPSS 동기화(`EPSS_REFRESH_ENABLED`, 기본 꺼짐)에서 옵니다. 동기화하지 않으면 점수가 있는 결과가 없어 임계값은 `GATE_EPSS_ON_MISSING_DATA=block`이 아니면 아무것도 막지 않습니다. |
| `GATE_REACHABLE_CRITICAL_ONLY` | (미설정, 꺼짐) | `policy_gate.py` | 켜면(`1`, `true`, `yes`, `on`) Critical 취약점 조건이 도달 가능성 분석에서 도달 불가로 증명된 결과를 제외합니다. 분석하지 못한 결과는 계속 차단합니다. 분석을 마친 스캔에만 적용되며, 게이트를 더 엄격하게 만들지는 않습니다. |
| `GATE_KEV_ENABLED` | (미설정, 꺼짐) | `policy_gate.py` | 조건을 더합니다. CVE가 CISA KEV 카탈로그에 있는 열린 결과가 하나라도 있으면 게이트가 실패합니다. KEV 동기화(`KEV_REFRESH_ENABLED`, 기본 켜짐)가 필요합니다. 켜는 값은 `1`, `true`, `yes`, `on`입니다. |
| `GATE_KEV_ON_MISSING_DATA` | `allow` | `policy_gate.py` | 카탈로그를 한 번도 동기화하지 못했을 때 KEV 조건의 동작입니다. `allow` 또는 `block`입니다. 알 수 없는 값은 `allow`로 처리하고 로그를 남깁니다. |
| `GATE_EOL_ENABLED` | (미설정, 꺼짐) | `policy_gate.py` | 조건을 더합니다. 지원 종료일이 지난 컴포넌트가 있으면 게이트가 실패합니다. 켜는 값은 같습니다. |
| `GATE_EOL_ON_MISSING_DATA` | `allow` | `policy_gate.py` | 지원 종료 데이터가 없을 때 이 조건의 동작입니다. `allow` 또는 `block`입니다. |
| `GATE_INCOMPLETE_SCAN_ENABLED` | (미설정, 꺼짐) | `policy_gate.py` | 조건을 더합니다. 프로젝트의 일부를 분석하지 못한 스캔이면 게이트가 실패합니다. 켜는 값은 같습니다. |
| `GATE_INCOMPLETE_SCAN_ON_UNKNOWN` | `allow` | `policy_gate.py` | 완전성을 알 수 없을 때 이 조건의 동작입니다. `allow` 또는 `block`입니다. |
| `GATE_EPSS_ON_MISSING_DATA` | `allow` | `policy_gate.py` | `GATE_EPSS_THRESHOLD`를 설정했지만 스캔의 열린 결과에 EPSS 점수가 하나도 없어 판단할 수 없을 때의 동작입니다. `allow`(기본값)는 통과시키고, `block`은 빌드를 실패시킵니다. 점수가 전혀 없는 경우에만 적용됩니다. 일부 결과에만 점수가 있는 것은 정상이며 차단하지 않습니다. 게이트 결과의 `epss_outcome`에 어느 경우였는지 나옵니다. |

게이트 모델은 [빌드 게이트](./glossary.md#빌드-게이트), CI 워크스루는 [EPSS로 빌드 게이팅](../ci-integration/github-actions.md#epss로-빌드-게이팅-선택) 참고.

## 그룹 {#groups}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `GROUP_CASCADE_ENABLED` | `true` | `config.py` | 그룹에 부여된 멤버십이나 API 키가 그 그룹의 하위 그룹까지 함께 도달할지 정합니다. 기본값은 켜짐입니다. 관리자가 계층 안으로 실제로 옮겨 넣기 전에는 그룹이 하위 그룹으로 확장되지 않으므로, 아직 그룹을 중첩시키지 않은 배포는 이 값을 켜도 동작이 바뀌지 않습니다. 정확히 `false`(대소문자 무관)로 설정할 때만 계층 도입 전의 단일 그룹 범위로 되돌립니다. 이 값을 바꾸면 어떤 서비스 연결을 셀지도 바뀌어 변경 요청 없이 실효 서비스 등급이 오르거나 내릴 수 있으므로, 신중하게 바꾸고 바꾼 뒤 서비스를 검토하세요([서비스](services-api.md#link-approval)). |
| `GROUP_SEARCH_RATE_LIMIT` | `20/minute` | `config.py` | `GET /v1/groups`의 검색 모드(`?q=`)에 적용되는 slowapi 제한이며, 인증된 사용자별로 키가 매겨집니다. 이 엔드포인트는 프로젝트 생성 화면의 그룹 선택 combobox가 입력할 때마다 호출하는 대상이라, 드릴다운 모드에서 가끔 읽는 것보다 키 입력 빈도에 맞춘 값입니다. |

캐스케이드의 사용자 관점 동작은 [중첩 그룹](../admin-guide/users-and-teams.md)을 참고합니다.

## 스캔 파이프라인 {#scan-pipeline}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SCAN_CONCURRENCY_CAP_PER_TEAM` | `10` | `config.py` | 한 팀이 가질 수 있는 대기 중과 실행 중 스캔의 합입니다. 이를 넘기는 스캔은 `429`(유형 `urn:trustedoss:problem:concurrent_scan_limit`)로 거절됩니다. `0`이나 음수면 상한이 없어집니다. |
| `SCAN_TRIGGER_RATE_LIMIT` | `20/minute` | `config.py` | 스캔 시작의 slowapi 한도로, 키나 사용자 단위입니다. |
| `SCAN_HARD_TIME_LIMIT_SECONDS` | `3900` | `config.py` | 스캔 태스크의 하드 시간 제한입니다(워커 프로세스를 종료). 소프트 제한과 유예 시간의 합보다 낮게 설정하면 그 합으로 올립니다. |
| `SBOM_INGEST_MAX_BYTES` | `33554432`(32 MiB) | `config.py` | 업로드할 수 있는 SBOM의 최대 크기입니다. 더 크면 `413`으로 거절합니다. |
| `VULN_REMATCH_INTERVAL_HOURS` | `6` | `config.py` | 같은 스캔을 현재 취약점 데이터로 자동 재매칭하는 최소 간격(시간)입니다. 1에서 168 사이로 제한됩니다. |
| `TRUSTEDOSS_SCAN_BACKEND` | `real` | `config.py` | `real`(서브프로세스 `cdxgen` / scancode / Trivy) 또는 `mock`(픽스쳐 JSON). `mock`은 테스트 하네스의 dev / CI 기본값입니다. 프로덕션은 `real` 유지. |
| `SCAN_ENGINE` | `inprocess` | `config.py` | **코드와 데모의 기본값은 `inprocess`이고 `docker-compose.yml`과 Helm 차트는 `bomlens`로 설정합니다.** 소스 스캔의 SBOM과 취약점 보고서를 만드는 엔진을 고릅니다. `inprocess`는 `worker-build`에서 빌드 준비와 cdxgen을, `worker-scan`에서 scancode와 Trivy를 실행하고, `bomlens`는 워커가 BomLens 이미지의 실행 계획을 Docker API로 실행한 뒤 그 결과를 엔진 계약에 따라 읽습니다. 스캔이 큐에 들어갈 때 읽으며, `bomlens` 소스 스캔은 엔진 워커 전용 큐로 갑니다. `bomlens`에는 스택과 함께 시작되는 `worker-engine`과 Docker API 프록시, `SCAN_WORKSPACE_VOLUME`, `SCAN_TRIVY_CACHE_VOLUME`(`install.sh`와 `upgrade.sh`가 씁니다)이 필요합니다. 그 밖의 값은 `inprocess`로 읽습니다. [스캔 엔진](../admin-guide/scan-engine.md)을 참고하십시오. |
| `SCAN_BOMLENS_IMAGE` | 릴리스에 고정된 이미지 | `config.py` | 실행 계획과 2단계에 쓰는 BomLens 이미지(`repo:tag@sha256:...`)입니다. 비워 두면 이 릴리스가 고정한 이미지를 씁니다. 다이제스트나 태그가 없거나 태그가 `latest`이면 거부합니다. |
| `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` | 릴리스에 고정된 이미지 | `config.py` | scancode를 포함한 BomLens 변형 이미지로, `SCANCODE_ENABLED`가 켜져 있으면 2단계에 씁니다. 형식과 고정 규칙은 `SCAN_BOMLENS_IMAGE`와 같습니다. |
| `SCAN_BOMLENS_NETWORK` | *(비어 있음)* | `config.py` | 패키지 레지스트리에서 의존성을 해석하는 1단계와 [소스 매칭](../admin-guide/source-matching.md#docker-compose)이 연결할 Docker 네트워크입니다. 비어 있으면 1단계를 거부하고 매칭은 건너뜁니다. `host`, `none`, `bridge`, `default`, `trustedoss`, `trustedoss-docker-api`, 이름 대신 쓴 ID, 워커 자신이 연결된 네트워크(이름이나 ID)도 거부하고, 워커가 자기 네트워크를 읽지 못하면 어떤 값이든 거부합니다. `docker-compose.yml`은 `trustedoss-scan-egress`로 설정하며, 이 네트워크는 한 번 만들어 두어야 합니다(관리자 가이드 참고). |
| `DOCKER_HOST` | *(설정 안 함)* | `docker_guard.py` | Docker API 주소입니다. BomLens 엔진 워커에만 설정합니다(`docker-compose.yml`은 `worker-engine`에만 설정). 이 값이 설정되어 있거나(형식 무관), `/var/run/docker.sock` 또는 `/run/docker.sock`에 Docker 소켓이 있거나, `docker-socket-proxy` 이름이 해석되는 워커는 엔진 작업만 실행하고 빌드 준비, cdxgen, govulncheck를 거부합니다. 스캔 대상 저장소의 코드가 이 API로 권한 있는 컨테이너를 만들 수 있기 때문입니다. |
| `SCAN_ENGINE_BACKEND` | `docker` | `config.py` | BomLens 엔진의 컨테이너를 어디서 실행할지 정합니다. `docker`(Docker API, compose 경로) 또는 `kubernetes`(엔진 워커의 네임스페이스에 컨테이너마다 Job 하나, Helm 경로)입니다. 다른 값은 `docker`로 읽습니다. Helm 차트는 엔진 워커에 `kubernetes`를 설정합니다. |
| `SCAN_ENGINE_K8S_NAMESPACE` | *(파드 자신의 것)* | `config.py` | 엔진 Job의 네임스페이스입니다. 비어 있으면 파드 자신의 네임스페이스를 읽습니다. `SCAN_ENGINE_BACKEND=kubernetes`일 때 씁니다. |
| `SCAN_ENGINE_K8S_WORKSPACE_CLAIM` | *(비어 있음)* | `config.py` | 스캔 작업 공간이 있는 PersistentVolumeClaim입니다. 워커가 마운트하고 Job은 하위 경로로 마운트합니다. `kubernetes`일 때 필수이며, 여러 파드가 동시에 마운트할 수 있는 클레임이어야 합니다. |
| `SCAN_ENGINE_K8S_TRIVY_CLAIM` | *(비어 있음)* | `config.py` | 워커의 Trivy 데이터베이스가 있는 PersistentVolumeClaim입니다. 2단계와 이미지 스캔 Job이 읽기 전용으로 마운트합니다. `kubernetes`일 때 필수입니다. |
| `SCAN_ENGINE_K8S_SERVICE_ACCOUNT` | *(네임스페이스 기본값)* | `config.py` | 엔진 Job이 쓰는 ServiceAccount입니다. Job에는 토큰을 주지 않으므로 아무 권한도 필요하지 않습니다. |
| `SCAN_ENGINE_K8S_IMAGE_PULL_SECRETS` | *(비어 있음)* | `config.py` | 엔진 파드가 이미지를 받을 때 쓰는 Secret 이름을 쉼표로 구분해 적습니다. |
| `SCAN_ENGINE_K8S_NODE_SELECTOR` | *(비어 있음)* | `config.py` | 엔진 파드가 놓일 노드가 가져야 하는 `key=value` 쌍을 쉼표로 구분해 적습니다. |
| `SCAN_ENGINE_K8S_PRIORITY_CLASS` | *(비어 있음)* | `config.py` | 엔진 파드의 `priorityClassName`입니다. |
| `SCAN_ENGINE_K8S_FS_GROUP` | *(워커의 그룹)* | `config.py` | 엔진 파드의 `fsGroup`입니다. 워커가 소유한 작업 공간에 엔진 파드가 쓸 수 있게 합니다. |
| `SCAN_ENGINE_K8S_SECRET_NAME` | *(비어 있음)* | `config.py` | 엔진 파드에 줄 자격 증명을 담은 Secret의 이름입니다. 키는 채우는 변수 이름(`HTTPS_PROXY`)을 따릅니다. 로그인 정보가 든 프록시 주소는 이 Secret을 가리키는 참조로만 Job에 전달하며, Secret이 없으면 거부합니다. |
| `BOMLENS_PORTAL_INSTANCE_ID` | `default` | `config.py` | 엔진 컨테이너에 붙는 이 설치본의 이름(`bomlens_portal.instance` 레이블)입니다. 0.27.0 이전 이름은 `TRUSCA_INSTANCE_ID`이며, 이 값이 비어 있으면 옛 이름을 읽고 사용 중단 경고를 기록합니다. 엔진 컨테이너 정리 작업은 자기 값이 붙은 컨테이너만 조회하고 제거하므로, 여러 설치본이 Docker 데몬 하나를 함께 쓰면 설치본마다 다른 값을 지정하십시오. 영문자, 숫자, `.`, `_`, `-`만 쓸 수 있습니다. |
| `CELERY_WORKER_REMOTE_CONTROL` | `true` | `config.py` | Celery 워커가 브로드캐스트 제어 명령(revoke, inspect)에 응답할지 정합니다. `docker-compose.yml`은 Docker API에 접근하는 `worker-engine`에서 `false`로 설정하며, 이 경우 취소된 엔진 스캔은 revoke가 아니라 다음 단계에서 멈춥니다. `false`, `0`, `no`만 꺼짐으로 읽습니다. |
| `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` | *(비어 있음)* | `config.py` | 1단계 cdxgen 언어 이미지를 받는 위치로, 이미지 이름 앞부분 전체입니다(예: `registry.example/mirror/cdxgen/`, 끝에 `/`가 없으면 붙입니다). 비어 있으면 BomLens 기본값인 `ghcr.io/cdxgen/`을 씁니다. `MODE=PLAN`에 BomLens의 `CDXGEN_IMAGE_PREFIX`로 넘기며, 실행 계획은 공개된 다이제스트를 그대로 쓰므로 미러에는 모든 플랫폼이 같은 다이제스트로 있어야 합니다. 레지스트리 호스트(점이나 포트가 있거나 `localhost`)와 한 단계 이상인 경로가 아닌 값은 컨테이너를 시작하기 전에 스캔을 실패시키며, 오류에는 입력값 대신 규칙만 적습니다. 접두사 아래의 이미지는 모두 허용되므로 cdxgen 이미지만 담은 경로로 지정하십시오(pull-through 캐시라면 `/<proxy-project>/cdxgen/`까지). [오프라인 설치 → 1단계 이미지](../admin-guide/offline-install.md#bomlens-stage1-images)를 참고하십시오. |
| `SCAN_BOMLENS_STAGE1_REPOSITORIES` | *(비어 있음)* | `config.py` | 계획의 1단계 이미지가 시작해야 하는 저장소 접두사 목록(쉼표 구분)입니다. `/`로 끝나지 않는 접두사는 무시합니다. 비어 있으면 `ghcr.io/cdxgen/`을 허용하고, `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX`를 설정했으면 그 접두사만 허용합니다. 이미지 접두사는 목록에 적은 저장소와 함께 항상 허용합니다. |
| `SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT` | `true` | `config.py` | 1단계를 읽기 전용 루트 파일시스템으로 실행합니다. `false`로 바꾸면 빌드 준비가 언어 이미지 안에 설치할 수 있습니다(Python의 `pip install`). 켜 두면 이 설치가 실패해 해당 전이 의존성이 빠집니다. |
| `SCAN_BOMLENS_STAGE1_TIMEOUT_SECONDS` | `1800` | `config.py` | 1단계가 실행될 수 있는 시간(초)입니다. 넘기면 강제 종료하고 소스 트리를 복원하며, 2단계는 매니페스트를 직접 읽는 방식으로 대체합니다. 60..21600 범위로 제한합니다. |
| `SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS` | `1800` | `config.py` | 2단계가 실행될 수 있는 시간(초)입니다. 2단계가 강제 종료되면 스캔이 실패합니다. 60..21600 범위로 제한합니다. |
| `SCAN_CONTAINER_ENGINE` | `inprocess` | `config.py` | **코드와 데모의 기본값은 `inprocess`이고 `docker-compose.yml`과 Helm 차트는 `bomlens`로 설정합니다.** 컨테이너 이미지 스캔을 실행할 엔진을 `SCAN_ENGINE`과 따로 고릅니다. `inprocess`는 워커가 `trivy image`를 실행하고, `bomlens`는 엔진 워커에서 BomLens 이미지를 `MODE=IMAGE`로 실행해 Docker 소켓 없이 레지스트리에서 이미지를 읽습니다. 스캔이 큐에 들어갈 때 읽습니다. `bomlens`에는 `SCAN_ENGINE=bomlens`와 같은 준비가 필요하고, 레지스트리 인증 정보가 저장된 레지스트리의 이미지는 거부합니다. 그 밖의 값은 `inprocess`로 읽습니다. [동적 스캔 실행기 → 엔진으로 실행하는 컨테이너 이미지 스캔](../admin-guide/scan-engine.md#engine-container-scans)을 참고하십시오. |
| `SCAN_BOMLENS_IMAGE_TIMEOUT_SECONDS` | `1800` | `config.py` | BomLens 이미지 스캔 한 번이 실행될 수 있는 시간(초)입니다. 넘기면 중지하고 스캔이 실패합니다. 60..21600 범위로 제한합니다. |
| `SCAN_TRIVY_CACHE_VOLUME` | *(비어 있음)* | `config.py` | 워커의 Trivy 데이터베이스가 있는 명명 볼륨입니다. 2단계에 읽기 전용으로 마운트합니다. 2단계는 [소스 매칭](../admin-guide/source-matching.md)을 할 때만 네트워크를 씁니다. `SCAN_DOCKER_VOLUME_STRATEGY=named`에서는 필수입니다(compose: `<project>_trivy-cache`). |
| `SCANCODE_ENABLED` | Docker Compose에서는 `true`, 그 밖에는 꺼짐 | `config.py`, `docker-compose.yml` | 프로젝트 자체 소스 파일의 라이선스를 scancode로 탐지할지 정합니다. `docker-compose.yml`은 `.env`에 값이 없으면 `true`를 전달합니다. compose 없이 실행하면 코드 기본값은 꺼짐이고 Helm 차트도 이 키를 설정하지 않으므로, Helm 설치에서 켜려면 `env.extraEnv`에 넣어야 합니다. 취약점 매칭에는 쓰이지 않으므로, 탐지된 자체 소스 라이선스를 쓰지 않는다면 꺼 두세요. `true` / `1` / `yes`일 때만 켜집니다. |
| `SCANCODE_TIMEOUT_SECONDS` | `600` | `config.py` | scancode first-party 라이선스 단계의 hard wall-clock 한도. 타임아웃 시 declared 라이선스만으로 스캔을 계속합니다(best-effort). |
| `SCANCODE_MAX_FILES` | `20000` | `config.py` | 적격 first-party 파일(제외 필터 적용 후) 상한. 초과 시 scancode를 건너뛰고 declared 라이선스만 유지합니다. |
| `SCANCODE_MAX_DETECTIONS` | `5000` | `config.py` | 스캔당 저장되는 detected 라이선스 결과 수 상한. |
| `SCANCODE_MAX_RESULT_BYTES` | `268435456` (256 MB) | `config.py` | 파싱 전 scancode JSON 아티팩트 상한 — 악의적 트리의 OOM 가드. |
| `SCANOSS_ENABLED` | `false` | `config.py` | SCANOSS vendored-OSS 단계 마스터 opt-in. **기본 비활성.** `true`면 소스 트리를 핑거프린트해 그 핑거프린트(소스 자체는 아님)를 `SCANOSS_API_URL`로 보내 복사된 OSS를 식별 — 그 외부 egress에 동의할 때만 켜세요. `false`면 단계 전체 스킵(스캐너·egress 없음). [컴포넌트·라이선스 → Vendored-OSS 식별](../user-guide/components-and-licenses.md#vendored-oss) 참고. |
| `SCANOSS_API_URL` | `https://api.osskb.org` | `config.py` | 핑거프린트를 매칭할 SCANOSS 지식 베이스 엔드포인트(`SCANOSS_ENABLED=true`일 때만 사용). 자체 호스팅 SCANOSS 인스턴스로 향하게 하면 핑거프린트가 사내에 머뭅니다. |
| `SCANOSS_API_KEY` | *(빈 값)* | `config.py` | `SCANOSS_API_URL`용 선택 API 키(유료/자체 호스팅 엔드포인트). 비우면 무료 `api.osskb.org` 등급 사용. |
| `SCANOSS_TIMEOUT_SECONDS` | `300` | `config.py` | SCANOSS 단계의 하드 wall-clock 제한. 타임아웃 시 vendored-OSS 결과 없이 스캔 계속(best-effort). |
| `TRUSTEDOSS_VERSION` | `unknown` | `config.py` | 이 배포가 자기 버전으로 밝히는 값입니다. SLSA 프로버넌스, About 화면, 그리고 BomLens Portal이 만드는 모든 SBOM의 생성 도구 버전에 쓰입니다. 릴리스 이미지는 빌드 시 태그를 주입하며(`ARG TRUSTEDOSS_VERSION`), `docker-compose.yml`은 이 키를 전달하지 않으므로 `.env`에 값을 적어도 효과가 없습니다. 기본값을 그럴듯한 버전 번호로 두지 않은 것은 의도입니다. 자리표시자를 넣으면 세 곳 모두 존재하지 않는 릴리스를 주장하게 되고, 식별자가 없을 때 `unknown`으로 적는 것이 2026 SBOM 최소 요소가 요구하는 방식입니다. |
| `TRUSTEDOSS_COMMIT` | `unknown` | `config.py` | 이 이미지를 빌드한 커밋입니다. `TRUSTEDOSS_VERSION`과 같은 방식으로 빌드 시 주입됩니다. About 화면과 `bomlens_portal_build_info` 지표에 실려, 운영자가 지금 실제로 돌고 있는 빌드가 무엇인지 확인할 수 있게 합니다. |
| `TRUSTEDOSS_BUILT_AT` | `unknown` | `config.py` | UTC 빌드 시각(ISO 8601)입니다. `TRUSTEDOSS_COMMIT`과 같은 방식으로 주입됩니다. `bomlens_portal_build_time_seconds`로도 함께 발행되어, 수집기가 지표 레이블을 파싱하지 않고도 이미지 나이를 계산할 수 있습니다. |
| `SBOM_AUTHOR` | *(미설정)* | `config.py` | SBOM 데이터를 만든 주체입니다. 내보내는 모든 SBOM에 작성자로 기록합니다. 2026 SBOM 최소 요소가 요구하는 항목인데 스캔으로는 알아낼 수 없습니다. 포털을 운영하는 조직이기 때문입니다. 설정하지 않으면 자리표시자를 넣지 않고 필드를 생략합니다. 자리표시자는 항목만 채울 뿐 받는 쪽에 아무것도 알려 주지 않습니다. |
| `SCAN_SCOPE_FILTER_ENABLED` | `true` | `config.py` | 런타임 스코프 필터의 마스터 스위치: 소스 스캔이 저장·서명·Trivy 매칭 전에 배포되지 않는 의존성(Maven `test`/`provided`, npm `devDependencies`)을 SBOM에서 제거합니다. 외부 전송 없는 순수 로컬 변환입니다. 정확히 `false` / `0` / `no` 토큰만 끕니다. [컴포넌트·라이선스 → 런타임 스코프 필터링](../user-guide/components-and-licenses.md#runtime-scope-filtering) 참고. |
| `SCAN_SCOPE_FILTER_MAVEN_ENABLED` | `true` | `config.py` | 스코프 필터의 Maven 부분(cdxgen scope `optional`/`excluded` 노드 제거). 프로젝트가 Maven `<optional>true</optional>` **런타임** 의존성을 쓰면 끄십시오 — cdxgen이 test scope와 똑같이 `optional`로 태깅해 함께 제거됩니다. |
| `SCAN_SCOPE_FILTER_NODE_ENABLED` | `true` | `config.py` | 스코프 필터의 npm 부분(커밋되었거나 prep 단계가 생성한 `package-lock.json`이 `dev`로 분류한 패키지 제거). lockfile에 없는 패키지는 항상 유지합니다. |
| `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED` | `true` | `config.py` | 스코프 필터의 경로 부분입니다. manifest가 모두 `test`·`tests`·`examples`·`demo`·`benchmark` 계열 디렉터리 아래에 있는 컴포넌트를 제거합니다(전체 목록은 사용자 가이드). 저장소가 이런 디렉터리의 코드를 배포한다면 끄십시오. 스캔 재사용 지문에 포함되므로 값을 바꾸면 이전 스캔을 재사용하지 않습니다. |
| `LICENSE_FETCH_ENABLED` | `true` | `config.py` | cdxgen 이후 라이선스 보강. cdxgen이 SPDX 라이선스를 못 준 컴포넌트(설치된 패키지가 없는 `requirements.txt` / `go.mod`에서 흔함)에 대해, 컴포넌트의 공개 레지스트리(PyPI / Maven Central / crates.io / pkg.go.dev / RubyGems / NuGet)에 purl로 선언 라이선스를 조회하고 캐시합니다 — "unknown" 라이선스 비율을 낮춥니다. 네트워크로 나가는 것은 패키지명+버전뿐(패키지 매니저가 이미 접속하는 레지스트리)이라 SCANOSS 핑거프린트 egress와 달리 기본 **켬** 입니다. **air-gapped** 배포에서는 `false` / `0` / `no`로 꺼서, 미해석 컴포넌트가 컴포넌트마다 네트워크 타임아웃을 치르지 않고 unknown으로 남게 하십시오. SBOM에 라이선스가 하나만 적혔고 그것이 빌드를 막는 경우에도 fetcher가 다시 확인합니다. 패키지 메타데이터에는 수령자가 고를 수 있는 라이선스가 여러 개 적혀 있는 일이 많은데, SBOM이 그중 첫 번째만 담으면 막을 이유가 없는 패키지가 게이트에 걸립니다. |
| `LICENSE_FETCH_SCAN_BUDGET_SECONDS` | `300` | `config.py` | 스캔 하나가 라이선스 보강을 위한 레지스트리 조회에 쓸 수 있는 시간(초)입니다. 캐시에서 답한 조회는 시간에 들어가지 않습니다. 시간을 다 쓰면 남은 컴포넌트는 라이선스 미상으로 두고, 스캔은 그대로 성공하며, 조회하지 않은 건수를 `scan_metadata.license_enrichment`에 기록합니다. 이 컴포넌트는 "없음"으로 캐시하지 않으므로 다음 스캔이 이어서 조회합니다. 검사는 조회와 조회 사이에 하므로 조회 한 건만큼 넘길 수 있습니다. 숫자가 아니거나 0 이하이면 기본값을 씁니다. |
| `LICENSE_FETCH_CONSECUTIVE_FAILURE_LIMIT` | `30` | `config.py` | 레지스트리가 답하지 않은 조회(연결 오류, 시간 초과, 재시도를 모두 거친 429 또는 5xx)가 이 횟수만큼 연달아 나오면 그 스캔은 라이선스 조회를 멈춥니다. 레지스트리가 "없음"(404)이라고 답한 것은 응답이므로 횟수를 0으로 되돌립니다. 건너뛴 조회는 `scan_metadata.license_enrichment`에 기록하고 캐시하지 않습니다. 정수가 아니거나 0 이하이면 기본값을 씁니다. |
| `LICENSE_FETCH_MAVEN_PARENT_MAX_DEPTH` | `3` | `config.py` | Maven 컴포넌트의 POM에 `<licenses>`가 없으면 `<parent>` POM에서, 그 POM에도 없으면 다시 그 상위 POM에서 라이선스를 가져옵니다. 이 값은 한 번의 조회가 따라가는 상위 POM의 최대 단계 수입니다. 이 단계에 닿으면 오류가 아니라 라이선스 미상으로 둡니다. `0`이면 상속을 끄고 컴포넌트 자신의 POM만 읽습니다. 여러 컴포넌트가 공유하는 상위 POM은 한 번만 조회하고 캐시합니다. 상속으로 얻은 라이선스 행에는 출처 POM이 `raw_data.inherited_from`에 기록됩니다. 정수가 아니거나 음수이면 기본값을 씁니다. |
| `EXTERNAL_PACKAGE_LOOKUP_ENABLED` | `true` | `config.py` | deps.dev 패키지·advisory 조회(도입 전 카탈로그 검색) 기능이 외부로 나가는 호출을 만들지 정합니다. `GET /v1/external-packages`와 `GET /v1/external-advisories/{id}` 둘 다 이 값 하나로 게이팅됩니다. `LICENSE_FETCH_ENABLED`와 같은 성격입니다. 네트워크로 나가는 것은 패키지명·생태계 또는 advisory ID뿐이고 고정된 공개 호스트(`api.deps.dev`)로만 나가므로 기본 **켬**입니다. **air-gapped** 배포에서는 `false` / `0` / `no`로 꺼서 조회 진입점을 숨기고, 호출마다 타임아웃을 겪는 대신 404를 받게 하십시오. |
| `MALICIOUS_ENABLED` | `true` | `config.py` | 알려진 악성 패키지 표시. 릴리스에 함께 담긴 OSV `MAL-` 권고 스냅샷과 컴포넌트를 대조해 공유 카탈로그에 `flagged` / `clear`를 기록합니다. 전부 오프라인이라 외부 통신이 없습니다. 취약점 축이 아니므로 findings를 만들지 않고 심각도 합계에도 들어가지 않습니다. 끄면 값이 비는데, 화면은 이를 *안전*이 아니라 *확인하지 않음*으로 표시합니다. `false` / `0` / `no`만 끕니다. [컴포넌트·라이선스 → 알려진 악성 패키지](../user-guide/components-and-licenses.md#known-malicious-packages) 참고. |
| `MALICIOUS_REFRESH_ENABLED` | `false` | `config.py` | 주간 작업이 OSV 아카이브(약 274 MB)에서 악성 패키지 스냅샷을 다시 만들지 정합니다. 새로 생기는 외부 통신은 모두 그렇듯 기본값이 꺼짐입니다. 같은 작업의 재판정 부분은 외부 통신이 없어 항상 돌기 때문에, 이 값을 켜지 않아도 릴리스를 올리면 기존 행에 반영됩니다. 인터넷이 차단된 설치는 켜지 않습니다. |
| `MALICIOUS_WAIVE_MAX_DAYS` | `30` | `license_policy_service.py` | 악성 패키지 면제의 최대 수명입니다. `LICENSE_WAIVE_MAX_DAYS`보다 짧게 잡았습니다. 라이선스 면제는 결론일 수 있지만 악성 면제는 권고에 이의를 제기하는 동안 시간을 버는 장치이기 때문입니다. 값을 낮춰도 이미 작성된 면제가 짧아지지는 않습니다. |
| `MALICIOUS_SNAPSHOT_STALE_DAYS` | `60` | `config.py` | 관리자 화면이 악성 스냅샷을 오래됐다고 표시하는 기준입니다. 권고가 매일 나오므로 지원 종료 화면의 180일보다 짧습니다. |
| `EOL_ENABLED` | `true` | `config.py` | 지원 종료(EOL) 표시: endoflife.date 추적 제품 목록에 맞는 컴포넌트를 공유 카탈로그에 `eol` / `supported` / `unknown`으로 기록합니다. 완전 오프라인 — 판정은 릴리스에 포함된 스냅샷에서 나오며 외부 전송이 없습니다. 정확히 `false` / `0` / `no` 만 끕니다. [컴포넌트·라이선스 → 지원 종료 표시](../user-guide/components-and-licenses.md#end-of-life-flagging) 참고. |
| `EOL_SNAPSHOT_PATH` | *(비어 있음: 릴리스에 포함된 파일)* | `config.py` | endoflife.date 스냅샷 재정의. air-gapped 설치에서는 연결된 호스트에서 더 신선한 스냅샷을 만들어(`python3 scripts/refresh_eol_snapshot.py`) 백엔드, 워커, beat에 마운트한 뒤 컨테이너 안의 경로를 이 변수에 적습니다. |
| `EOL_REFRESH_ENABLED` | `false` | `config.py` | 실시간 수집 opt-in: 주간 beat가 `EOL_FEED_URL_TEMPLATE`에서 신선한 라이프사이클 데이터를 내려받습니다. **기본 꺼짐** — 새로운 외부 전송이기 때문입니다. beat의 로컬 재기록 패스는 이 값과 무관하게 실행됩니다. 정확히 `true` / `1` / `yes` 토큰만 켭니다(fail-closed, SCANOSS 방식). |
| `EOL_FEED_URL_TEMPLATE` | `https://endoflife.date/api/{product}.json` | `config.py` | 실시간 수집용 제품별 API 템플릿(`{product}` 치환). 내부 미러를 지정하면 전송이 사내에 머뭅니다. |
| `EOL_REFRESH_TIMEOUT_SECONDS` | `15` | `config.py` | 실시간 수집 시 제품 요청당 HTTP 타임아웃. `[1, 120]` 범위이며, 전체 수집은 별도로 60초 wall-clock으로 제한됩니다. |
| `WORKSPACE_HOST_PATH` | `/tmp/trustedoss` | `config.py`, `docker-compose.yml` | 프로세스가 보는 스캔 작업 공간의 경로. 레포 클론 + 스캔 아티팩트(cdxgen SBOM, scancode 출력) 보관. compose 스택은 `/workspace`로 고정하므로 `.env`에 적은 값은 쓰이지 않습니다. 다른 디스크를 쓰려면 [작업 공간을 호스트 디렉터리에 두기](../admin-guide/disk-and-health.md#workspace-host-directory)를 참고하세요. |
| `SECURITY_CHECK_STORAGE_PATH` | `/var/lib/trustedoss/security-checks` | `config.py` | 업로드한 보안 검사(SARIF) 파일의 최상위 디렉터리로, `WORKSPACE_HOST_PATH`와 분리되어 있습니다. Compose와 Helm은 backend와 `worker-security-check`에 마운트한 볼륨 경로로 설정합니다. [보안 검사 결과 업로드](../admin-guide/security-check-uploads.md)를 참고하십시오. |
| `SECURITY_CHECK_UPLOAD_MAX_BYTES` | `10485760` | `config.py` | 업로드 요청 본문의 최대 크기입니다. 1 MiB에서 32 MiB 사이로 제한합니다. |
| `VEX_IMPORT_MAX_BYTES` | `8388608` | `vex_import.py` | `POST /v1/projects/{project_id}/vex/import`가 받는 VEX 문서의 최대 크기입니다(넘으면 413). |
| `VEX_IMPORT_MAX_STATEMENTS` | `10000` | `vex_import.py` | VEX 문서 하나에 담을 수 있는 statement(OpenVEX)나 취약점(CycloneDX)의 최대 개수입니다(넘으면 413). 매칭된 statement마다 프로젝트의 판정 잠금을 잡은 채로 쓰고, 그동안 그 프로젝트의 스캔 저장도 기다리며, 지울 수 없는 감사 행이 하나씩 남습니다. 그래서 기본값을 바이트 한도가 허용하는 것보다 낮게 둡니다. 잠금을 30초 넘게 잡으면 import는 멈추고 503으로 응답합니다. |
| `DEVSECOPS_APPLIED_WINDOW_DAYS` | `30` | `config.py` | 보안 점검 실행이 성공한 뒤 프로젝트 요약에서 `covered`(적용)로 보이는 기간(일)입니다. 이 기간이 지나면 `stale`(오래됨)로 보입니다. 1에서 3650 사이로 제한합니다. |
| `DEVSECOPS_MATURITY_MAX_AGE_DAYS` | `365` | `config.py` | 보안 점검의 마지막 성공이 이 기간(일)보다 오래되면 프로젝트의 성숙도 수준에 더 이상 반영하지 않습니다. 1에서 3650 사이로 제한합니다. |
| `SECURITY_CHECK_RUN_RETENTION_DAYS` | `400` | `config.py` | 보안 점검 실행 기록과 결과 행을 보존하는 일수입니다. 30에서 3650까지입니다. 0이나 더 작은 값은 무기한이 아니며 기본값을 사용합니다. |
| `SECURITY_CHECK_RESULT_RETENTION_DAYS` | `90` | `config.py` | 업로드의 결과 행과 정리본을 보존하는 일수입니다(같은 종류의 최신 실행은 제외). 근거 실행에서 보이지 않은 결과의 보존 기간이기도 합니다. 7에서 3650까지이며 더 작은 값이면 기본값을 사용합니다. |
| `SECURITY_CHECK_RESULT_KEEP_RUNS` | `5` | `config.py` | 도구, 검사 대상, ref마다 결과 보존 기간이 지나도 실행 보존 기간까지 결과를 남기는 최신 완료 실행 수입니다. 1에서 1000까지이며 더 작은 값이면 기본값을 사용합니다. |
| `SECURITY_CHECK_TARGET_RETIRE_DAYS` | `90` | `config.py` | 이 기간 동안 근거 실행이 없는 검사 대상은 정리에서 보호하지 않습니다. 취약점 판정 옮기기도 기본 브랜치 스캔이 이 기간보다 오래되었고 그 뒤 스캔이 다른 브랜치의 것인 프로젝트와 검사는 옮기지 않습니다(`stale_baseline_scan`, [취약점 판정 옮기기](../installation/upgrade.md#sca-verdict-cutover-removal) 참고). 7에서 3650까지이며 더 작은 값이면 기본값을 사용합니다. |
| `SECURITY_CHECK_TARGETS_WARN` | `20` | `config.py` | 한 프로젝트와 검사의 활성 검사 대상이 이 수를 넘으면 팀 관리자에게 경고합니다. [보존 기간과 경고](../admin-guide/security-check-uploads.md#retention)를 참고하십시오. |
| `SECURITY_CHECK_DROP_HOLD_MIN` | `20` | `config.py` | 근거 실행 하나가 한 검사 대상의 보안 검사 결과를 이 수 이상 한꺼번에 해결하고, 그 수가 실행 전에 그 검사 대상에 있던 결과의 `SECURITY_CHECK_DROP_HOLD_RATIO` 이상이면 해결로 기록하지 않고 팀 관리자의 판단을 기다리도록 보류합니다. 도구 버전이 바뀌어 보류됐다가 이번 실행에서 해결될 결과도 이 수에 포함합니다. 1보다 작은 값은 1로 올리고 100000보다 큰 값은 100000으로 제한합니다. `SECURITY_FINDING_STATES_ENABLED`가 켜져 있을 때만 사용합니다. 기본값은 추정치이므로 프로젝트에 맞게 조정하십시오. |
| `SECURITY_CHECK_DROP_HOLD_RATIO` | `0.5` | `config.py` | `SECURITY_CHECK_DROP_HOLD_MIN`과 함께 보류 여부를 정하는 비율로, 검사 대상에 있던 결과(원본 결과 건수가 아닙니다) 중 한꺼번에 사라진 몫입니다. 0에서 1까지이며 범위를 벗어난 값은 범위 안으로 맞추고 숫자가 아니면 기본값을 사용합니다. |
| `SECURITY_FINDING_RESOLVED_RETENTION_DAYS` | `730` | `config.py` | 상태가 있는 보안 검사 결과를 해결된 뒤 보존하는 일수입니다. 해결되지 않은 결과는 지우지 않으며, 예외나 두 사람 승인이 가리키는 결과와 판단 보류 중인 결과도 지우지 않습니다. 365에서 3650까지입니다. 더 작은 값이면 기본값을 사용하고, 더 큰 값은 3650으로 제한합니다. |
| `POSTURE_SNAPSHOT_RETENTION_DAYS` | `1095` | `config.py` | [보안 상태 스냅샷](../admin-guide/posture-snapshots.md#retention)을 보관하는 일수입니다. 매일 04:30 UTC에 beat 작업 `trustedoss.posture_snapshot_retention`이 이보다 오래된 날짜를 지웁니다. 400 .. 3650이며, 더 작은 값은 기본값을 쓰고 더 큰 값은 3650으로 줄입니다. |
| `SECURITY_FINDING_EXCEPTION_MAX_DAYS` | `180` | `config.py` | 보안 검사 결과 예외를 둘 수 있는 가장 긴 기간입니다. 만료일은 요청한 날 다음 날부터 이 일수 안이어야 합니다. 결과 하나부터 그룹 규칙까지 모든 범위에 적용됩니다. 값을 줄이면 새 상한을 넘는 대기 중 요청은 승인할 수 없습니다. 1에서 1095까지이며 1보다 작은 값은 1로 올리고 더 큰 값은 1095로 제한합니다. `SECURITY_FINDING_STATES_ENABLED`가 켜져 있을 때만 사용합니다. [보안 결과 API](./security-findings-api.md#exceptions)를 봅니다. |
| `SECURITY_FINDING_SLA_DAYS_<CHECK>_<SEVERITY>` | 설정 안 함 | `config.py` | 보안 검사 결과의 조치 기간(일)입니다. 검사(`SECRET_DETECTION`, `SAST`, `SCA`, `CONTAINER`, `IAC`, `DAST`)와 심각도(`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)마다 키가 하나씩 있습니다(예: `SECURITY_FINDING_SLA_DAYS_SAST_HIGH`). 설정하지 않거나 비어 있으면 시크릿 탐지는 7·7·14·30일을, 나머지 검사는 `VULN_SLA_DAYS_<SEVERITY>`를 씁니다. 1에서 3650 사이의 정수가 아니면 설정하지 않은 것으로 봅니다. `info`와 `unknown` 결과에는 기간이 없습니다. `SECURITY_FINDING_STATES_ENABLED`가 켜져 있을 때만 사용합니다. [보안 결과 API](./security-findings-api.md#sla)를 봅니다. |
| `SECURITY_FINDING_STATES_ENABLED` | `true` | `config.py` | 보안 검사 결과 관리 기능입니다. 결과 상태, 해결 보류, 예외, 결과 보기를 켭니다. 업로드와 적용 범위만 쓰려면 `false`로 두십시오. `true`, `1`, `yes`, `on`이 아닌 값은 모두 끈 것으로 봅니다. 꺼져 있는 동안 [보안 결과 API](security-findings-api.md)는 404로 응답합니다. |
| `FINDING_HISTORY_ENABLED` | `true` | `config.py` | [결과 이력](../admin-guide/finding-history.md)입니다. 보안 검사 결과가 열릴 때마다, 닫힐 때마다 `security_finding_episodes`에 한 행을 결과 변경과 같은 트랜잭션에서 기록하고, 구간마다 조치 기한 판정(`met`, `missed`, `closed_by_person`, `paused`) 한 행을 `security_finding_deadline_outcomes`에 한 번 쓰고 고치지 않습니다. 0.31.1부터 기본값은 켜짐이며 `false`로 끕니다(`true`, `1`, `yes`, `on`만 켜진 값으로 봅니다). 꺼져 있는 동안에는 결과의 변경을 기록하지 않습니다. 이미 쓴 행에는 그룹 삭제 표시와 보관 기간 정리가 계속 적용됩니다. 나중에 켜면 그때 열려 있는 결과부터 기록을 시작합니다. 0.31.0 이하에서 올린 포털은 처음 올릴 때 열려 있는 결과부터 기록을 시작합니다. |
| `FINDING_HISTORY_RETENTION_DAYS` | `1095` | `config.py` | [닫힌 구간](../admin-guide/finding-history.md#retention)을 보관하는 기간(일)이며, 닫힘이 기록된 시점부터 셉니다. 기한 판정은 그 구간과 함께 지워지며, 이어진 구간은 모두 보관 기간을 넘길 때까지 남깁니다. 400 이상 3650 이하이며, 400보다 작거나 정수가 아닌 값은 기본값을 씁니다. 삭제되지 않은 프로젝트의 열린 구간은 지우지 않습니다. 나머지는 매일 도는 `trustedoss.finding_episode_retention` 작업이 `FINDING_HISTORY_ENABLED`와 관계없이 지웁니다. |
| `SERVICES_ENABLED` | `false` | `config.py` | [서비스 API](services-api.md)를 켭니다. 서비스는 한 그룹 트리의 프로젝트를 묶고 노출, 환경, 데이터 등급을 가집니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켠 것으로 봅니다. 꺼져 있는 동안 `/v1/services` 아래 모든 경로는 없는 경로와 똑같이 404로 응답합니다. 0.31.0 전에는 지원하지 않습니다. [우선순위 기능 켜기](../admin-guide/prioritisation.md)를 참고하세요. |
| `BOMLENS_FORMAT_COMPAT_ENABLED` | `true` | `config.py` | 엔진이 직접 수행한 스캔이 아닌 곳에서도 BomLens 1.15.13 이상의 SBOM 형식을 읽습니다. [업로드한 BomLens SBOM](../ci-integration/sbom-upload.md#bomlens-format)은 스캔 대상 이미지를 컴포넌트에서 빼고 Go 표준 라이브러리를 `pkg:golang/stdlib`으로 저장합니다. `pkg:github/golang/go`를 적은 [VEX 가져오기](../user-guide/vex.md#how-matching-works)는 이 purl에도 일치합니다. 기본값은 켜짐이며 `false`, `0`, `no`, `off`만 끕니다. 백엔드와 워커가 읽습니다. |
| `PRIORITY_STORAGE_ENABLED` | `false` | `config.py` | [결과 우선순위](../user-guide/devsecops-findings.md#priority-storage)를 저장합니다. 결과마다 등급과 근거 코드를 저장하고, 입력이 바뀔 때와 매일 03:35(UTC)에 다시 계산합니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켠 것으로 봅니다. 꺼져 있는 동안에는 업로드, 스캔, 판정, 갱신, 매일 계산 어느 것도 이 값을 쓰지 않습니다. 백엔드, 워커, beat에 똑같이 설정합니다. 결과 목록의 `sort=priority`, 등급·근거 코드 필터, 결과와 Vulnerabilities 행의 우선순위 필드는 켜져 있을 때만 있습니다([우선순위 정렬](./security-findings-api.md#priority)). 0.31.0 전에는 지원하지 않습니다. [우선순위 기능 켜기](../admin-guide/prioritisation.md)를 참고하세요. |
| `RISK_V2_ENABLED` | `false` | `config.py` | 축별 [리스크 모델 v2](../user-guide/projects.md#risk-model-v2)를 켭니다. 프로젝트 개요와 거버넌스 응답에 `risk_v2`를 싣고, 개요 탭과 (`SERVICES_ENABLED`를 함께 켜면) 대시보드에 보여 줍니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켠 것으로 봅니다. 꺼져 있으면 이 필드가 없고, 켜든 끄든 v1 점수는 바뀌지 않습니다. 백엔드에 설정합니다. 0.32.0 전에는 지원하지 않습니다. [우선순위 기능 켜기](../admin-guide/prioritisation.md)를 참고하세요. |
| `SECURITY_CHECK_REPORTED_SERVICE_ENABLED` | `false` | `config.py` | 업로드의 선택 필드 [`service`, `environment`](sarif-upload-api.md#reported-service)를 받습니다. 기본값은 꺼짐이며 `true`, `1`, `yes`, `on`만 켠 것으로 봅니다. 꺼져 있는 동안 업로드는 두 이름을 `ignored_fields`에 싣고 아무것도 저장하지 않으며, `GET /v1/services/{service_id}/link-suggestions`는 404로 응답합니다. 이 값은 업로드 키를 가진 쪽이 보고한 값이라 서비스 연결 제안으로만 보이고, 우선순위, 노출, 환경, 연결을 바꾸지 않습니다. 백엔드에 설정합니다. 0.31.0 전에는 지원하지 않습니다. |
| `SECURITY_CHECK_PROXY_MAX_BODY_BYTES` | `11534336` | `docker-compose.yml` | Traefik에서 업로드 경로에 거는 본문 상한입니다. 위 값보다 크게 두십시오. |
| `WORKER_SECURITY_CHECK_MEMORY_LIMIT` | `3g` | `docker-compose.yml` | `worker-security-check`의 메모리 상한입니다. |
| `WORKER_BUILD_MEMORY_LIMIT` | `6g` | `docker-compose.yml` | [`worker-build`](../admin-guide/scan-engine.md#build-worker)의 메모리 제한. 미리 잡아 두는 양이 아니라 상한입니다. 더 많이 쓰는 빌드는 끝나고 그 스캔은 실패합니다. CPU 제한은 `WORKER_CPU_LIMIT`을 씁니다. |
| `WORKER_BUILD_JOB_SECONDS` | `5400` | `worker-build` | `worker-build`에서 빌드 하나를 실행할 수 있는 최대 시간(초). 넘으면 빌드를 끝냅니다. `SCAN_SOFT_TIME_LIMIT_SECONDS`를 늘릴 때 함께 늘리십시오. Helm에서는 `worker.build.jobSeconds`입니다. |
| `WORKER_BUILD_PUBLIC_KEY` | (비어 있음) | `worker-build` | `worker-build`가 요청을 확인할 때 쓰는 공개키. [`worker-build`를 둘 이상](../installation/docker-compose.md#build-worker-capacity) 실행할 때 필요합니다. 비어 있으면 `worker-build`가 시작한 뒤 `worker-scan`이 하나뿐인 컨테이너에 알려 줍니다. |
| `WORKER_BUILD_URL` | `http://worker-build:8090` | `docker-compose.yml` | `worker-scan`이 `worker-build`에 연결하는 주소. 서비스 이름이 다를 때만 바꾸십시오. 코드에는 기본값이 없어, 값이 없으면 기존 방식 소스 스캔이 실패합니다. |
| `JSONB_ROW_SIZE_LIMIT_BYTES` | `262144` (256 KB) | `config.py` | writer가 truncate + warn하기 전 행당 JSON 바이트 상한. 한 행에 지나치게 큰 페이로드가 쌓이는 것을 막습니다. 1024~209715200. |

## 스캔 보존(retention) {#scan-retention}

superseded·노후 스캔 스냅샷을 회수하는 자동 보존 sweep을 조정하는 키입니다. sweep은 6시간 주기 Celery beat 태스크로 실행됩니다. 전체 모델은 [스캔 보존](../admin-guide/scan-retention.md)을 참고하십시오.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` | `7` | `tasks/scan_retention.py` | superseded 스냅샷이 sweep에 회수되기 전 보존되는 일수입니다. 동일한 `(project, 정규화된 ref)` 타겟에 더 새로운 성공 스캔이 도착하면 기존 스냅샷이 superseded 됩니다. 타겟별 롤백 이력을 더 길게 유지하려면 값을 높이십시오. |
| `SCAN_RETENTION_KEEP_LAST` | `30` | `tasks/scan_retention.py` | 나이와 무관하게 **프로젝트당** 보존되는 ref-less·실패 스캔의 최소 개수입니다. sweep은 이 하한 아래로 트림하지 않습니다 — ref 타겟이 없는 ad-hoc·진단 스캔을 보호합니다. |
| `SCAN_RETENTION_MAX_AGE_DAYS` | `180` | `tasks/scan_retention.py` | ref 없는 성공 스캔과 실패·취소 스캔 중 이보다 오래되고 `SCAN_RETENTION_KEEP_LAST` 하한을 넘은 것을 sweep이 회수합니다. ref의 live 스냅샷, `metadata.release` 라벨이 붙은 스캔, 그리고 0.32.0부터 프로젝트의 현재 스캔은 예외입니다. |

## 웹훅 수신

두 수신 엔드포인트는 공개입니다. 서명이 본문을 덮기 때문에 본문을 읽고 저장소를 찾은 뒤에야 자격을 확인할 수 있습니다. 아래 두 키가 인증 전 호출자가 소비할 수 있는 작업량을 제한합니다. [웹훅](../ci-integration/webhooks.md#요청-한도)을 보세요.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `WEBHOOK_MAX_BODY_BYTES` | `2097152`(2 MiB) | `config.py` | 이 크기를 넘는 본문은 버퍼에 담기 전에 `413`으로 거부합니다. `65536`~`26214400` 범위로 조정되며, 상한은 GitHub이 그 위로는 전송하지 않는 크기입니다. |
| `WEBHOOK_RATE_LIMIT` | `120/minute` | `config.py` | slowapi 한도 문자열이며 출발 IP를 기준으로 셉니다(서명 확인 전에 알 수 있는 신원은 IP뿐입니다). `429`는 전송 하나를 잃는 것이고 어느 Git 호스트도 4xx를 스스로 재시도하지 않으므로, 이벤트를 잃기보다 값을 올리세요. |
| `PIPELINE_WEBHOOK_RATE_LIMIT` | `1200/minute` | `config.py` | [커밋 상태 보호](../admin-guide/commit-status-guard.md#webhooks-gitlab)의 GitLab Pipeline Hook 수신 엔드포인트에 `WEBHOOK_RATE_LIMIT` 대신 적용하는 한도이며 출발 IP를 기준으로 셉니다. Pipeline Hook은 모든 파이프라인의 상태가 바뀔 때마다 GitLab 인스턴스의 한 주소에서 전송되고, GitLab은 `429`를 포함해 전송이 네 번 연속 실패한 웹훅을 비활성화합니다. |

## WebSocket 게이트웨이

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `WEBSOCKET_MAX_CONNECTIONS_PER_USER` | `8` | `config.py` | 사용자당 동시 커넥션 상한. 모든 백엔드 프로세스가 공유하는 Redis 기반 레지스트리로 적용되므로 워커나 파드 수와 무관하게 정확합니다(스캔 상세 화면 하나가 탭 하나당 소켓 두 개를 쓰므로, 8이면 탭 네 개를 동시에 열어도 문제없습니다). 사용자를 상한 이상으로 밀어 올리는 커넥션은 받아들이고, 그 사용자의 가장 오래된 커넥션을 close code 1001(`reason="newer_connection"`)로 닫습니다. |
| `WEBSOCKET_MAX_CONNECTIONS_GLOBAL` | `500` | `config.py` | 전체 사용자를 합친 동시 커넥션 상한. 위와 같은 Redis 기반 레지스트리를 씁니다. 이 상한을 넘기게 될 커넥션은 다른 사용자의 커넥션을 대신 닫는 것이 아니라 그 자체를 거부합니다(close code 4429, `reason="capacity_at_limit"`). |
| `WEBSOCKET_AUTH_TIMEOUT_SECONDS` | `1.0` | `config.py` | 첫 `{"type":"auth"}` 프레임을 기다리는 시간. 그 시간 안에 받지 못하면 1008 / `reason="auth_timeout"`으로 닫힘. 0.1~60. |

## 알림

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SMTP_HOST` | (비어있음) | `config.py` | SMTP 서버. 없으면 이메일 알림이 `NotificationDisabled`를 raise하고 채널은 건너뜁니다. |
| `SMTP_PORT` | `587` | `config.py` | SMTP 포트입니다. 보통 STARTTLS를 쓰는 `587`입니다. 465 포트(처음부터 TLS로 연결)는 지원하지 않습니다. |
| `SMTP_USER` | (비어있음) | `config.py` | SMTP 사용자명. |
| `SMTP_PASSWORD` | (비어있음) | `config.py` | SMTP 비밀번호. |
| `SMTP_USE_STARTTLS` | `true` | `config.py` | 로그인하기 전에 STARTTLS로 연결을 암호화합니다. `false`면 메일과 SMTP 비밀번호가 암호화되지 않은 채 전송되므로, 같은 호스트의 릴레이나 테스트 서버에만 쓰세요. 처음부터 TLS로 연결하는 방식(465 포트)은 어느 값으로도 지원하지 않습니다. |
| `SMTP_FROM` | `no-reply@trustedoss.local` | `config.py` | 발송하는 알림의 `From:` 헤더. 환경별 오버라이드 권장. |
| `SMTP_TIMEOUT_SECONDS` | `10` | `config.py` | 호출당 SMTP 소켓 타임아웃(1~300). |
| `SLACK_WEBHOOK_URL` | (비어있음) | `config.py` | 설치 전체에 하나인 Slack 웹훅입니다. 팀별 웹훅은 없습니다. 승인 결정(요청자가 Slack 채널을 켠 경우), 재매칭이 찾은 Critical·High CVE, 운영 알림, 라우팅 규칙이 Slack으로 보내는 메시지(예: `scan_completed`)를 받습니다. [알림](../user-guide/notifications.md#channels-today)을 참고하세요. |
| `TEAMS_WEBHOOK_URL` | (비어있음) | `config.py` | 설치 전체에 하나인 MS Teams 웹훅입니다. 받는 메시지는 `SLACK_WEBHOOK_URL`과 같습니다. |
| `NOTIFICATION_HTTP_TIMEOUT_SECONDS` | `10` | `config.py` | Slack / Teams Webhook 아웃바운드 HTTP 타임아웃이며 1에서 120까지입니다. |

## 비밀번호 재설정 {#password-reset}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `PASSWORD_RESET_BASE_URL` | (비어 있음) | `config.py` | 비밀번호 재설정 메일의 링크가 시작하는 주소입니다. 0.31.0의 기본값은 `http://localhost:5173`이므로 포털 주소를 설정합니다. 링크는 `{base}/reset-password#token={token}` 형식입니다. 0.31.1부터 비어 있으면 `PORTAL_PUBLIC_URL`, 그다음 `https://`와 `DOMAIN`(Helm은 `ingress.host`), 그다음 `http://localhost:5173`을 씁니다. `APP_ENV=dev`가 아닌 설치에서 마지막 주소를 쓰게 되면 `python -m scripts.check_config`와 백엔드 시작 로그가 경고합니다. 값이 주소가 아니거나 사용자 이름, 쿼리, `#` 뒷부분이 들어 있어도 경고합니다. 요청이 보낸 주소는 쓰지 않습니다. |
| `PASSWORD_RESET_RATE_LIMIT` | `5/minute` | `config.py` | `POST /auth/forgot-password`에 대한 IP별 slowapi 한도. |
| `REFRESH_RATE_LIMIT` | `30/minute` | `config.py` | `POST /auth/refresh`의 IP당 slowapi 상한입니다. 열려 있는 탭마다 주기적으로 갱신하므로 로그인 상한보다 높게 두되, 훔친 refresh 쿠키를 반복 호출해 갓 발급된 access 토큰을 계속 손에 쥐고 있을 수는 없을 만큼 낮게 잡았습니다. |
| `LOGIN_THROTTLE_ENABLED` | `true` | `config.py` | 실패한 로그인을 IP뿐 아니라 주소 단위로도 셀지 여부입니다. 끄면 IP 제한만 남는데, 그것은 여러 주소에 흩어진 추측을 보지 못합니다. |
| `LOGIN_THROTTLE_FAILURES` | `10` | `config.py` | 한 주소가 거절되기까지 허용하는 연속 실패 횟수입니다. IP 제한(분당 5회)보다 일부러 높게 둡니다. 5로 두면 한 대에서 로그인하는 사람이 이쪽에 먼저 걸려서, 문서에 적힌 IP 제한의 여섯 번째 429에 도달할 수 없고 비밀번호를 잘못 입력한 사람이 더 가혹한 쪽을 만나게 됩니다. 이 통제는 여러 출처에서 한 주소로 실패가 쌓이는 경우를 위한 것입니다. |
| `LOGIN_THROTTLE_WINDOWS` | `60,300,900,1800` | `config.py` | 거절이 이어질 때 각 구간의 길이입니다(초). 마지막 값이 상한이며 그 뒤로는 되풀이됩니다. 구간은 스스로 만료되고, 다음 구간을 열려면 시도 한 번이 아니라 문턱만큼의 새 실패가 필요합니다. 그래서 남을 막아 두려면 추측을 계속 이어 가야 합니다. 다만 완전히 막을 수는 없습니다. N회 실패로 거절하는 장치는 N회 실패를 공급할 수 있는 사람이 계속 열어 둘 수 있습니다. 공격자가 멈추지 않아도 되는 복귀 경로는 둘입니다. 받은 편지함이 필요한 비밀번호 재설정, 그리고 `POST /v1/admin/users/{id}/unlock-sign-in` 입니다. 1 미만 값은 경고와 함께 거부됩니다. |
| `PASSWORD_RESET_CONFIRM_RATE_LIMIT` | `5/minute` | `config.py` | `POST /auth/reset-password`에 대한 IP별 slowapi 한도. 토큰이 무엇이든 호출할 때마다 bcrypt 비교를 한 번 하므로 기본값이 로그인과 같습니다. |
| `PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS` | `300` | `config.py` | 같은 주소로 두 번째 재설정 이메일 발송까지 최소 초 수. 0.31.1부터 관리자가 보내는 재설정에도 적용됩니다. 로그인 화면의 요청에는 항상 `Retry-After`로 반환합니다. 최대 86400이며 `0`이면 간격과 헤더를 모두 쓰지 않습니다. |

## OAuth (데모 SaaS 전용)

데모 SaaS 배포에 적용. 자체 호스팅 설치는 비워 둡니다(이 경우 `/auth/oauth/{provider}/authorize` 엔드포인트가 503과 `oauth_provider_disabled = true`를 반환).

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `GITHUB_CLIENT_ID` | (비어있음) | `config.py` | GitHub OAuth App client ID. |
| `GITHUB_CLIENT_SECRET` | (비어있음) | `config.py` | GitHub OAuth App client secret. |
| `GOOGLE_CLIENT_ID` | (비어있음) | `config.py` | Google OAuth client ID. |
| `GOOGLE_CLIENT_SECRET` | (비어있음) | `config.py` | Google OAuth client secret. |
| `OAUTH_STATE_TTL_SECONDS` | `300` | `config.py` | 공급자를 통한 로그인에 허용하는 시간(초)입니다. 공급자 페이지를 열 때부터 돌아올 때까지입니다. 로그인을 시작한 브라우저에서 끝내야 하며, 그 브라우저는 이 시간 동안 쿠키를 보관합니다. 범위는 60~3600입니다. |
| `OAUTH_HTTP_TIMEOUT_SECONDS` | `10` | `config.py` | OAuth 공급자 API로의 아웃바운드 HTTP 타임아웃(1~120). |
| `OAUTH_LOGIN_REDIRECT_DEFAULT` | (비어 있음) | `config.py` | 통합 인증을 포함해 외부 공급자로 로그인한 뒤 브라우저가 돌아오는 주소입니다. 0.31.0의 기본값은 `http://localhost:5173/`이므로 포털 주소를 설정합니다. 0.31.1부터 비어 있으면 `PASSWORD_RESET_BASE_URL`이 비어 있을 때와 같은 주소를 씁니다. |
| `OAUTH_LOGIN_REDIRECT_FAILURE` | (비어 있음) | `config.py` | 그 로그인이 실패했을 때 돌아오는 주소이며 `?error=oauth_failed`가 붙습니다. 0.31.0의 기본값은 `http://localhost:5173/login`입니다. 0.31.1부터 비어 있으면 같은 주소의 `/login`입니다. |

## 통합 인증 (일반 OpenID Connect) {#single-sign-on-generic-openid-connect}

배포처 자체의 인증 제공자입니다. 목록이 아니라 하나입니다. 조직에는 인증 제공자가 하나 있고, 모든 엔드포인트를 발급자의 탐색 문서에서 읽으므로 발급자를 적는 것이 설정의 대부분입니다. `OIDC_ISSUER`를 비워 두면 SSO 버튼이 나타나지 않습니다. 0.31.1부터 발급자의 탐색 문서를 읽을 수 없으면 같은 엔드포인트가 503과 `oauth_provider_unreachable = true`를 반환합니다.

| 키 | 기본값 | 읽는 곳 | 설명 |
|---|---|---|---|
| `OIDC_ISSUER` | (비어있음) | `config.py` | 발급자 URL입니다. 예: `https://login.example.com`. 반드시 `https`여야 합니다. 이 요청 하나가 나머지 모든 엔드포인트를 결정하므로 손댈 수 없어야 합니다. 문서가 지정한 엔드포인트가 발급자와 같은 호스트인지도 로그인 시점에 확인합니다. |
| `OIDC_CLIENT_ID` | (비어있음) | `config.py` | 제공자에 등록한 클라이언트 아이디입니다. 제공자에는 콜백 주소로 `<포털 주소>/auth/oauth/oidc/callback`을 등록합니다(GitHub와 Google은 `oidc` 자리에 `github`, `google`). 포털 주소는 `PORTAL_PUBLIC_URL`이고, 비어 있으면 `https://`와 `DOMAIN`입니다. 둘 다 없으면 로그인이 503을 반환합니다(`APP_ENV=dev`에서는 요청의 주소를 씁니다). |
| `OIDC_CLIENT_SECRET` | (비어있음) | `config.py` | 클라이언트 비밀입니다. 교환은 기밀 클라이언트 인가 코드 흐름입니다. |
| `OIDC_SCOPES` | `openid email profile` | `config.py` | 로그인 시 요청할 스코프입니다. `openid`는 빠뜨려도 다시 채웁니다. |
| `OIDC_GROUPS_CLAIM` | `groups` | `config.py` | 그룹 소속을 담은 userinfo 클레임입니다. 주소와 달리 고집할 표준 클레임이 없습니다. 어느 쪽이든 그룹 목록을 보증해 주는 것이 없기 때문입니다. |
| `OIDC_GROUP_ROLE_MAP` | (비어있음) | `config.py` | `그룹:등급` 쌍을 쉼표로 나열합니다(예: `platform-team:group_admin,engineering:developer`). 등급은 `viewer`, `developer`, `group_admin`(팀 관리자) 중 하나이며, 그 밖의 값은 무시하고 가장 낮은 등급으로 처리하며, 몇 번째 쌍인지 로그에 경고로 남깁니다. 첫 로그인 때 만들어지는 팀에서 그 사람이 받을 등급을 정합니다. 비워 두면 모두 기존 등급을 그대로 받습니다. 설정하면 어느 그룹에도 걸리지 않은 사람은 가장 낮은 등급을 받습니다. 그룹을 매핑한 배포라면 어디에도 속하지 않는다는 것 자체가 답이기 때문입니다. `super_admin`은 적어도 무시합니다. 인정하면 인증 제공자에서 그룹을 만들 수 있는 사람이 포털 관리자를 만들 수 있게 됩니다. |

주소는 표준 `email` 클레임에서 가져오고 제공자가 검증했다고 표시해야 합니다. 다른 클레임에서 읽는 설정은 두지 않았습니다. `email_verified`는 `email` 클레임만 보증하므로 다른 곳에서 가져온 주소에는 그 표시가 다른 값을 가리키게 되고, 여러 제공자에서 그 클레임은 사용자가 직접 바꿀 수 있습니다. 클레임 매핑은 제공자 쪽에서 하는 것이 제자리입니다.

발급자와 클라이언트 아이디, 비밀이 모두 있어야 하고 발급자가 https여야 구성됨으로 보고합니다. 하나라도 빠진 배포는 눌렀을 때 실패하는 버튼 대신 아무 버튼도 보이지 않습니다.

포털은 ID 토큰 서명을 검증하지 않습니다. 의도한 선택입니다. 인가 코드를 발급자의 토큰 엔드포인트와 TLS로 직접 교환하고 주체를 같은 경로의 userinfo에서 읽는데, 토큰 엔드포인트에서 곧바로 받은 토큰이라면 OpenID Connect Core §3.1.3.7이 이를 허용합니다. 대신 확인하는 것은 탐색 문서가 설정한 발급자의 것인지, 그리고 문서가 지정한 엔드포인트가 발급자 자신의 호스트인지입니다.

## 감사 로그 내보내기 {#audit-export}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `AUDIT_EXPORT_URL` | (비어있음) | `config.py` | 쌓이는 감사 기록을 넘겨받을 주소입니다. 비워 두면 꺼지고, 켜든 끄든 감사 API는 그대로입니다. 백그라운드 작업이 5분마다 실행되어 밀린 행을 다 보내거나 4분이 지날 때까지 묶음을 보내고, 수집 시스템이 묶음을 받아들인 뒤에만 위치를 옮깁니다. 한 목적지에는 한 번에 하나의 실행만 작업합니다. 새로 지정한 목적지는 설정한 순간이 아니라 기록의 처음부터 받습니다. |
| `AUDIT_EXPORT_TOKEN` | (비어있음) | `config.py` | 묶음마다 함께 보내는 Bearer 토큰입니다. |
| `AUDIT_EXPORT_BATCH_SIZE` | `500` | `config.py` | 한 번에 보내는 행 수로, 1..5000으로 제한합니다. 밀린 배포는 수집 시스템이 거부할 수 있는 요청 하나로 몰아 보내지 않고, 실행마다 여러 번 나눠 보내며 따라잡습니다. |
| `AUDIT_EXPORT_LAG_SECONDS` | `30` | `config.py` | 반출이 현재 시각보다 최소한 얼마나 뒤에서 읽는지를 정하며, 1..3600으로 제한합니다. 속도 제한이 아닙니다. 행의 시각은 트랜잭션이 시작된 시각이므로, 이 값과 상관없이 반출은 데이터베이스에 아직 열려 있는 가장 오래된 트랜잭션보다 뒤를 읽지 않고, 반출의 데이터베이스 역할로 시작 시각을 볼 수 없는 트랜잭션이 열려 있으면 아무것도 읽지 않습니다. 긴 트랜잭션은 반출을 늦출 뿐 행을 빠뜨리지 않습니다. 하한 1초는 트랜잭션이 시작된 뒤 데이터베이스 목록에 나타나기까지의 짧은 틈을 덮습니다. [감사 로그 → 상시 반출](../admin-guide/audit-log.md#continuous-export) 참고. |

## 지표 {#metrics}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `METRICS_ENABLED` | `false` | `config.py` | 운영 지표를 `/metrics`로 공개할지 정합니다. 끄면 403이 아니라 404로 답합니다. 공개하는 값은 `tests/contracts/metrics-series.json`에 정해 둔 집계 수치뿐이고, 프로젝트, 패키지, 사람의 이름은 나오지 않습니다. |
| `METRICS_TOKEN` | (빈 값) | `config.py` | 지표를 수집하는 쪽이 보내야 하는 Bearer 토큰입니다. 비우면 엔드포인트에 닿을 수 있는 누구나 읽을 수 있습니다. 직접 통제하지 않는 곳에서 닿을 수 있으면 설정하십시오. 토큰이 틀리면 꺼져 있을 때와 같이 404로 답합니다. |
| `QUEUE_BACKLOG_METRICS_ENABLED` | `false` | `config.py` | `/metrics`에 작업 큐 적체 지표(`bomlens_portal_broker_queue_backlog`, `bomlens_portal_scan_queue_wait_seconds`)도 공개할지 정합니다. 기본값은 꺼짐이고 `METRICS_ENABLED`와 별개입니다. 다른 지표는 PostgreSQL만 읽지만 이 지표는 Celery 브로커에 연결을 하나 더 엽니다. |

<span id="큐-적체-알림-s6"></span>

## 큐 적체 알림 {#queue-backlog-alert}

Compose 배포에는 오토스케일러 계층이 없으므로, 대기열이 밀리면 포털이 이 알림으로
알려 줍니다. 5분마다 Celery 큐의 대기 길이를 재고, 한 큐가 임계값을 넘은 채 일정
시간 지속되면 기존 Slack·Teams 채널로 알림 하나를 보냅니다. 필요한 용량은
[스캔 용량](../installation/docker-compose.md#scan-capacity-sizing-and-scaling)의
계산식으로 구합니다.

`QUEUE_BACKLOG_METRICS_ENABLED`가 켜져 있어야 동작합니다. 그 설정을 끈 채 이 알림만
켜면 오류는 나지 않지만, 실행할 때마다 WARNING 로그를 남기고 건너뜁니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `QUEUE_BACKLOG_ALERT_ENABLED` | `false` | `config.py` | 이 알림 스윕 자체의 켬/끔. 기본은 꺼짐이고, `QUEUE_BACKLOG_METRICS_ENABLED`가 함께 켜져 있어야 실제로 의미가 있습니다. |
| `QUEUE_BACKLOG_ALERT_SCAN_QUEUE_THRESHOLD` | `10` | `config.py` | `trustedoss.scan`이 적체로 판단되기 전까지 허용하는 대기 메시지 수. 스캔 슬롯 하나가 수십 분씩 자리를 차지하므로(`scan_hard_time_limit_seconds()`), 스캔 몇 건이 밀려 있는 것은 보통 정상입니다. |
| `QUEUE_BACKLOG_ALERT_DEFAULT_QUEUE_THRESHOLD` | `100` | `config.py` | `trustedoss.default`에 대한 같은 값으로, 한 자릿수 더 큽니다. 이 큐는 알림·백업·감사 반출·카탈로그 갱신 작업처럼 짧고 잦은 작업을 나르므로, 정상 상태라면 몇 초 안에 비웁니다. |
| `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD` | `50` | `config.py` | `trustedoss.security_check`에 적용하는 같은 기준입니다. 이 큐는 작업자 프로세스 하나가 문서를 한 건씩 처리합니다. |
| `QUEUE_BACKLOG_ALERT_SUSTAIN_SECONDS` | `600` | `config.py` | 큐가 임계값을 넘은 채 몇 초를 버텨야 알림이 나가는지. 순간적인 폭주(같은 beat 실행에 몰린 웹훅 스캔 여러 건)는 장애가 아니고, 넘긴 뒤에도 이만큼 계속 그 상태면 장애입니다. |
| `QUEUE_BACKLOG_ALERT_COOLDOWN_SECONDS` | `3600` | `config.py` | 같은 큐에 대해 두 알림 사이에 두는 최소 간격. 세 시간짜리 장애라면 5분마다가 아니라 이 간격으로 알립니다. 이 간격을 넘겨서도 여전히 적체 상태면 다시 알립니다 — 한 번만 알리고 마는 방식이 아니라 반복 알림입니다. |

<span id="용량-부족-응답-s7"></span>

## 용량 부족 응답 {#capacity-responses}

앞의 두 키는 팀 동시 스캔 상한 때문에 429(`ConcurrentScanLimitExceeded`)를 받을 때
본문에 실리는 `estimated_wait_seconds` 필드에만 쓰이고, 요청을 거부할지는 바꾸지
않습니다. 세 번째 키는 용량 부족으로 거절된 웹훅 스캔을 자동으로 다시 시도할지
정합니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SCAN_QUEUE_SLOT_COUNT` | `2` | `config.py` | 이 배포의 스캔 큐 Celery 슬롯 수(Compose는 `WORKER_REPLICAS x CELERY_CONCURRENCY`, Helm은 `worker.scan.replicaCount x worker.scan.concurrency`). 팀 동시 스캔 캡에 걸린 429의 `estimated_wait_seconds`를 계산하는 데만 쓰입니다. 백엔드 프로세스는 실제 워커 수를 스스로 알 수 없으므로 배포 형태에 맞게 설정해야 합니다. 값이 틀려도 예상 대기 시간만 부정확해질 뿐 429 판정 자체는 바뀌지 않습니다. 예상 시간은 `trustedoss.scan` 큐(`SCAN_ENGINE=inprocess`)만 읽습니다. 기본 엔진의 스캔은 `trustedoss.engine`에서 기다리고 이 큐는 읽지 않으므로, worker-engine 컨테이너 수 x `ENGINE_CONCURRENCY`를 넣는 값이 아닙니다. |
| `SCAN_AVERAGE_DURATION_SECONDS` | `1200` | `config.py` | 스캔 슬롯 하나의 평균 점유 시간(20분). 설치 가이드의 용량 계산식이 쓰는 `M` 값과 같고, `SCAN_QUEUE_SLOT_COUNT`와 함께 위 예상 대기 시간을 구하는 데 쓰입니다. 최악값인 하드 상한 3900초와는 일부러 다른 값입니다 — 하드 상한은 전형적인 소요 시간이 아니라 상한선입니다. |
| `WEBHOOK_CAPACITY_RETRY_ENABLED` | `true` | `config.py` | 팀 동시 스캔 캡이나 디스크 가드에 걸려 밀려난 웹훅 스캔을 지수 백오프를 두고 자동으로 재시도할지. 운영자가 배달을 다시 보내야만 복구되던 기존 동작 대신입니다. 꺼도 운영자가 배달을 수동으로 다시 보내는 경로는 그대로 남습니다. |

## 운영 데이터 보존 {#operational-data-retention}

세 테이블은 반출 커서나 사용 여부 같은 외부 신호를 기다리지 않고, 발생
시각만 기준으로 오래된 행을 정리합니다. 매일 도는 beat 하나가 아래 기간을
지난 행을 지웁니다. 전체 모델과 각 테이블의 보존 기간을 이렇게 정한 근거는
[데이터 보존](../admin-guide/data-retention.md) 문서를 봅니다.

`AUDIT_LOG_RETENTION_DAYS`는 다른 세 키와 성격이 다릅니다. `audit_logs`는
데이터베이스 계층에서 append-only로 강제되는 테이블이라(데이터베이스
트리거), 이 값은 삭제를 직접 실행하지 않습니다. `AUDIT_EXPORT_URL`로
설정한 목적지에 이미 전달된 행 중에서, 이 값보다 오래된 것이 몇 건인지
매일 세어 로그로만 남깁니다. 실제 삭제는 여전히 두 명의 운영자가 함께
진행하는 수동 SQL 세션입니다([감사 로그 — 보존](../admin-guide/audit-log.md#retention)
참고).

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `AUDIT_LOG_RETENTION_DAYS` | `90` | `config.py` | 이미 반출된 감사 로그 행이 삭제 대상으로 잡히기까지의 나이. 위 설명대로 삭제 자체를 실행하지는 않습니다. |
| `NOTIFICATION_RETENTION_DAYS` | `180` | `tasks/operational_retention.py` | 읽음·안 읽음과 무관하게 앱 내 알림 행이 정리되기까지의 나이. |
| `WEBHOOK_DELIVERY_RETENTION_DAYS` | `90` | `tasks/operational_retention.py` | GitHub·GitLab에서 들어온 웹훅 수신 기록이 정리되기까지의 나이. 기본값을 `AUDIT_LOG_RETENTION_DAYS`와 맞췄습니다. |
| `REPORT_DOWNLOAD_RETENTION_DAYS` | `365` | `tasks/operational_retention.py` | SBOM·NOTICE·취약점 보고서를 내려받은 기록이 정리되기까지의 나이. 셋 중 가장 긴 이유는 연간 컴플라이언스 점검에서 가장 먼저 찾을 이력이기 때문입니다. |
| `TASK_RUN_RETENTION_DAYS` | `90` | `services/task_run_recorder.py` | 배경 작업 실행 이력이 정리되기까지의 나이. 실행 한 번에 한 행이 쌓이므로 사용자 활동이 아니라 스케줄러 트래픽에 비례해 늘어납니다. SLA 초과 sweep이 놓친 실행을 얼마나 거슬러 채울 수 있는지도 이 값이 정합니다. sweep은 이 이력에 남은 마지막 성공 실행부터 시작하므로, `7`보다 작은 값은 7일 범위의 채우기를 줄이고, 그 행이 정리되면 다음 실행은 지난 24시간만 다룹니다. `0`이면 이력을 남기지 않으며, 예약 작업 [알림](../admin-guide/alerting.md#operator-alerts)도 보내지 않습니다. |

## 백업

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `BACKUP_RETENTION_DAYS` | `7` | `scripts/backup.sh` | `scripts/backup.sh --no-prune`로 실행별 오버라이드. |
| `BACKUP_DIR` | `backups/<시각>` | `scripts/backup.sh` | 백업 스크립트가 쓰는 폴더입니다. 기본값은 시작 시각을 이름으로 하는 새 폴더입니다. |
| `BACKUPS_ROOT` | `backups`(작업 디렉터리 기준 상대 경로, 이미지에서는 `/app`) | `services/backup_service.py` | Celery 백업·복원 태스크와 `/admin/backup` API가 백업을 읽고 쓰는 위치. 백엔드와 기본 큐를 소비하는 모든 워커에서 같은 볼륨을 가리켜야 합니다. `docker-compose.yml`과 Helm 차트는 모두 `/opt/trustedoss/backups`로 설정합니다. [Helm 설치의 백업](../admin-guide/backup-and-restore.md#helm)을 봅니다. |

## 디스크 가드

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `DISK_THRESHOLD_WARNING_PCT` | `80.0` | `services/admin_disk_service.py` | 볼륨 사용률이 이 값 이상이면 디스크 화면이 주의로 표시하고 슈퍼 관리자에게 [알립니다](../admin-guide/alerting.md#operator-alerts). 화면은 백엔드가, 알림은 작업자가 이 값을 읽으므로 바꾼 뒤에는 모두 다시 만듭니다. |
| `DISK_THRESHOLD_CRITICAL_PCT` | `90.0` | `services/admin_disk_service.py` | 위험 수준에 쓰는 값이며 나머지는 같습니다. |
| `DISK_HARD_LIMIT_PCT` | `95.0` | `apps/backend/core/config.py` | 새 스캔을 차단합니다. 알림은 보내지 않습니다. 허용 범위는 `50`~`100`이고, 범위를 벗어난 값은 가까운 경계로 조정하며 숫자가 아닌 값은 `95.0`으로 되돌립니다. 두 경우 모두 WARNING 로그를 남깁니다. |
| `DISK_GUARD_EXTRA_PATHS` | `/` | `apps/backend/core/config.py` | 디스크 보호가 작업 공간 외에 확인하는 파일 시스템입니다. 쉼표로 구분합니다. 기본값은 도구 캐시가 쌓이는 컨테이너 루트입니다. `WORKSPACE_HOST_PATH`가 네트워크 마운트이면 그쪽의 여유 공간만 읽게 되어, 컨테이너 자체의 파일 시스템이 차는 것을 놓치기 때문입니다. 빈 문자열로 두면 작업 공간만 확인합니다. 없는 경로는 경고를 남기고 건너뜁니다. |

## Traefik / TLS

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `DOMAIN` | — | `docker-compose.yml` | [필수 키](#required-keys) 참고. |
| `TLS_EMAIL` | — | `docker-compose.yml` | Let's Encrypt HTTP-01 챌린지가 사용하는 이메일. 인증서 발급에 필수. |
| `TRAEFIK_LOG_LEVEL` | `INFO` | `docker-compose.yml` | 라우팅 이슈 추적 시 `DEBUG`가 유용. |

## 선택적 통합

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `COSIGN_KEY_REKOR_UPLOAD_ENABLED` | `false` | `config.py` | `COSIGN_KEY_PATH`로 서명할 때 모든 SBOM 서명과 attestation을 공개 Rekor 로그에도 기록합니다. 한번 남긴 기록은 지울 수 없습니다. 꺼 두면 아무것도 보내지 않고 인터넷 접속 없이 서명하지만, 서명을 만든 시각은 증명하지 못합니다. 참이나 거짓으로 읽을 수 없는 값이면 스캔에 서명하지 않습니다. keyless 서명은 항상 로그를 씁니다. [공개 Rekor 로그](../ci-integration/sbom-signature-verification.md#rekor)를 참고하십시오. |
| `TICKET_WEBHOOK_URL` | (빈 값) | `config.py` | 티켓으로 만들 이벤트를 보낼 주소입니다. 비우면 꺼지고 아무것도 호출하지 않습니다. 포털은 구조화된 JSON 이벤트를 보내고, 티켓으로 바꾸는 일은 직접 만든 어댑터가 합니다. 전송은 백그라운드 작업이 합니다. |
| `TICKET_WEBHOOK_TOKEN` | (빈 값) | `config.py` | 이벤트와 함께 보내는 Bearer 토큰입니다. 비우면 보내지 않습니다. 주소의 경로에 이미 비밀값이 들어 있으면 비워 두면 됩니다. |
| `TICKET_WEBHOOK_EVENTS` | (빈 값) | `config.py` | 티켓으로 만들 이벤트 종류를 쉼표로 구분해 적습니다. 비우면 모든 종류를 뜻하지만, 한 사람에게만 보내는 종류(`account_security`, `password_reset`, `user_deactivated`)는 보내지 않습니다. 비웠을 때의 뜻은 알림 라우팅 규칙에서 조건을 비운 것과 같습니다. |
| `TICKET_STATUS_REFRESH_RATE_LIMIT` | `10/minute` | `config.py` | `POST /vulnerability_findings/{id}/ticket-status/refresh`와 보안 결과 티켓 확인에 대한 slowapi 한도이며, 두 경로를 합쳐 인증된 사용자별로 셉니다. Jira 자격증명 자체는 환경변수가 아닙니다 - 조직 관리자가 `PUT /v1/admin/organizations/{id}/ticket-credentials`로 Jira Cloud 호스트마다 로그인 정보 하나를 저장합니다. [티켓 상태](../user-guide/vulnerability-deadlines.md#ticket-status) 참고. |
| `SECURITY_FINDING_MUTATION_RATE_LIMIT` | `30/minute` | `config.py` | 보안 결과의 상태 변경, 일괄 변경, 담당자 변경, SCA 결과의 상태 변경, 일괄 변경, 담당자 변경(`PATCH /v1/vulnerability_findings/{id}/status`, `PATCH /v1/vulnerability_findings/{id}/assignment`, `POST /v1/projects/{id}/vulnerabilities:bulk-transition`)과 `POST /v1/transition-approvals` 요청·결정, `PUT /v1/projects/{project_id}/security-checks/{check_type}/baseline-source`, `POST /v1/projects/{project_id}/vex/import`, 변경 요청의 결정과 철회(`POST /v1/change-requests/{id}/decision`, `.../cancel`), 검사 정책 쓰기(`/v1/check-policies` 아래 `PUT`, `DELETE`)에 대한 slowapi 한도이며, 모두 합쳐 인증된 사용자별로 셉니다. 변경은 같은 검사의 업로드를 기다리는 동안 데이터베이스 연결을 쥔 채 최대 10초까지 기다릴 수 있고, 기준 출처를 바꾸면 검사의 결과 전체를 다시 판정할 수 있으므로, 사용자 한 명이 묶어 둘 수 있는 연결 수를 이 한도로 제한합니다. [보안 결과 API](./security-findings-api.md#rate-limits)와 [SCA와 컨테이너의 기준 출처](../admin-guide/security-check-uploads.md#baseline-source)를 봅니다. |
| `CLIENT_ERROR_REPORT_RATE_LIMIT` | `30/minute` | `config.py` | `POST /v1/client-errors`(프런트엔드 `ErrorBoundary`의 크래시 리포트 수신)에 대한 slowapi 한도이며, 이 엔드포인트는 인증이 없어 IP별로 셉니다(렌더링 크래시는 토큰을 붙일 수 있기 전에도 일어날 수 있습니다). 위 인증 엔드포인트들보다 여유 있게 잡았습니다 - 깨진 렌더링 경로는 한 방문자에게 재렌더링마다 정당하게 다시 던져질 수 있고, 호출 하나의 비용은 bcrypt 해시가 아니라 로그 한 줄입니다. |
| `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` | (설정 안 됨) | 서브프로세스 env, 포털 HTTPS | 포털 자신의 호출과 `git clone`, `cdxgen`, scancode, scanoss, Trivy가 쓰는 프록시입니다. 소문자 `http_proxy` / `https_proxy` / `no_proxy`도 필요합니다. `git clone`은 소문자 `http_proxy`만 읽기 때문입니다. Compose에서는 `.env`가 아니라 `~/.docker/config.json`의 `proxies` 항목(Compose가 두 가지 이름을 모두 넣습니다)이나 `docker-compose.override.yml`에 설정합니다. `docker-compose.yml`은 프록시 변수를 `.env`에서 전달하지 않습니다. [사설 인증기관 → 프록시를 거쳐 나가는 경우](../admin-guide/private-ca.md#outbound-proxy)를 참고합니다. |
| `SSL_CERT_FILE` | (설정 안 됨) | 서브프로세스 env, 포털 HTTPS | Trivy와 cosign과 govulncheck, 그리고 포털 자신의 외부 호출이 쓰는 사설 인증기관입니다. 포털 쪽에서는 신뢰 집합을 갈아치우므로 공용 루트 인증서도 같은 파일에 담아야 합니다. Compose에서는 이 변수와 아래 인증서 변수들을 `.env`가 아니라 `docker-compose.override.yml`에 값과 함께 적습니다. docker-compose 1.29.2 바이너리가 자기 환경의 `SSL_CERT_FILE`을 임시 경로로 설정하므로 `docker-compose.yml`은 이 이름들을 그곳에서 읽지 않습니다. [사설 인증기관](../admin-guide/private-ca.md)을 봅니다. |
| `SSL_CERT_DIR` | (설정 안 됨) | 서브프로세스 env, 포털 HTTPS | `SSL_CERT_FILE` 대신 쓸 수 있는, 해시 이름이 붙은 인증서 디렉터리입니다. 같은 도구들이 읽으며, 둘 다 설정하면 `SSL_CERT_FILE`이 우선합니다. 설정 방법도 같아서 `docker-compose.override.yml`에 적습니다. |
| `NODE_EXTRA_CA_CERTS` | (설정 안 됨) | 서브프로세스 env | `cdxgen`이 쓰는 사설 인증기관입니다. 기존 루트에 더해집니다. |
| `REQUESTS_CA_BUNDLE` | (설정 안 됨) | 서브프로세스 env | `scancode`와 `scanoss`가 쓰는 사설 인증기관입니다. 포털 자신의 호출은 이 변수를 보지 않습니다. |
| `GIT_SSL_CAINFO` / `GIT_SSL_CAPATH` | (설정 안 됨) | 서브프로세스 env | `git clone`이 쓰는 사설 인증기관입니다. git은 `SSL_CERT_FILE`도 `CURL_CA_BUNDLE`도 읽지 않으므로, 사내 저장소를 내려받으려면 이 둘 중 하나가 필요합니다. |
| `REGISTRY_CONFIG_HOST_PATH` | `./secrets/registry` | docker-compose 전용 | 스캔 파이프라인 워커의 고정 컨테이너 경로 `/etc/bomlens-portal/registry`에 읽기 전용으로 마운트되는 호스트 디렉터리입니다. 사설 레지스트리에 필요한 `settings.xml`·`.npmrc`·`pip.conf`·`.netrc` 중 필요한 것을 둡니다. [의존성 해석용 사설 레지스트리](../admin-guide/private-registries.md)를 봅니다. |
| `ENGINE_REGISTRY_CONFIG_HOST_PATH` | `./secrets/engine-registry` | docker-compose 전용 | `worker-engine`의 `/etc/bomlens-portal/engine-registry`에 읽기 전용으로 마운트되는 호스트 디렉터리입니다. 여기에 있는 `settings.xml`, `settings-security.xml`, `gradle.properties`는 BomLens 엔진의 소스 스캔 중 등록된 저장소의 코드로 확인된 스캔에만 쓰이며, 그 프로젝트의 빌드가 읽을 수 있습니다. [로그인이 필요한 Maven·Gradle 저장소](../admin-guide/scan-engine.md#engine-registry-files)를 봅니다. |
| `MVN_ARGS` | (비어있음) | cdxgen 자체의 Maven 호출 | cdxgen이 실행하는 모든 `mvn` 명령에 붙이는 추가 인자입니다. 사설 Maven 레지스트리를 쓰려면 `--settings /etc/bomlens-portal/registry/settings.xml`로 설정하세요. `MAVEN_SETTINGS`라는 변수는 없습니다. Maven 자체는 `~/.m2/settings.xml`이나 `-s`/`--settings` 플래그만 읽습니다. |
| `NPM_CONFIG_USERCONFIG` | (비어있음) | 서브프로세스 env | 대체 `.npmrc` 경로를 가리키는 npm 자체의 환경변수입니다. cdxgen 기능이 아닙니다. |
| `PIP_CONFIG_FILE` | (비어있음) | 서브프로세스 env | 대체 `pip.conf` 경로를 가리키는 pip 자체의 환경변수입니다. cdxgen 기능이 아닙니다. |

## 부트스트랩 / 스크립트

다음 키는 부트스트랩과 데모 시드 스크립트만 읽습니다. 동작 중인 백엔드가 소비하지는 않지만 설치·데모 시점에 설정합니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `ADMIN_EMAIL` | — | `apps/backend/scripts/create_super_admin.py` | 스크립트 실행 시 프로비저닝할 첫 슈퍼 관리자의 이메일. 읽을 때 소문자화·trim. |
| `ADMIN_PASSWORD` | — | `apps/backend/scripts/create_super_admin.py` | 부트스트랩 슈퍼 관리자의 비밀번호. 12자 이상 필수 — 그렇지 않으면 스크립트가 중단됩니다. |
| `DEMO_SUPER_ADMIN_PASSWORD` | 이 저장소에 공개된 고정값 | `apps/backend/scripts/seed_demo.py` | 시드된 모든 데모 계정에 부여되는 비밀번호입니다. 설정하지 않으면 생성된 값이 아니라 공개된 고정값이 쓰이므로, 남이 접근할 수 있는 인스턴스에서는 직접 값을 정하세요. `APP_ENV`가 `dev`나 `demo`가 아니면 시드 자체가 실행되지 않습니다. 설정할 경우 12자 이상이어야 합니다. |
| `SUBJECT_USER_ID` | - | `apps/backend/scripts/anonymise_user.py` | 익명화 명령이 개인정보를 지울 대상 사용자입니다. UUID 여야 하며 그 밖의 값이면 명령이 중단됩니다. [사용자 익명화](../admin-guide/user-anonymisation.md)를 참고하십시오. |
| `CONFIRM` | - | `apps/backend/scripts/anonymise_user.py` | 익명화를 실행하려면 `yes` 여야 합니다. 슈퍼 관리자 두 명의 승인은 대상자에 대한 결정이고, 이 값은 운영자가 지금 이 배포에서 이 식별자를 대상으로 실행할 뜻이 있음을 확인하는 것입니다. 되돌릴 수 없습니다. |
| `CLEAN_ALREADY_ANONYMISED` | - | `apps/backend/scripts/anonymise_user.py` | 0.31.1부터 쓸 수 있습니다. `yes`로 지정하면 이미 익명화한 모든 계정에서 2단계 인증 정보, 앱 내 알림, 다운로드의 접속 정보를 지웁니다. `CONFIRM=yes`가 함께 필요하고 `SUBJECT_USER_ID`는 지정하지 않습니다. 데이터베이스 소유자 자격증명으로 실행해야 합니다. [이미 익명화한 계정](../admin-guide/user-anonymisation.md#already-anonymised)을 참고하십시오. |
| `MODE` | `count` | `python -m scripts.reencrypt_secrets` | `count`는 이전 키로 암호화된 비밀값이 몇 개 남았는지만 알려 주고, `rewrite`는 최신 키로 옮깁니다. `GITHUB_APP_ENCRYPTION_KEY`에서 이전 키를 빼기 전에 `count`가 0이어야 합니다. 뺀 키로 암호화된 값은 되찾을 수 없습니다. [암호화 키 교체](../admin-guide/encryption-key-rotation.md)를 참고하십시오. |

## 검증 {#validation}

백엔드는 시작 시 설정을 검증합니다(`apps/backend/main.py` lifespan).

- 비-dev `APP_ENV`에서 `SECRET_KEY`가 32자 미만이면 시작 거부.
- `APP_ENV`가 `dev`가 아닌데 `API_KEY_HMAC_SECRET`이 없거나, 값이 있는데 환경과 관계없이 32자 미만이면 시작을 거부합니다.
- `CORS_ALLOWED_ORIGINS`에 `*`가 포함되고 credentials 허용 시 거부.
- `APP_ENV=prod`에서 origin이 평문 `http://`이면 거부.
- `DB_*` 키가 부분 설정이면 거부(합성 DSN 경로는 all-or-nothing).

실패 시 구조화 로그 라인을 emit하고 프로세스가 크래시 — 관대한 fallback은 없습니다.

## 정상 동작 확인

`.env` 편집 후:

```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
docker-compose logs --tail=50 backend | grep backend_starting
```

`-f docker-compose.yml`은 붙이지 않습니다. `-f`를 명시하면 `docker-compose.override.yml`이 빠져, 거기에 넣은 설정도 적용되지 않습니다. 세 명령이 모두 필요한 이유는 [`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes)에 있습니다.

시작 로그가 `app_env` 필드를 담은 단일 `backend_starting` 이벤트를 emit해야 합니다. 시크릿은 결코 로그에 남지 않습니다.

## 함께 보기

- [`/.env.example`](https://github.com/bomlens/bomlens-portal/blob/main/.env.example): 표준 레퍼런스, 항상 최신.
- [아키텍처](./architecture.md)
- [Docker Compose 설치](../installation/docker-compose.md)
- [하드닝](../admin-guide/hardening.md) - 위 키 중 보안과 관련된 것만 추려 작업 순서대로 훑는 가이드.
- [Postgres 크기 산정과 커넥션 튜닝](../admin-guide/postgres-tuning.md) - `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` / `DB_SYNC_*` 뒤에 있는 커넥션 예산 공식.
