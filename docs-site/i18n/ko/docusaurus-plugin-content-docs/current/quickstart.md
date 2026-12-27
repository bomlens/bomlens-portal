---
id: quickstart
title: Quickstart
description: dev Docker Compose 스택과 데모 데이터셋으로 노트북에서 BomLens Portal을 띄우고, 실제 저장소 첫 스캔까지 실행합니다.
sidebar_label: Quickstart
slug: /quickstart
---

# Quickstart

노트북에서 BomLens Portal을 실행합니다. 본 페이지는 데이터가 채워진
대시보드를 곧바로 보여주고, [5단계](#first-real-scan)에서 실제 저장소의 첫
스캔까지 이어집니다. 처음 시작할 때는 이미지를 내 컴퓨터에서 빌드하므로,
이미지를 재사용하는 다음 시작보다 오래 걸립니다. 프로덕션 배포는
[Docker Compose 설치](./installation/docker-compose.md) 또는
[Helm 차트](./installation/helm.md)를 참고하십시오.

## 사전 조건

- Docker + `docker-compose`(V1, 하이픈). V2 플러그인도 동작합니다.
- 여유 자원 4 vCPU / 8 GB RAM, 디스크 20 GB. 처음 시작할 때 워커 이미지(약 7.5 GB), backend 이미지(1.3 GB), frontend 이미지(1 GB)를 빌드하며 빌드 캐시도 디스크를 씁니다. 느린 회선이나 작은 장비에서는 시간이 더 걸립니다.

## 1. 스택 기동

저장소를 클론하고 env 파일을 생성합니다.

<!-- docs-uat: id=qs-bootstrap kind=shell ctx=host tier=gate waiver=ci-uses-checkout-tree -->
```bash
git clone https://github.com/bomlens/bomlens-portal.git
cd bomlens-portal
git checkout v0.31.0
cp .env.example .env
```

`git checkout`은 릴리스된 버전을 고릅니다. 빼면 릴리스보다 앞설 수 있는 main 브랜치를 빌드합니다.

마이그레이션을 먼저 적용해야 backend가 기동 즉시 healthy가 되고 health 게이트가 걸린
`celery-worker`가 `up`을 막지 않습니다. 이 명령은 처음 실행할 때 backend 이미지도 빌드하며,
다시 실행해도 안전합니다.

<!-- docs-uat: id=qs-migrate kind=shell ctx=host expect=exit:0 retry=20x3s tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml run --rm backend alembic upgrade head
```

이어서 전체 스택을 기동합니다.

<!-- docs-uat: id=qs-up kind=shell ctx=host expect=exit:0 tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml up -d
```

<!-- docs-uat: id=qs-health kind=api ctx=host url=/health/ready expect=status:200 retry=40x6s tier=gate -->
스키마가 이미 적용돼 있어, 이미지 빌드가 끝나면 약 30초 안에 `postgres`, `redis`, `backend`,
`celery-worker`, `frontend` 컨테이너가 모두 healthy 상태가 됩니다 (`docker-compose -f docker-compose.dev.yml ps`).
처음 `up`은 워커와 frontend 이미지도 빌드하며, 이 부분이 가장 오래 걸립니다.

## 2. 데모 데이터 시드

<!-- docs-uat: id=qs-seed kind=shell ctx=host expect=exit:0 fixture=seed_demo tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml exec backend \
  python -m scripts.seed_demo --demo-only
```

조직 1개, 팀 3개, 사용자 6명, 프로젝트 5개, 그리고 현실적인 CVE·라이선스
finding·의무사항 묶음이 약 10초 안에 생성됩니다. (`--demo-only`는 nightly
스펙 하네스가 기본으로 심는 내부 검증용 픽스처를 건너뛰어, 프로젝트 목록이
이 가이드의 설명과 정확히 일치하게 합니다.)

## 3. 로그인

<!-- docs-uat: id=qs-login kind=ui harness=login(admin@demo.trustedoss.dev,DemoTest2026!) tier=gate -->
브라우저에서 `http://localhost:5173`을 열고 다음 계정으로 로그인합니다.

| 계정 | 이메일 | 비밀번호 |
|---|---|---|
| Super admin | `admin@demo.trustedoss.dev` | `DemoTest2026!` |
| Super admin | `explore@demo.trustedoss.dev` | `DemoTest2026!` |
| Developer | `dev@demo.trustedoss.dev` | `DemoTest2026!` |

시드는 팀별 관리자 계정도 함께 만듭니다. `frontend-admin@`, `backend-admin@`,
`security-admin@`이며 세 팀 이름을 그대로 딴 것입니다. `explore@`는 Super admin이면서
Frontend 팀의 관리자 자리도 가지고 있고, 로그인 화면이 안내하는 계정은 이쪽입니다. 주소에 팀 이름이 들어가면
어떤 화면을 볼지 고르는 것처럼 읽히지만, 실제로는 누구의 데이터를 볼지가 갈릴
뿐이기 때문입니다.

데모 비밀번호는 `.env.example`의 값이 아니라 시드의 기본값이며 의도적으로 약합니다.
외부에 노출될 수 있는 호스트에서는 절대 그대로 쓰지 마십시오.

## 4. 둘러보기

<!-- docs-uat: id=qs-dashboard kind=ui harness=expectMounted tier=gate -->
- **대시보드** (`/`): 확인이 필요한 일, 기간별 위험 추이, 심각도와 라이선스 분포, 최근 스캔.
<!-- docs-uat: id=qs-projects kind=ui harness=expectVisibleProjectCount(5) tier=gate -->
- **프로젝트 → Frontend 팀의 프로젝트** — 데이터가 가장 풍부한 케이스. **취약점**
  탭을 열어 7단계 VEX 트리아지 흐름을 확인해 보세요.
- **컴플라이언스** 탭: 라이선스마다 한 행으로 분류(허용, 조건부, 금지)를 보여 줍니다.
  라이선스 분포 차트는 **개요** 탭에 있습니다.
- **보고서** 탭 — CycloneDX 또는 SPDX로 다운로드합니다.

![프로젝트 목록: 프로젝트마다 심각도별 취약점 수와 마지막 스캔을 보여 줍니다. 시드 프로젝트가 아닌 예시 자료입니다](/img/screenshots/user-projects-list.png)

## 5. 실제 프로젝트 첫 스캔 {#first-real-scan}

시드된 데이터는 트리아지가 끝난 포트폴리오의 모습을 보여줍니다. 진짜 시험대는
자기 코드입니다. 데모 스택 그대로 진행합니다.

<!-- docs-uat: id=qs-first-real-scan kind=manual tier=manual -->
1. 사이드바에서 **프로젝트**를 클릭하고, 오른쪽 위 **프로젝트 등록**을 클릭합니다.
2. **이름**과 공개 **Git URL**을 입력하고(락파일이 있는 저장소라면 무엇이든
   됩니다) **프로젝트 생성**을 클릭합니다.
3. **스캔**을 클릭하고(프로젝트 목록의 행 끝, 또는 프로젝트 상세 헤더),
   **소스** 스캔 타입을 그대로 둔 채 **스캔 시작**을 클릭합니다.
4. 드로어가 파이프라인 단계(fetch → prep → cdxgen → sign → scancode →
   approvals → trivy → finalize)를 실시간으로 보여줍니다. 작은 저장소는 몇 분이면 끝나고, 탭을
   닫아도 스캔은 워커에서 계속 실행됩니다.
5. 스캔이 성공하면 **컴포넌트** 탭에 발견된 패키지가, **취약점**
   탭에 미해결 결과가 나타납니다. **업그레이드별** 보기로 전환하면 결과를
   해결하는 정확한 버전 인상 목록을 볼 수 있습니다.

개발용 스택은 scancode 단계를 건너뜁니다(`SCANCODE_MAX_FILES`가 `0`). 그래서 직접
작성한 소스 파일에서는 라이선스를 탐지하지 않습니다.

:::note 첫 부팅 시 취약점 데이터베이스를 내려받습니다
새 스택에서는 워커가 Trivy 취약점 데이터베이스를 백그라운드로 내려받습니다
(인터넷 연결 시 1~3분). 다운로드가 끝나기 전에 시작한 스캔은 취약점 0건으로
끝나지 않고, 엔진에 따라 실패하거나 다운로드를 기다립니다. 자세한 내용은
[데이터베이스가 없거나 너무 오래되었을 때](./admin-guide/vulnerability-data.md#db-missing)에
있습니다. 다운로드가 끝났는지는
`docker-compose -f docker-compose.dev.yml logs celery-worker | grep trivy_db_download_complete`로
확인한 뒤 다시 스캔하십시오.
:::

사설 저장소는 자격 증명을 먼저 등록해야 합니다.
[사설 저장소](./user-guide/projects.md#사설-저장소) 참고. 스캔 전체
레퍼런스(컨테이너 스캔, SBOM 업로드, 취소, 문제 해결)는
[스캔](./user-guide/scans.md)입니다.

## 6. 첫 게이트 결과 보기 {#first-gate-result}

빌드 게이트는 CI가 묻는 것, 곧 이 프로젝트가 규칙을 통과하는지입니다. 노트북에서도 API 키로 물어볼 수 있습니다.

<!-- docs-uat: id=qs-first-gate kind=manual tier=manual -->
1. 사이드바의 **통합**에서 **API 키**를 찾아 **API 키 생성**을 클릭합니다. 범위는 **프로젝트**로 하고 내 프로젝트를 고른 뒤 **키 생성**을 클릭합니다. 키는 한 번만 표시되므로 복사해 둡니다.
2. 키를 셸 변수에 넣습니다. `export TRUSTEDOSS_API_KEY='...'`의 따옴표 안에 키를 적습니다.
3. 주소창의 `/projects/<project-id>`에서 프로젝트 id를 복사해 아래 주소에 넣고 결과를 요청합니다.

<!-- docs-uat: id=qs-first-gate-command kind=shell ctx=host tier=manual waiver=needs-the-api-key-from-the-running-stack -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -sS http://localhost:8000/v1/projects/<project-id>/gate-result
```

응답에는 전체 `gate`(`pass` 또는 `fail`)와 게이트별 결과가 들어 있습니다. 막은 항목은 프로젝트의 **취약점**과 **컴플라이언스** 탭에서 찾습니다. CI 작업은 같은 질문을 하고 `fail`이면 빌드를 실패시킵니다. 이는 CI 실행기가 접속할 수 있는 포털이 있어야 하므로 먼저 [서버에 설치](./installation/docker-compose.md)하십시오. [API 키](./admin-guide/api-keys.md)를 참고하십시오.

## 다음 단계

- CI에 연결: [GitHub Actions](./ci-integration/github-actions.md), [GitLab CI](./ci-integration/gitlab-ci.md), [Jenkins](./ci-integration/jenkins.md).
- 팀 단위 운영: [사용자·팀](./admin-guide/users-and-teams.md), [백업·복원](./admin-guide/backup-and-restore.md).
- 프로덕션으로 이행: [Docker Compose 설치](./installation/docker-compose.md).

## 스택 종료

<!-- docs-uat: id=qs-down kind=shell ctx=host expect=exit:0 tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml down
```

`-v` 옵션을 붙이면 데이터베이스 볼륨까지 함께 제거합니다.
