---
title: 암호화 키 교체
description: 저장된 자격증명을 암호화하는 키를, 모든 비밀값을 계속 읽을 수 있는 순서로 교체하는 방법입니다.
sidebar_label: 암호화 키 교체
---

# 암호화 키 교체

`GITHUB_APP_ENCRYPTION_KEY`는 이 배포가 저장하는 모든 비밀을 암호화합니다. 이름보다
범위가 넓습니다. GitHub App 개인키와 웹훅 시크릿, 프로젝트별 git 자격증명, 사설
레지스트리 비밀번호, 프로젝트 웹훅 시크릿, 티켓 추적 시스템 토큰, 코드 호스트 연결 토큰,
소스 매칭 서비스의 키, 2단계 인증 시크릿이 대상입니다.

이 변수는 콤마로 구분한 목록을 받습니다. 첫 번째 키가 암호화하고 모든 키가 복호화합니다.
그래서 비밀을 다시 입력하지 않고 교체할 수 있고, 같은 이유로 한 단계 일찍 키를 빼면 데이터를 잃습니다.

## 되돌릴 수 없는 것 하나

아직 그 키로 암호화된 행이 남아 있는데 키를 빼면 그 행들은 영구히 읽을 수 없게 됩니다.
키를 다시 찾는 것 말고는 복구 경로가 없습니다.

그리고 그 순간에는 아무 이상이 없어 보입니다. 애플리케이션이 뜨고 행도 다 있습니다.
증상은 나중에 웹훅이 거부되거나 레지스트리 인증이 실패하는 형태로 옵니다.

그래서 아래 절차가 확인으로 끝나고, 그 확인은 선택이 아닙니다.

## 절차

### 1. 새 키를 앞에 넣습니다

<!-- docs-uat: id=key-rotation-generate kind=shell ctx=host tier=manual waiver=prints-a-key-that-must-not-be-recorded -->
```bash
# 백엔드 컨테이너의 Python으로 만듭니다
docker-compose exec -T backend python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

앞에 두고 지금 키는 남겨 둡니다.

```
GITHUB_APP_ENCRYPTION_KEY=<new-key>,<current-key>
```

컨테이너를 다시 만들어 새 `.env`를 읽게 합니다. docker-compose 1.29에서 Docker Engine 26 이상을 쓰면 `docker-compose up -d`만으로는 `KeyError: 'ContainerConfig'`로 중간에 멈출 수 있으므로, 먼저 멈추고 삭제합니다([업그레이드 가이드](../installation/upgrade.md#keyerror-containerconfig) 참고). `stop`부터 `up -d`가 끝날 때까지 포털을 쓸 수 없습니다. `stop`은 실행 중인 스캔을 최대 70분까지 기다리므로 스캔이 없을 때 진행하십시오.

<!-- docs-uat: id=key-rotation-recreate kind=manual tier=manual -->
```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

`docker-compose restart`로는 부족합니다. restart는 만들어질 때의 환경을 그대로 가진
컨테이너를 다시 시작할 뿐이라 옛 키 목록을 유지합니다. 컨테이너를 다시 만들어야 바뀐
`.env`가 적용됩니다. `-f`를 붙이지 않으면 `docker-compose.override.yml`이 있을 때 그
파일도 함께 읽습니다. `rm`에 `-v`를 붙이지 마십시오.

그다음 키를 읽는 모든 컨테이너에서 나열한 키를 모두 로드했는지 확인합니다.

<!-- docs-uat: id=key-rotation-check-keys kind=manual tier=manual -->
```bash
for s in backend beat worker-scan worker-default worker-security-check worker-engine; do
  echo "== $s"
  docker-compose exec -T "$s" env MODE=count python -m scripts.reencrypt_secrets | grep '^keys configured'
done
```

각 줄이 나열한 키의 개수(여기서는 2, 즉 `keys configured: 2`)여야 합니다. 다른 숫자면
그 컨테이너가 새 값을 받지 못한 것입니다. 다음 단계로 가지 말고 아무것도 제거하지
마십시오. 이 시점에는 같은 명령이 옛 키에 남은 행도 보고하고 0이 아닌 코드로 끝납니다.
2단계 전에는 정상입니다.

**Helm인 경우.** 콤마로 구분한 목록을 values 파일의 `env.secret.githubAppEncryptionKey`에
넣거나(`--set`은 콤마에서 값을 나누므로 파일을 씁니다), 기존 Secret의
`GITHUB_APP_ENCRYPTION_KEY` 항목에 넣은 뒤, 설치할 때 쓴 `-f` 파일과 `--set` 값을 모두 넣어 `helm upgrade`를 실행합니다. Secret이 바뀌어도
파드는 다시 시작되지 않으므로 직접 다시 시작합니다.

<!-- docs-uat: id=key-rotation-helm-restart kind=manual tier=manual -->
```bash
kubectl -n trustedoss rollout restart deployment \
  -l 'app.kubernetes.io/component in (backend,beat,worker-scan,worker-default,worker-security-check,worker-engine)'
```

확인과 재암호화도 같은 방식으로 실행합니다. 예를 들어
`kubectl -n trustedoss exec deploy/bomlens-portal-backend -- env MODE=count python -m scripts.reencrypt_secrets`입니다.
이 이름은 `fullnameOverride=bomlens-portal`로 설치한 경우이고, 지정하지 않았다면
`<release>-trustedoss-backend`입니다.

이때부터 새로 쓰는 것은 전부 새 키를 쓰고 두 키 모두 읽을 수 있습니다.
깨지는 것이 없고 비밀을 다시 입력할 필요도 없습니다.

### 2. 이미 저장된 것을 다시 암호화합니다

<!-- docs-uat: id=key-rotation-rewrite kind=manual tier=manual -->
```bash
docker-compose -f docker-compose.yml exec backend \
  env MODE=rewrite python -m scripts.reencrypt_secrets
```

중단해도 되고 다시 돌려도 됩니다. 이미 최신 키인 행은 건너뛰므로 두 번째 실행은
처음부터가 아니라 이어서 갑니다.

작업 중에 누가 바꾼 행은 "changed under us"로 보고하고 그대로 둡니다. 그것이 맞습니다.
애플리케이션이 쓴 값은 이미 최신 키이고, 앞서 읽은 값으로 다시 쓰면 그 사람이 교체한
비밀을 되돌리는 셈입니다.

### 3. 남은 것이 없는지 확인합니다

<!-- docs-uat: id=key-rotation-count kind=manual tier=manual -->
```bash
docker-compose -f docker-compose.yml exec backend \
  env MODE=count python -m scripts.reencrypt_secrets
```

`Nothing is on an older key`가 나와야 다음으로 갑니다. 아니면 0이 아닌 코드로 끝나므로
스크립트에서 관문으로 쓸 수 있습니다.

같은 수가 백엔드 기동 로그의 `key_rotation.stale_at_boot`에도 나옵니다. 키가 둘 이상일
때만입니다. 재암호화를 돌린 사람과 환경변수를 고치는 사람이 다를 수 있고, 명령 출력은
앞사람의 터미널에만 있었습니다.

cosign 키로 SBOM에 서명한다면 `.env`의 `COSIGN_KEY_PASSWORD_ENCRYPTED`도 같은 키로
암호화되어 있고, 개수 확인에는 잡히지 않습니다. 두 키가 모두 로드된 동안 새 키로 다시 출력합니다.
건너뛰면 4단계 뒤에 SBOM 서명이 비밀번호를 읽지 못합니다. 이 값이 `.env`에 비어 있으면
바꿀 것이 없고 아래 명령은 `SecretDecryptionError`로 끝납니다.

<!-- docs-uat: id=key-rotation-cosign-password kind=manual tier=manual -->
```bash
docker-compose exec -T backend python -c "import os; from core.crypto import decrypt_secret, encrypt_secret; print(encrypt_secret(decrypt_secret(os.environ['COSIGN_KEY_PASSWORD_ENCRYPTED'])))"
```

출력을 4단계 전에 `.env`의 새 `COSIGN_KEY_PASSWORD_ENCRYPTED`로 넣습니다.

### 4. 옛 키를 뺍니다

```
GITHUB_APP_ENCRYPTION_KEY=<new-key>
```

같은 방법으로 컨테이너를 다시 만들고(`restart`가 아니라 `docker-compose stop`,
`docker-compose rm -f`, `docker-compose up -d`. Helm은 위와 같은 `helm upgrade`와 다시 시작),
확인 반복문을 다시 실행합니다. 모든 줄이 `keys configured: 1`이어야 하고 개수 확인은
`Nothing is on an older key`를 보고해야 합니다. 옛 키 제거는 컨테이너를 다시 만드는 시점에 적용되고 위험해지므로, 3단계가 통과한 뒤에만
이 단계를 진행하십시오.

## 옛 키를 언제까지 두어야 하나

교체 이전 시점의 백업을 보관하는 기간만큼입니다.

백업에는 그것을 뜰 때 쓰던 키로 암호화된 값이 들어 있습니다. 복원하면 그 암호문이 돌아오고,
목록에 없는 키로는 열 수 없습니다. `BACKUP_RETENTION_DAYS`가 90이면 옛 키도 교체 뒤 90일
동안 필요합니다. 4단계가 끝나는 시점까지가 아닙니다.

두는 비용은 없습니다. 첫 번째가 아닌 키는 아무것도 암호화하지 않습니다.

`scripts/restore.sh`가 복원 뒤에 위 확인을 돌리고, 복원한 데이터가 이 배포에 없는 키를
요구하면 그 자리에서 알려 줍니다.

키를 설정하지 않았고 암호화해 저장한 값도 없는 배포는 이 확인을 통과합니다. 키 없이
값이 저장되어 있으면 확인이 실패하고 `GITHUB_APP_ENCRYPTION_KEY`가 없다고 알립니다.
`scripts/restore.sh`는 확인을 실행하지 못한 경우 그 사실을 따로 알리며, 이때는 데이터의
상태를 알 수 없습니다.

## 어떤 키로도 열리지 않는 행이 있을 때

두 명령 중 하나가 "could not be opened by any configured key"를 보고하면 쓰이던 키가
이미 빠진 것입니다. 재암호화를 돌려도 소용없습니다. 빠진 키를 목록에 되돌려야 합니다.

보고에 컬럼과 행 식별자가 나오므로 무엇이 영향을 받는지 알 수 있습니다. 키가 돌아올
때까지 그 비밀들은 읽을 수 없고, 그것을 쓰는 기능이 실패합니다. 웹훅 전송이 거부되고,
사설 레지스트리 인증이 실패하고, GitHub App이 서명하지 못합니다.

<span id="암호화-컬럼을-새로-추가할-때"></span>

## 암호화 컬럼을 새로 추가할 때 {#adding-a-new-encrypted-column}

개발할 때 하는 일이라 기여자 가이드의 [암호화 컬럼](../contributor-guide/coding-standards.md#encrypted-columns)으로
옮겼습니다.
