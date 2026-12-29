---
id: sbom-signature-verification
title: SBOM 서명 검증 (cosign)
description: BomLens Portal의 SBOM 서명 번들을 내려받아 cosign verify-blob으로 외부에서 검증하고, key-based·keyless 서명을 위한 운영자 키를 설정합니다.
sidebar_label: SBOM 서명 검증
---

# SBOM 서명 검증 (cosign)

서명 키를 설정하면 모든 소스 스캔이 CycloneDX SBOM을 [cosign](https://docs.sigstore.dev/cosign/overview/)으로 서명하고 in-toto / SLSA provenance attestation을 생성합니다. 컨테이너 스캔과 업로드한 SBOM은 서명하지 않습니다. 이 문서는 소비자가 서명 산출물을 내려받아 포털 **외부**에서 검증하는 방법과, 운영자가 서명 키를 설정하는 방법을 설명합니다.

:::note 대상 독자
두 부류입니다.

- **검증자**(1~4절) — BomLens Portal SBOM을 소비하며 그것이 변조되지 않았고 알려진 배포에서 서명되었음을 증명하려는 모든 사람. 셸 사용과 CLI 바이너리 설치 능력을 가정합니다.
- **운영자**(5절) — 포털을 배포하고 서명 키를 소유하는 사람. Linux + Docker Compose 숙련과 [환경 변수](../reference/env-variables.md) 이해를 가정합니다.
:::

## 사전 조건

검증을 위해서는:

1. 프로젝트가 속한 팀에서 최소 **Viewer** [역할](../reference/glossary.md#rbac-역할)을 가진 BomLens Portal 계정. 서명 엔드포인트는 SBOM 내보내기와 동일한 접근 제어를 재사용하므로 외부인은 `404`를 봅니다.
2. 프로젝트에 **성공한(succeeded)** 스캔이 하나 이상 있고, 그 스캔을 실행한 배포에 서명이 설정되어 있어야 합니다([5절](#5-운영자-키-설정) 참고). 서명되지 않은 스캔에는 서명 산출물이 없습니다.
3. 검증을 수행하는 머신에 [cosign](https://docs.sigstore.dev/cosign/installation/) 설치([2절](#2-cosign-설치) 참고).

## 1. SBOM에 서명하는 이유

[SBOM](../reference/glossary.md#sca-핵심)은 릴리스 *안에 무엇이 들어 있는지*를 소비자에게 알려 줍니다. **서명**은 SBOM만으로는 답할 수 없는 두 가지를 추가로 답합니다.

- **무결성(integrity)** — 배포가 생성한 후 SBOM 바이트가 변경되었는가? 정확한 바이트에 대한 서명은 모든 변조를 탐지합니다.
- **출처(provenance)** — SBOM을 *어떻게*, 누가 생성했는가? [in-toto](https://in-toto.io/) / [SLSA](https://slsa.dev/) provenance attestation은 빌드 플랫폼 식별자와 버전을 기록합니다.

둘 다 목록 자체가 빠짐없이 정확하다는 뜻은 아닙니다. 스캔은 프로젝트 자신의 빌드를 실행해 의존성을 찾으므로, 내용은 배포가 서명한 시점에 그 빌드가 알린 것입니다.

이는 [행정명령 14028](https://www.cisa.gov/topics/cyber-threats-and-advisories/cybersecurity-best-practices/secure-by-design/sbom), 2021년 NTIA 최소 요소를 대체한 [2026 SBOM 최소 요소](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom)가 요구하는 공급망 보안 기대치입니다 — 소비자는 산출물이 도착한 경로를 신뢰하지 않고도 진위를 검증할 수 있어야 합니다.

### key-based vs keyless

cosign은 두 가지 신뢰 모델을 지원합니다. BomLens Portal은 둘 다 지원하며, 자체 호스팅과 온프레미스 배포에서는 **key-based가 기본값**입니다. 키를 설정하거나 keyless를 켜기 전에는 서명하지 않습니다.

| 모델 | 배포가 서명하는 방식 | 검증자에게 필요한 것 | 사용 시점 |
|---|---|---|---|
| **key-based**(기본) | cosign 키페어. 개인 키가 서명하고 공개 키를 배포 | `cosign.pub`(공개 키) | 자체 호스팅·온프레미스. OIDC 공급자도 인터넷 접속도 필요 없습니다 |
| **keyless**(옵트인) | OIDC 신원에 바인딩된 단기 [Fulcio](https://docs.sigstore.dev/certificate_authority/overview/) 인증서. 서명은 [Rekor](https://docs.sigstore.dev/logging/overview/)에 기록 | Fulcio **인증서** + 기대 **신원** + **OIDC 발급자** | OIDC 공급자와 Sigstore 인스턴스로의 아웃바운드 접근이 있는 CI 기반 배포 |

검증 명령은 두 모델이 다릅니다 — 둘 다 [4절](#4-검증)에서 다룹니다.

#### 공개 Rekor 로그 {#rekor}

Rekor는 `rekor.sigstore.dev`에 있는 공개 투명성 로그입니다. 기록에는 서명, 공개 키 또는 인증서, SBOM의 SHA-256 다이제스트가 들어가고 SBOM 자체는 들어가지 않습니다. 누구나 읽을 수 있고 **아무도 지울 수 없습니다**.

| 서명 방식 | 로그에 기록 | 워커가 로그에 접속하지 못하면 |
|---|---|---|
| 키(기본) | 하지 않음 | 서명됨 |
| 키, `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true` | 기록함 | 서명되지 않음 |
| keyless | 항상 기록함. 기록이 없으면 검증할 수 없기 때문입니다 | 서명되지 않음 |

로그는 서명을 만든 시각도 보여 줍니다. **기록이 없는 서명은 만든 시각을 증명하지 못합니다.** `VERIFY.md`의 생성 시각과 attestation의 날짜는 서명한 배포가 적은 값이고, 개인 키를 가진 사람은 어떤 날짜로든 서명할 수 있습니다. 검증자에게 시각 증명이 필요하고 지울 수 없는 공개 기록을 남겨도 될 때만 기록을 켜십시오.

0.31.0까지는 키로 만든 서명도 항상 로그에 기록했습니다. [업그레이드](../installation/upgrade.md#signing-public-log)를 참고하십시오.

:::info best-effort 서명
서명은 best-effort입니다. 워커에 cosign 바이너리가 없거나, 키가 설정되지 않았거나, cosign이 실패하면 스캔은 그래도 **성공**하지만 SBOM은 서명되지 않은 채로 남습니다. 워커 로그에 이유가 경고로 남고, 서명을 설정한 배포라면 스캔의 **개요**에 서명 실패로 표시됩니다. 서명되지 않은 스캔에는 서명 산출물이 없으므로 다운로드 엔드포인트는 `404`를 반환합니다 — [트러블슈팅](#트러블슈팅) 참고.
:::

## 2. cosign 설치

검증을 수행하는 머신에 cosign을 설치합니다. 아래 명령은 cosign v2.6과 v3.1에서 동작합니다. v3은 `--signature`가 곧 없어진다는 안내를 함께 출력합니다.

```bash
# macOS (Homebrew)
brew install cosign

# Linux (바이너리)
curl -sSfL -o cosign \
  "https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64"
chmod +x cosign && sudo mv cosign /usr/local/bin/

# 설치 확인
cosign version
```

다른 플랫폼은 [cosign 설치 가이드](https://docs.sigstore.dev/cosign/installation/)를 참고하십시오.

## 3. 서명 산출물 다운로드

서명 엔드포인트는 프로젝트에서 **서명 파일이 보관된 가장 최근 스캔**을 제공합니다. 고르는 규칙은 [SBOM 내보내기](../user-guide/sbom.md)와 같지만 서명 파일이 보관된 스캔 중에서만 고릅니다. 기본 브랜치의 성공한 스캔이 다른 브랜치보다 먼저이고, 그다음은 최신순입니다. 따라서 풀 리퀘스트 스캔이 기본 브랜치의 서명을 대신하지 않습니다.

기본 브랜치에 서명 파일이 보관된 스캔이 하나도 없으면 다른 브랜치나 풀 리퀘스트 스캔의 서명이 제공됩니다. 기본 브랜치의 서명으로 사용하기 전에 `X-Signed-Scan-Ref`를 확인하십시오.

내보내기와 프로젝트 화면에 나오는 스캔보다 이전 스캔일 수 있습니다. 컨테이너 스캔, 업로드한 SBOM, 서명에 실패한 스캔에는 서명이 없고, 서명했지만 파일을 보관하지 못한 스캔은 건너뛰기 때문입니다. 내려받을 때마다 응답 헤더 `X-Signed-Scan-Id`, `X-Signed-Scan-At`(생성 시각), `X-Signed-Scan-Ref`(브랜치나 ref, 퍼센트 인코딩, 없으면 생략)에 어느 스캔의 서명인지 나옵니다. **보고서** 탭의 **SBOM 다운로드**에도 내려받은 뒤에 같은 내용을 보여 주고, `VERIFY.md`에도 적혀 있습니다. 번들에는 항상 한 스캔의 파일만 들어 있습니다. 파일을 하나씩 받았다면 스캔 ID가 서로 같은지 확인하십시오.

:::caution 검증할 SBOM은 번들에 든 파일입니다
서명 대상은 스캔이 만든 SBOM 파일이고, 이 파일은 번들에만 들어 있습니다. [SBOM 내보내기](../user-guide/sbom.md#api에서-다운로드)는 `cyclonedx-json`을 포함한 모든 형식에서 스캔 결과로 새 문서를 만듭니다. 그래서 내보낸 파일로 `cosign verify-blob`을 실행하면 실패합니다.
:::

포털은 그 스캔 하나의 파일만 보관합니다. 기본 브랜치를 바꾸면, 새 브랜치에서 서명된 스캔이 성공할 때까지 가지고 있던 스캔을 계속 제공합니다. 다른 스캔의 파일과 삭제한 스캔이나 프로젝트의 파일은 6시간마다 도는 다음 정리 작업에서 지워집니다. 같은 브랜치의 새 스캔으로 대체된 서명 스캔은 `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS`(기본 7일)가 지나면 서명과 함께 삭제됩니다. 새 스캔에 서명이 없어도 마찬가지입니다. 이전 릴리스의 서명이 필요하면 번들을 릴리스와 함께 보관하십시오.

### 번들(권장)

**서명 번들**은 검증에 필요한 모든 것을 담은 단일 zip이므로 개별 파일보다 권장합니다. zip은 다음을 포함합니다.

| 파일 | 항상 포함? | 용도 |
|---|---|---|
| `sbom-<slug>.cdx.json` | 예 | 스캔이 만든 CycloneDX SBOM. 서명 대상 파일입니다 |
| `sbom-<slug>.cdx.json.sig` | 예 | SBOM에 대한 detached cosign 서명 |
| `cosign.pub` | key-based만 | 그 스캔을 서명한 키의 공개 키 |
| `sbom-<slug>.cdx.json.cert.pem` | keyless만 | Fulcio 서명 인증서(keyless 검증) |
| `sbom-<slug>.intoto.jsonl` | attestation 성공 시 | in-toto / SLSA provenance attestation |
| `sbom-<slug>.attest.cert.pem` | keyless + attestation | attestation용 Fulcio 인증서 |
| `VERIFY.md` | 예 | 번들 내용에 맞춘 검증 안내 |

`<slug>`는 프로젝트의 URL slug이며, zip 자체의 이름은 `sbom-signature-<slug>.zip`입니다.

번들의 SBOM에는 스캔이 패키지를 받은 사내 저장소의 주소가 들어 있을 수 있으므로([자세한 설명](../admin-guide/scan-engine.md#engine-registries)), 조직 밖으로 보내기 전에 확인하십시오.

API에서 내려받습니다(플레이스홀더 치환):

여기서는 API 키를 받지 않습니다. `POST /auth/login`이 돌려주는 액세스
토큰(유효 시간 30분)을 보냅니다.

```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/sbom/signature-bundle"
```

`-OJ`는 서버가 제공하는 이름(`sbom-signature-<slug>.zip`)으로 파일을 저장합니다. `<your-host>`는 배포 호스트로, `${PROJECT_ID}` / `${ACCESS_TOKEN}`은 실제 값으로 치환하십시오.

:::tip VERIFY.md를 먼저 읽으십시오
각 번들에는 *해당* 번들의 **정확한** 파일명을 사용하는 명령이 담긴 `VERIFY.md`가 들어 있습니다(key-based vs keyless, attestation 포함 여부 반영). 번들 내용과 이 문서가 어긋날 때는 `VERIFY.md`를 신뢰하십시오 — 실제로 받은 산출물로부터 생성됩니다.
:::

### 개별 산출물

파일 하나만 필요하면 각각 별도 엔드포인트로도 제공됩니다. 모두 동일한 Viewer 접근 권한을 요구하며, 번들과 같은 스캔의 산출물을 반환합니다(없으면 `404`).

| 엔드포인트 | 반환 | 비고 |
|---|---|---|
| `GET /v1/projects/{project_id}/sbom/signature` | `sbom-<slug>.cdx.json.sig` | detached 서명 |
| `GET /v1/projects/{project_id}/sbom/public-key` | `cosign.pub` | key-based 배포 전용. keyless면 `404` |
| `GET /v1/projects/{project_id}/sbom/certificate` | `sbom-<slug>.cdx.json.cert.pem` | keyless 배포 전용. key-based면 `404` |
| `GET /v1/projects/{project_id}/sbom/attestation` | `sbom-<slug>.intoto.jsonl` | SLSA provenance attestation |
| `GET /v1/projects/{project_id}/sbom/attestation-certificate` | `sbom-<slug>.attest.cert.pem` | keyless attestation 전용 |

서명된 SBOM만 내려받는 엔드포인트는 없습니다. 번들에서 꺼내 쓰십시오.

:::note 공개 자료만 제공
이 엔드포인트들은 **공개** 산출물만 제공합니다 — SBOM, 서명, Fulcio 인증서, attestation, cosign **공개** 키. 개인 서명 키와 그 비밀번호는 포털이 반환하거나 로깅하지 않습니다. 공개 키 엔드포인트는 키 파일의 `PUBLIC KEY`와 `CERTIFICATE` 블록만 제공하고, 파일 어디든 개인 키가 있으면 아무것도 제공하지 않습니다.
:::

## 4. 검증

번들의 압축을 풀고, 배포의 서명 모델에 맞는 명령을 실행합니다.

:::warning 따로 받은 공개 키를 쓰십시오
번들에 든 `cosign.pub`은 번들 안의 파일들이 서로 맞는다는 것만 보여 줍니다. 번들을 바꿔치기한 사람은 자기 키로 서명하고 그 키를 넣어 둘 수 있습니다. 누가 서명했는지 증명하려면 운영자에게서 다른 경로로 `cosign.pub`을 받아 보관하고, 아래 명령의 `--key`에 그 파일을 지정하십시오.
:::

```bash
unzip sbom-signature-<slug>.zip -d sbom-verify
cd sbom-verify
```

### key-based(기본)

```bash
cosign verify-blob \
  --key <따로 받은 키의 경로>/cosign.pub \
  --insecure-ignore-tlog=true \
  --signature sbom-<slug>.cdx.json.sig \
  sbom-<slug>.cdx.json
```

성공 시 다음이 출력됩니다.

```
Verified OK
```

이 명령은 인터넷에 접속하지 않아도 동작합니다.

#### `--insecure-ignore-tlog`를 빼도 되는 경우 {#verify-offline}

cosign은 기본적으로 [Rekor 로그](#rekor)의 기록을 요구합니다. 그런데 키로 만든 서명은 운영자가 기록을 켜지 않으면 로그에 없습니다. `--insecure-ignore-tlog=true`를 붙이면 cosign은 공개 키만으로 서명을 확인하고, 로그 확인을 건너뛰었다는 경고를 출력합니다. SBOM과 키를 확인하는 방식은 같습니다.

서명이 로그에 있는지는 번들의 `VERIFY.md`에 나옵니다. [기본값을 바꾼](../installation/upgrade.md#signing-public-log) 업그레이드 전에 서명한 스캔은 모두 로그에 있습니다. 로그에 있는 서명이면 이 문서의 key-based 명령에서 이 옵션을 빼도 됩니다. 그러면 cosign이 로그의 기록까지 조회하며, 이때는 인터넷 접속이 필요합니다. 이런 서명은 옵션을 붙여도 검증됩니다.

### keyless(Fulcio)

keyless 검증은 서명자의 **신원**과 **OIDC 발급자**를 추가로 고정합니다 — 운영자가 공개한 값(예: CI 워크플로 신원과 발급자 URL)으로 치환하십시오.

```bash
cosign verify-blob \
  --certificate sbom-<slug>.cdx.json.cert.pem \
  --certificate-identity <expected-identity> \
  --certificate-oidc-issuer <expected-issuer> \
  --signature sbom-<slug>.cdx.json.sig \
  sbom-<slug>.cdx.json
```

성공 시 `Verified OK`를 출력합니다. SBOM이 바뀌었거나, 키나 인증서가 틀리거나, 신원이 일치하지 않으면 0이 아닌 코드로 종료하며 오류에 다음 문구가 나옵니다.

```
invalid signature when validating ASN.1 encoded signature
```

`Verified OK`는 SBOM이 바뀌지 않았고, 명령에 지정한 키나 신원으로 서명되었다는 뜻입니다.

### provenance attestation 확인

번들에 `sbom-<slug>.intoto.jsonl`이 있으면 페이로드를 디코딩하여 SBOM이 어떻게 생성되었는지 읽습니다 — in-toto Statement는 빌드 플랫폼 `builder.id` / `builder.version`과 SBOM 생성 컨텍스트를 담습니다.

```bash
jq -r '.payload' sbom-<slug>.intoto.jsonl | base64 -d | jq .
```

attestation을 (디코딩만이 아니라) 암호학적으로 검증하려면:

```bash
# key-based
cosign verify-blob-attestation \
  --key <따로 받은 키의 경로>/cosign.pub \
  --insecure-ignore-tlog=true \
  --type slsaprovenance1 \
  --signature sbom-<slug>.intoto.jsonl \
  sbom-<slug>.cdx.json

# keyless
cosign verify-blob-attestation \
  --certificate sbom-<slug>.attest.cert.pem \
  --certificate-identity <expected-identity> \
  --certificate-oidc-issuer <expected-issuer> \
  --type slsaprovenance1 \
  --signature sbom-<slug>.intoto.jsonl \
  sbom-<slug>.cdx.json
```

### 검증 확인

- `cosign verify-blob`이 `Verified OK`를 출력하고 `0`으로 종료합니다.
- `jq`가 attestation 페이로드를 디코딩하고 `predicate.runDetails.builder.id`가 운영자가 설정한 빌더(`SLSA_BUILDER_ID`)와 일치합니다.
- 번들에 든 SBOM의 다이제스트가 attestation의 subject 다이제스트와 같습니다.

  ```bash
  sha256sum sbom-<slug>.cdx.json
  jq -r '.payload' sbom-<slug>.intoto.jsonl | base64 -d | jq -r '.subject[0].digest.sha256'
  ```

## 5. 운영자 키 설정

이 절은 포털을 배포하는 사람을 위한 것입니다. 한 가지 모델을 선택하십시오.

:::warning 서명을 켜기 전에 읽으십시오
keyless로 서명하거나, 키로 서명하면서 `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true`를 설정하면 **공개** [Rekor 로그](#rekor)에 기록됩니다.

- 서명하는 소스 스캔마다 기록됩니다. SBOM 서명이 한 번, attestation이 한 번입니다.
- 기록은 누구나 읽을 수 있습니다. 서명, 공개 키 또는 인증서, SBOM의 SHA-256 다이제스트가 들어가고 SBOM 자체는 보내지 않습니다.
- **기록은 지울 수 없습니다.** 나중에 기록이나 서명을 꺼도 남습니다.

키로 서명하고 나머지를 기본값으로 두면 아무것도 보내지 않습니다. 서명 자체는 `COSIGN_KEY_PATH`나 `COSIGN_KEYLESS=true`를 설정하기 전에는 꺼져 있습니다.
:::

### key-based(기본)

1. 번들된 헬퍼로 cosign 키페어를 생성합니다. `cosign.key`(암호화된 개인 키)와 `cosign.pub`(공개 키)를 쓰고 `.env` 배선을 출력합니다.

   ```bash
   bash scripts/cosign-keygen.sh --out ./secrets/cosign
   ```

   cosign은 개인 키를 저장 시 암호화할 비밀번호를 묻습니다(또는 export된 `COSIGN_PASSWORD`를 읽습니다). 헬퍼는 호스트에서 실행하며 PATH에 cosign이 있어야 합니다([cosign 설치](#2-cosign-설치) 참고). 워커 컨테이너 안에서는 실행할 수 없습니다. 스크립트가 이미지에 들어 있지 않고, `/cosign`은 읽기 전용으로 마운트됩니다.

   cosign은 `cosign.key`를 소유자만 읽을 수 있게 만들고, 워커는 uid 1000으로 실행됩니다. 다른 계정으로 헬퍼를 실행했다면 파일의 소유자를 그 uid로 바꿉니다.

   ```bash
   sudo chown 1000:1000 ./secrets/cosign/cosign.key
   ```

   소유자를 자기 계정으로 유지하려면 그룹을 씁니다. `sudo chgrp 1000 ./secrets/cosign/cosign.key && chmod 640 ./secrets/cosign/cosign.key`. 모든 사용자가 읽을 수 있게 만들지는 마세요. 이 번호는 호스트의 번호이기도 하므로, 호스트에서 uid가 1000이거나 그룹 1000에 속한 다른 계정도 키를 읽을 수 있습니다. `getent passwd 1000`과 `getent group 1000`으로 확인하세요. 워커가 키를 읽지 못하면 스캔은 서명되지 않은 채 끝나고, 워커 로그에 `permission denied`가 남습니다.

2. 개인 키 비밀번호를 앱의 Fernet 키로 암호화하여 `.env`에 평문이 아닌 ciphertext로 둘 수 있게 합니다. 서명 시 앱이 복호화하는 것과 동일한 키를 쓰도록 워커 **안에서** 실행하십시오.

   ```bash
   docker-compose run --rm worker-scan \
     python -c "import sys;from core.crypto import encrypt_secret;print(encrypt_secret(sys.argv[1]))" 'YOUR_KEY_PASSWORD'
   ```

   비밀번호 없는 키도 허용됩니다 — `COSIGN_KEY_PASSWORD_ENCRYPTED`를 비워 두십시오.

3. 키를 `.env`에 배선합니다(워커는 `COSIGN_KEYS_HOST_PATH`를 `/cosign`에 read-only로 마운트합니다).

   ```bash
   COSIGN_KEYLESS=false
   COSIGN_KEY_PATH=/cosign/cosign.key
   COSIGN_KEY_PASSWORD_ENCRYPTED=<2단계의 ciphertext 붙여넣기>
   COSIGN_KEYS_HOST_PATH=./secrets/cosign
   ```

   서명을 공개 Rekor 로그에도 기록하려면 `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true`를 추가합니다. 참이나 거짓으로 읽을 수 없는 값을 넣으면 스캔에 서명하지 않습니다.

4. **`cosign.pub`을 검증자에게 배포하십시오** — 릴리스 옆에 게시하거나 신뢰할 수 있는 경로로 전달합니다. 번들이나 [공개 키 엔드포인트](#개별-산출물)에 있는 사본으로 대신하지 마십시오. 검증할 파일과 같은 경로로 오는 키이기 때문입니다.

:::warning 개인 키를 보호하십시오
`cosign.key`는 배포의 서명 권한입니다. 버전 관리에서 제외하고(번들된 `.gitignore`가 `secrets/`를 제외), 워커에 **read-only**로 마운트하며, 안전하게 백업하십시오. 포털은 서명할 때 키 경로와 비밀번호를 cosign에 넘길 뿐, 둘 다 반환하거나 로깅하지 않습니다. 운영 도구도 그래야 합니다.
:::

### keyless(옵트인)

keyless 서명은 키페어가 **필요 없습니다**. cosign이 자체 OIDC 신원(앰비언트 CI 토큰 또는 설정된 공급자)을 구동하고 서명을 Rekor에 기록합니다. 다음을 설정합니다.

```bash
COSIGN_KEYLESS=true
```

서명에는 공개 Fulcio와 Rekor를 씁니다. cosign이 `SIGSTORE_FULCIO_URL`과 `SIGSTORE_REKOR_URL`을 무시하므로 지금은 사설 Sigstore 인스턴스를 쓸 수 없습니다. 검증자가 `cosign verify-blob`에 `--certificate-identity` / `--certificate-oidc-issuer`를 전달할 수 있도록 **기대 신원**과 **OIDC 발급자**를 검증자에게 공개하십시오.

### provenance 빌더 신원

attestation은 provenance에 빌더 신원을 새깁니다. 검증자가 provenance를 알려진 빌더에 고정할 수 있도록 다음을 설정하십시오.

| 키 | 기본값 | 용도 |
|---|---|---|
| `SLSA_BUILDER_ID` | 벤더 중립 URI | provenance `builder.id`에서 이 빌드 플랫폼을 명명하는 URI |
| `TRUSTEDOSS_VERSION` | 번들된 포털 버전 | `builder.version`과 SBOM 생성 컨텍스트에 새겨짐 |

전체 키 목록과 런타임 의미는 [환경 변수 → cosign signing](../reference/env-variables.md)을 참고하십시오.

#### 0.27.0 이전의 빌더와 빌드 유형 {#builder-before-0-27}

0.27.0부터 기본 `builder.id`는 `https://github.com/bomlens/bomlens-portal/worker`이고 `buildType`은 `https://github.com/bomlens/bomlens-portal/buildtypes/source-scan@v1`입니다. 그전에 서명된 SBOM은 서명 당시의 값인 `https://github.com/trustedoss/trusca/worker`와 `https://github.com/trustedoss/trusca/buildtypes/source-scan@v1`을 그대로 담고 있습니다. `.env`에 `SLSA_BUILDER_ID`를 이미 적어 둔 설치는 업그레이드 뒤에도 그 값을 씁니다. 업그레이드 스크립트는 없는 키만 추가하기 때문입니다. 두 종류의 SBOM이 함께 쓰이는 동안에는 두 쌍을 모두 허용합니다.

```bash
jq -r '.payload' sbom-<slug>.intoto.jsonl | base64 -d | jq -e '
  .predicate as $p
  | ($p.runDetails.builder.id | IN(
      "https://github.com/bomlens/bomlens-portal/worker",
      "https://github.com/trustedoss/trusca/worker"))
  and ($p.buildDefinition.buildType | IN(
      "https://github.com/bomlens/bomlens-portal/buildtypes/source-scan@v1",
      "https://github.com/trustedoss/trusca/buildtypes/source-scan@v1"))'
```

`jq -e`는 두 값 중 하나라도 목록에 없으면 0이 아닌 코드로 끝납니다. 아직 의존하는 SBOM이 모두 0.27.0 이후에 서명된 것이 되면 정책에서 이전 값을 지웁니다.

## 트러블슈팅

### 서명 엔드포인트에서 `404` — 스캔이 서명되지 않음

서명 엔드포인트는 프로젝트에 서명 파일이 보관된 스캔이 없거나, 그 스캔에 해당 종류의 파일이 없을 때 `404`를 반환합니다. 흔한 원인:

- **서명이 설정되지 않음** — 배포가 cosign 키 없이(`COSIGN_KEY_PATH` 미설정), `COSIGN_KEYLESS=false`로 실행됨. 키를 설정하고([5절](#5-운영자-키-설정)) 스캔을 다시 실행하십시오.
- **워커에 cosign 바이너리 없음** — 워커 이미지만 cosign을 포함합니다. 커스텀 워커가 제거했을 수 있습니다. 워커 로그에서 `cosign_not_found` / 서명 경고를 확인하십시오.
- **소스 스캔이 없음**: 컨테이너 스캔과 업로드한 SBOM은 서명하지 않습니다.
- **워커가 Rekor 로그에 접속하지 못함**: keyless이거나 `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true`일 때 해당합니다. cosign이 실패하고 스캔은 서명되지 않은 채로 남습니다. [공개 Rekor 로그](#rekor)를 참고하십시오.
- **`COSIGN_KEY_REKOR_UPLOAD_ENABLED`를 참이나 거짓으로 읽을 수 없음**: 워커가 로그에 `rekor_upload_setting_invalid`를 남기고 서명하지 않습니다.
- **보관된 서명 파일이 없음**: `detail`에 그렇게 나옵니다. 스캔을 새로 실행하십시오. 스캔이 끝나면 서명 파일을 지우던 0.30.2 이하에서 실행한 스캔이거나, 파일이 속한 스캔을 삭제했거나, 작업 공간 없이 백업을 복원한 경우입니다.
- **파일을 보관하지 못함**: 이전 스캔의 파일도 없을 때 나오며 `detail`은 위와 같습니다. 파일을 합친 크기가 `SBOM_DOWNLOAD_MAX_BYTES`(기본 64 MiB)를 넘었거나 복사에 실패한 경우입니다. 워커 로그의 `signing_files_preserve_failed`에 이유가 나오고, 스캔의 **개요**에 SBOM 서명 실패로 표시됩니다.
- **아직 성공 스캔 없음** — 스캔을 실행하고 `Completed`에 도달할 때까지 기다리십시오.

`503`은 서버가 보관된 파일을 읽지 못한다는 뜻입니다. 이유는 서버 로그의 `sbom_signature_storage_unreadable`에 나옵니다.

`404` 본문은 RFC 7807 `application/problem+json` 봉투이며 `detail`이 조치 가능한 이유를 명시합니다.

### `/public-key`는 `404`인데 `/certificate`는 동작(또는 그 반대)

이는 정상이며 배포가 사용하는 모델을 알려 줍니다.

- **key-based**이면 `/sbom/public-key`가 `cosign.pub`을 반환하고 `/sbom/certificate`는 `404`입니다. `--key cosign.pub`으로 검증하십시오.
- **keyless**이면 `/sbom/certificate`가 Fulcio 인증서를 반환하고 `/sbom/public-key`는 `404`입니다. `--certificate …`로 검증하십시오.

번들은 올바른 파일을 자동으로 선택하므로 번들을 선호할 또 하나의 이유입니다.

### `cosign verify-blob`이 "invalid signature"로 실패

SBOM 바이트가 서명과 맞지 않습니다. SBOM과 서명은 **같은** 번들에 든 것을 쓰십시오. 내보내기 엔드포인트나 화면의 **SBOM 다운로드** 버튼으로 받은 SBOM은 다른 문서라서 서명과 맞지 않습니다. 파일을 다시 포맷하거나 저장하지 않았는지도 확인하십시오. 조금이라도 고치면 서명이 맞지 않습니다. keyless에서는 `--certificate-identity` / `--certificate-oidc-issuer`가 운영자가 공개한 값과 일치하는지도 확인하십시오.

### `cosign verify-blob`이 투명성 로그 때문에 실패

오류에 Rekor, transparency log, TUF 저장소가 나옵니다. 서명이 로그에 없거나, 검증하는 머신이 로그에 접속하지 못하는 경우입니다. 기록이 없는 서명의 `VERIFY.md`에 나오는 대로 `--insecure-ignore-tlog=true`를 붙이십시오. [`--insecure-ignore-tlog`를 빼도 되는 경우](#verify-offline)를 참고하십시오.

### 다운로드에서 `413`

산출물 또는 번들이 배포에 설정된 다운로드 크기 한도를 초과했습니다. 이는 서버 측 가드이며 클라이언트가 고칠 수 있는 오류가 아닙니다 — 운영자에게 문의하십시오.

## 참고

- [SBOM](../user-guide/sbom.md): 내보내기 형식. 내보낸 파일에는 서명이 없습니다
- [용어집](../reference/glossary.md) — SBOM, SCA, VEX, RBAC 역할 정의
- [환경 변수](../reference/env-variables.md) — `COSIGN_*` 및 `SLSA_*` 키
- [API 레퍼런스 (Redoc)](pathname:///reference/api) — 생성된 엔드포인트 계약
- [이슈 보고](https://github.com/bomlens/bomlens-portal/issues/new/choose): 검증이 예기치 않게 실패할 때
