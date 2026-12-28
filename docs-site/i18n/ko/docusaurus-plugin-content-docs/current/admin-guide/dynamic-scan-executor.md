---
id: dynamic-scan-executor
title: 동적 스캔 실행기
description: 옵트인 local_docker 실행기가 호스트 Docker 소켓으로 환경별 빌드 사이드카를 띄우는 방식과, 신뢰할 수 없는 빌드를 격리하는 보안 기본값, 온프레미스에서 안전하게 설정하는 법.
sidebar_label: 동적 스캔 실행기
---

# 동적 스캔 실행기

manifest만 읽어서는 분석할 수 없는 프로젝트가 있습니다. 예를 들어 Android 앱은 cdxgen이 해석된 의존성 그래프를 보려면 먼저 Gradle 빌드를 실행해야 합니다. **동적 스캔 실행기**는 SBOM 생성 단계(build-prep + cdxgen)를 알맞은 toolchain을 이미 갖춘 *환경별* 컨테이너 안에서 실행합니다. 빌드는 임의 코드 실행이므로, 이 문서는 대부분 격리에 관한 내용입니다.

:::note 대상 독자
모든 운영자는 [스캔 엔진](./scan-engine.md) 쪽을 읽으세요. compose와 Helm 설치의 기본 엔진을 설명합니다. 이 쪽(`local_docker`)은 그 실행기가 왜 거부되는지 알고 끄는 방법을 확인하려는 `super_admin`을 위한 것이며, 더 이상 따라 할 절차가 아닙니다. 스캔 단위 라이프사이클은 [스캔](../user-guide/scans.md)을 참고하십시오.
:::

:::danger `local_docker`로는 더 이상 스캔하지 않습니다
Docker API에 접근할 수 있는 워커는 이제 BomLens 엔진 작업 외에는 모두 거부하므로, 스캔 워커에서 `SCAN_EXECUTOR=local_docker`를 쓸 수 없습니다. 아래 [1단계](#give-the-worker-docker-access)를 참고하십시오. 이 문서의 나머지는 참고용으로 실행기를 설명합니다.
:::

## 두 가지 실행기 {#two-executors}

| 실행기 | 빌드를 실행하는 주체 | 사용 시점 |
|---|---|---|
| `inprocess`(기본) | 스캔 워커가 소스를 **`worker-build`**에 보내고 CycloneDX SBOM을 돌려받습니다. `worker-build`는 같은 이미지로 띄우지만 포털 설정이 하나도 없는 컨테이너입니다. [빌드 작업자](./scan-engine.md#build-worker)를 참고하십시오. | 워커 이미지 안에서 빌드되는 모든 경우(npm, Maven, 워커 toolchain의 pip). |
| `local_docker` | 워커가 호스트 Docker 소켓으로 환경별 **사이드카** 컨테이너(현재 Android SDK 이미지 `sbom-scanner-android-sdk<API>`)를 띄워 그 안에서 build-prep + cdxgen을 실행하고, 생성된 CycloneDX SBOM을 수집합니다. | 워커 이미지에 없는 toolchain이 프로젝트에 필요한 온프레미스 환경. |

`local_docker`를 켜도 라우팅된 이미지가 없는 환경의 빌드는 `worker-build`에서 실행합니다. 워커에 Docker CLI, Docker Engine 26 이상, `SCAN_WORKSPACE_VOLUME`, `SCAN_SIDECAR_NETWORK` 가운데 하나라도 없을 때도 같습니다. 무엇이 없는지는 워커 로그에 남습니다.

### 사이드카로 라우팅하는 환경 {#which-environments-are-routed}

기본값은 `SCAN_LOCAL_DOCKER_ENVS=android`로, **Android만** 사이드카로 라우팅합니다. 의도한 설정입니다. 같은 프로젝트를 all-in-one 워커와 전용 cdxgen 언어 이미지로 각각 측정해 보니 `node`, `go`, `rust`, `ruby`, `java`, `python`, `php`, `dotnet`은 컴포넌트 수가 **동일**했습니다. 워커가 이미 해당 toolchain을 갖추고 있고, cdxgen이 전이 의존성 그래프를 같은 방식으로 해석하기 때문입니다. 진짜 공백은 Android 하나뿐입니다 — 워커에 Android SDK가 없어 Gradle 플러그인이 의존성 그래프를 해석하지 못해 컴포넌트가 **0개**가 나오는 반면, SDK 사이드카는 전체 그래프를 만들어 냅니다.

따라서 다른 언어를 사이드카로 라우팅해도 온프레미스 환경에서 검출이 좋아지지 않습니다. 그래도 언어별 빌드를 전용 이미지의 컨테이너에서 실행하고 싶다면 대상을 넓히십시오.

<!-- docs-uat: id=dynamic-scan-executor-routed-envs kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
SCAN_LOCAL_DOCKER_ENVS=android,node,go,rust,ruby,java,python,php,dotnet
```

또는 환경을 하나씩 나열하는 대신 `all` 예약값으로 전부 라우팅할 수 있습니다.

<!-- docs-uat: id=dynamic-scan-executor-routed-envs-all kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
SCAN_LOCAL_DOCKER_ENVS=all
```

`all`은 목록에서 빠뜨리기 쉬운 `cpp`, `mixed`, `unknown`도 포함하며, 이 셋은 올인원 이미지를 씁니다. 라우팅하지 않은 환경은 `worker-build`에서 빌드합니다.

라우팅한 언어는 처음 사용할 때 cdxgen 이미지를 받습니다(언어마다 수 GB). 언어 이미지는 `CDXGEN_IMAGE_TAG`(`v12`) 태그로 고정돼 있어 미고정 이미지 예외 없이 그대로 통과합니다. Android의 `:latest`만 `SCAN_ANDROID_IMAGE_TAG` 고정이 필요합니다.

:::warning 온프레미스·단일 테넌트 전용
`local_docker`는 워커에 호스트 Docker 소켓 접근을 부여하는데, 이는 **호스트를 root 등가로 제어**하는 권한입니다. 스캔하는 저장소는 신뢰할 수 없는 입력입니다 — 악의적인 `build.gradle`이나 Gradle 플러그인이 빌드의 일부로 실행됩니다. 멀티 테넌트나 인터넷에 노출된 배포에서는 절대 켜지 마십시오. 멀티 테넌트 SaaS 경로는 별도의 샌드박스 모델입니다([한계](#limitations) 참고).
:::

## 빌드를 격리하는 요소 {#what-contains-the-build}

다음 기본값은 실행기가 코드에서 적용하므로, 설정하지 않아도 적용됩니다. 사이드카가 신뢰할 수 없는 빌드 코드를 실행하기 때문에 존재합니다.

- **볼륨 범위.** 사이드카는 `SCAN_WORKSPACE_VOLUME`의 폴더 하나만 마운트합니다. 그 스캔의 소스를 버전 관리 폴더 없이 복사해 둔 폴더입니다. 다른 스캔이나 다른 볼륨은 보이지 않습니다. 전략은 `named`이며 여기서는 다른 전략을 지원하지 않습니다.
- **capability.** 사이드카는 `--cap-drop=ALL`로 실행하고 최소 집합(`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`)만 다시 추가하며, 빌드가 권한을 상승시킬 수 없도록 `--security-opt no-new-privileges`를 함께 적용합니다.
- **리소스 한도.** `--memory 4g`, `--cpus 2`, `--pids-limit 4096`이 기본으로 켜져 있습니다. 신뢰할 수 없는 빌드가 호스트를 OOM에 빠뜨리거나 fork bomb으로 공격할 수 없습니다.
- **네트워크.** 사이드카는 `SCAN_SIDECAR_NETWORK`에만 연결됩니다. 이 설정이 없으면 사이드카를 시작하지 않고 `worker-build`에서 빌드합니다. 포털 컨테이너가 쓰는 네트워크(`trustedoss`, `trustedoss-docker-api`, `trustedoss-scan-build`, 워커 자신이 연결된 네트워크)나 `bridge`, `host`, `none`을 적었을 때도 같습니다.
- **결과.** 워커는 SBOM과 정해 둔 잠금 파일만 크기 제한 안에서 가져오며, 링크와 특수 파일은 무시합니다.
- **환경변수.** 사이드카는 `HOME`, `FETCH_LICENSE`, `CDXGEN_DEBUG_MODE`만 받습니다. 워커 시크릿은 전달되지 않습니다.
- **이미지 버전 고정.** `:latest` 태그는 거부됩니다. `docker-compose.yml`은 `SCAN_ANDROID_IMAGE_TAG` 기본값이 `latest`이므로 직접 설정해야 합니다. semver나 `sha256:<digest>`로 고정하십시오. 로컬 개발에서만 `SCAN_ALLOW_UNPINNED_IMAGE=1`이 이 거부를 해제합니다.
- **시크릿 마스킹.** 사이드카 stderr에 나타나는 PEM private key 블록은 해당 줄이 스캔 로그에 도달하기 전에 마스킹됩니다.

## 켜는 법(옵트인) {#turn-it-on}

워커 이미지에는 Docker CLI가 이미 포함되어 있으므로, 결정할 것은 워커가 Docker에 도달하는 방식과 사이드카 네트워크를 격리하는 방식뿐입니다.

### 1. 워커에 Docker 접근 부여 {#give-the-worker-docker-access}

스캔을 실행하는 워커에서는 이 단계를 더 이상 적용할 수 없습니다. `local_docker` 사이드카를 실행하는 워커에는 Docker API가 필요한데, 같은 워커가 다른 모든 스캔의 소스와 기본 큐 작업도 처리합니다. Docker API만 있으면 권한 있는 컨테이너를 만들어 호스트를 장악할 수 있으므로, BomLens Portal은 이 워커에서 이를 거부합니다.

- `DOCKER_HOST`가 설정되어 있거나, `/var/run/docker.sock` 또는 `/run/docker.sock`에 Docker 소켓이 마운트되어 있거나, `docker-socket-proxy` 이름이 해석되는 워커는 BomLens 엔진 작업만 실행합니다. 소스 스캔 작업을 포함한 다른 모든 작업은 그 이유와 함께 실패합니다.
- 이런 워커에서는 빌드 준비, cdxgen, govulncheck가 시작하지 않습니다.

따라서 `local_docker`를 위해 스캔 워커에 소켓을 마운트했거나 `DOCKER_HOST`를 설정한 배포는 그 접근을 제거할 때까지 스캔이 멈춥니다. `docker-compose.dev.yml`도 더 이상 소켓을 마운트하지 않습니다. 빌드를 별도 컨테이너에서 격리해 실행하려면 Docker API를 전용 워커에만 두는 BomLens 엔진을 쓰십시오([스캔 엔진](./scan-engine.md)). `local_docker`는 어떤 배포에도 권장하지 않으며 이후 제거됩니다.

### 2. 사이드카 egress 격리 {#isolate-sidecar-egress}

Gradle 빌드는 패키지 레지스트리(Google Maven, Maven Central)에 도달해야 하므로 사이드카는 인터넷 egress를 유지합니다. 다만 `postgres`, `redis`, 백엔드에는 도달할 수 없어야 합니다. `SCAN_SIDECAR_NETWORK`를 전용 `scan-egress` 네트워크로 설정해 사이드카를 앱 서비스와 **분리된** 네트워크에 두십시오. compose는 이 네트워크를 외부 네트워크로 취급합니다. `install.sh`와 `upgrade.sh`가 만들며, 직접 만들 수도 있습니다([스캔 엔진](./scan-engine.md) 참고).

<!-- docs-uat: id=dynamic-scan-executor-network kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# 포털의 .env — <project>는 compose 프로젝트 prefix
SCAN_SIDECAR_NETWORK=trustedoss-scan-egress   # 워커를 시작하기 전에 있어야 함
```

`SCAN_SIDECAR_NETWORK`는 필수입니다. 설정하지 않으면 `worker-build`에서 빌드합니다. 프로덕션에서는 방화벽이나 egress 프록시로 필요한 레지스트리(Google, Maven)로만 egress를 더 제한하십시오.

### 3. 워크스페이스 볼륨과 이미지 버전 고정 {#pin-the-workspace-volume-and-image}

`SCAN_WORKSPACE_VOLUME`을 compose-prefixed 볼륨명으로 설정하고, 사이드카 이미지를 고정 버전으로 지정하십시오.

<!-- docs-uat: id=dynamic-scan-executor-pins kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# 포털의 .env
SCAN_EXECUTOR=local_docker
SCAN_WORKSPACE_VOLUME=<project>_workspace   # `workspace` 볼륨의 compose 접두사 이름
SCAN_ANDROID_IMAGE_TAG=<semver>                   # 직접 고른 버전이나 sha256:<digest>. compose 기본값 latest는 거부됩니다
```

`.env`를 고친 뒤 `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`를 차례로 실행해 컨테이너를 다시 만듭니다([`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes) 참고). 실행기 키는 런타임에 `os.getenv`로 읽힙니다.

## 동작 확인 {#verify-it-worked}

<!-- docs-uat: id=dynamic-scan-executor-verify-routing kind=manual tier=manual -->
1. Android 프로젝트에 소스 스캔을 트리거합니다. 워커 로그에 실행기가 `worker-build`가 아니라 사이드카로 라우팅되는 것이 보입니다(SBOM 단계 시작 시 해석된 이미지 태그와 `local_docker` 전략이 로그에 남습니다).
<!-- docs-uat: id=dynamic-scan-executor-verify-sidecar kind=manual tier=manual -->
2. 스캔이 실행되는 동안 `docker ps --filter label=bomlens_portal.role=scan-sidecar`가 사이드카를 정확히 하나 표시합니다. `docker inspect <id>`로 들여다보면 `CapDrop: [ALL]`, 유일한 마운트인 named 워크스페이스 볼륨의 폴더 하나, `scan-egress` 네트워크가 확인됩니다.
<!-- docs-uat: id=dynamic-scan-executor-verify-sbom kind=manual tier=manual -->
3. 스캔이 비어 있지 않은 컴포넌트 수와 함께 `succeeded`에 도달하고, 완료 후 사이드카가 `docker ps`에서 사라집니다.

## 한계 {#limitations}

:::warning hard kill 후 고아 사이드카
정상 종료 시 실행기는 자신의 사이드카를 제거합니다. 워커가 hard `SIGKILL`로 종료되면 사이드카가 고아로 남을 수 있습니다. 고아는 `bomlens_portal.role=scan-sidecar` 라벨(0.27.0 이전에 시작된 사이드카는 `trusca.role=scan-sidecar`)로 식별해 수동으로 제거하십시오. 자동 reaper는 후속 증분입니다.
:::

- <strong>멀티 테넌트 SaaS는 범위 밖입니다.</strong>이 모델은 단일 테넌트가 통제하는 호스트 경계를 신뢰합니다. SaaS 경로는 대신 스캔마다 gVisor 샌드박스를 적용한 Kubernetes Job을 사용합니다 — 이 실행기가 아니라 별도의 후속 증분입니다.
- **현재 라우팅되는 환경은 Android뿐입니다.** 그 외 환경은 모두 `inprocess`로 실행되며, `local_docker`는 환경을 점진적으로 추가합니다.

## 옮긴 절 {#moved-sections}

이 쪽의 절 가운데 일부를 다른 쪽으로 옮겼습니다. 이 쪽의 옛 앵커로 연결된 링크는 여기로 옵니다. 새 위치는 다음과 같습니다.

- [스캔 엔진](./scan-engine.md)<span id="scan-engine"></span><span id="스캔-엔진"></span><span id="engine-how-it-runs"></span><span id="bomlens-스캔이-실행되는-순서"></span><span id="how-a-bomlens-scan-runs"></span><span id="engine-container-scans"></span><span id="엔진으로-실행하는-컨테이너-이미지-스캔"></span><span id="container-image-scans-on-the-engine"></span><span id="engine-trivy-db-age"></span><span id="trivy-데이터베이스의-나이"></span><span id="trivy-database-age"></span><span id="engine-containers"></span><span id="엔진-컨테이너에-적용되는-제한"></span><span id="what-each-engine-container-gets"></span><span id="engine-workers"></span><span id="워커별-실행-범위"></span><span id="which-worker-runs-what"></span><span id="engine-turn-on"></span><span id="compose의-엔진"></span><span id="the-engine-under-compose"></span><span id="engine-helm"></span><span id="helm의-엔진기본"></span><span id="the-engine-on-helm-default"></span><span id="엔진-워커-권한의-한계"></span><span id="limits-of-the-engine-workers-permissions"></span><span id="기존-방식-엔진-유지"></span><span id="keep-the-in-process-engine"></span><span id="업그레이드와-롤백"></span><span id="upgrade-and-rollback"></span><span id="engine-image-licences"></span><span id="엔진-이미지의-라이선스"></span><span id="licences-of-the-engine-images"></span><span id="engine-turn-off"></span><span id="엔진-끄기"></span><span id="turn-the-engine-off"></span><span id="engine-verify"></span><span id="실행-확인"></span><span id="check-that-it-ran"></span><span id="engine-not-yet"></span><span id="이번-미리-보기에-없는-것"></span><span id="not-in-this-preview"></span>

## 환경변수 레퍼런스 {#environment-variable-reference}

다음은 `.env.example`의 **Dynamic scan executor** 섹션을 반영합니다. 모두 런타임에 `os.getenv`로 읽힙니다. `.env`를 편집한 뒤 `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`를 차례로 실행해 컨테이너를 다시 만듭니다([`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes) 참고). 정식 레퍼런스는 [환경변수 → 스캔 파이프라인](../reference/env-variables.md#scan-pipeline)을 참고하십시오.

BomLens 엔진의 설정(`SCAN_ENGINE`, `SCAN_CONTAINER_ENGINE`, `SCAN_BOMLENS_*`, `SCAN_TRIVY_CACHE_VOLUME`)은 [스캔 엔진](./scan-engine.md#engine-environment)에 있습니다.

| 키 | 기본값 | 설명 |
|---|---|---|
| `SCAN_EXECUTOR` | `inprocess` | `inprocess`는 빌드 도구를 `worker-build`에서 실행하고, `local_docker`는 Docker 소켓으로 환경별 사이드카를 띄웁니다(온프레미스 전용). |
| `SCAN_LOCAL_DOCKER_ENVS` | `android` | 사이드카로 라우팅할 환경(쉼표 구분). 검출 공백은 `android`뿐이며, 언어별 격리가 필요하면 넓힙니다(위 참고). |
| `SCAN_DOCKER_VOLUME_STRATEGY` | `named` | `named`는 워크스페이스 볼륨에서 그 스캔의 폴더만 사이드카에 마운트합니다. `bind`는 Docker 호스트에서 직접 실행되는 워커용으로, BomLens 엔진만 읽습니다. |
| `SCAN_WORKSPACE_VOLUME` | — | `named`에 필요: compose-prefixed 워크스페이스 볼륨명(예: `<project>_workspace`). 설정하지 않으면 `worker-build`에서 빌드합니다. |
| `SCAN_WORKSPACE_MOUNT` | `/tmp/trustedoss` | 사이드카 내부의 워크스페이스 볼륨 마운트 지점(프로덕션: `/workspace`). |
| `SCAN_SIDECAR_PIDS_LIMIT` | `4096` | 사이드카의 프로세스 한도(fork bomb 방지). |
| `SCAN_SIDECAR_MEMORY` | `4g` | 사이드카의 메모리 상한(호스트 OOM 방지). |
| `SCAN_SIDECAR_CPUS` | `2` | 사이드카의 CPU 한도. |
| `SCAN_SIDECAR_CAP_DROP` | `ALL` | 최소 집합을 다시 추가하기 전에 제거하는 Linux capability. |
| `SCAN_SIDECAR_CAP_ADD` | `CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETUID` | build-prep을 위해 다시 추가하는 최소 capability. |
| `SCAN_SIDECAR_NETWORK` | — | 사이드카용 격리 egress 네트워크(권장: `trustedoss-scan-egress`). 설정하지 않거나 포털의 네트워크를 적으면 사이드카를 시작하지 않고 `worker-build`에서 빌드합니다. |
| `CDXGEN_IMAGE_TAG` | `v12` | cdxgen 언어 이미지 태그. |
| `CDXGEN_ALLINONE_IMAGE` | `ghcr.io/cyclonedx/cdxgen:v12.5.0` | 혼합·미상 환경용 올인원 이미지. |
| `SCAN_ANDROID_IMAGE_PREFIX` | `ghcr.io/sktelecom/sbom-scanner-android-sdk` | Android 사이드카 이미지 prefix이며 API 레벨이 뒤에 붙습니다. |
| `SCAN_ANDROID_IMAGE_TAG` | 없음, compose: `latest`(거부됨, 직접 지정) | Android 이미지의 고정된 semver 또는 `sha256:<digest>`. `:latest`는 거부됩니다. |
| `SCAN_ALLOW_UNPINNED_IMAGE` | — | `1`로 설정하면 `:latest` 태그를 허용합니다. 개발 전용. |
| `SCAN_ANDROID_API_DEFAULT` | `34` | 프로젝트가 선언하지 않을 때 사용하는 Android `compileSdk` 폴백. |
| `CDXGEN_SPEC_VERSION` | `1.5` | cdxgen이 생성하는 CycloneDX 스펙 버전(`1.6`이면 CycloneDX 1.6). 두 실행기 모두에 적용됩니다. |
| `CDXGEN_FETCH_LICENSE` | `false` | `true`면 cdxgen이 컴포넌트 라이선스를 해석합니다(느려짐). 두 실행기 모두에 적용됩니다. |

## 관련 문서 {#see-also}

- [스캔](../user-guide/scans.md) — 스캔 단위 라이프사이클과 진행 화면
- [스캔 보존](./scan-retention.md) — 이 스캔이 생성한 SBOM을 보존·회수하는 방식
- [환경변수 → 스캔 파이프라인](../reference/env-variables.md#scan-pipeline)
