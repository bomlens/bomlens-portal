---
id: python-sdk
title: Python SDK
description: BomLens Portal REST API의 공식 Python 클라이언트. 릴리스마다 OpenAPI 스펙에서 새로 생성해 GitHub Release에 wheel로 첨부한다.
sidebar_label: Python SDK
---

# Python SDK

모든 [릴리스](https://github.com/bomlens/bomlens-portal/releases)는 그 버전의 [OpenAPI 스펙](./api-overview.md)에서 생성한 Python 클라이언트를 wheel과 sdist로 첨부합니다. 스펙은 기본 설치의 것이므로, 기본값이 꺼진 기능(서비스, 변경 요청, 검사 정책, 게이트 판정, 배포 기록, 코드 호스트 연결 등)의 엔드포인트는 클라이언트에 메서드가 없습니다. 아직 PyPI 패키지는 없으며(로드맵), 배포한 인스턴스의 버전에 맞는 wheel을 해당 릴리스 페이지에서 내려받으면 됩니다.

:::note 대상 독자
`requests` 호출을 손으로 작성하는 대신 타입이 있는 메서드로 부르고 싶은 Python 엔지니어(CI 연동, 사내 대시보드, 일괄 작업 등).
:::

## `bomlens-portal` 저장소에 들어 있지 않은 이유

[OpenAPI Generator](https://openapi-generator.tech/)는 이 API 표면 전체에 대해 약 900개 파일을 만들어냅니다(모델마다 모듈 하나, 태그마다 모듈 하나). 이걸 저장소에 커밋하면 API 모양이 바뀔 때마다 몇천 줄짜리 diff가 생기고, 그 내용은 아무도 손으로 고칠 일이 없는 코드입니다. 대신 릴리스 태그 시점에 새로 생성해 Release에 첨부합니다. 같은 릴리스에 함께 첨부되는 [CycloneDX SBOM](https://github.com/bomlens/bomlens-portal/releases)과 같은 방식으로, `tools/python-sdk/generate.sh`를 `.github/workflows/release.yml`이 그 태그의 OpenAPI 스펙을 재생성한 직후 실행합니다.

## 설치

```bash
pip install bomlens_portal_client-<버전>-py3-none-any.whl
```

`<버전>`은 릴리스 버전입니다(예: `0.31.1`). wheel의 버전은 배포한 인스턴스의 버전과 맞추세요. 서버가 더 새 버전이면 이전 클라이언트의 모델이 모르는 필드가 추가됐을 수 있고(응답의 여분 필드는 무시되므로 무해합니다), 반대로 어떤 동작의 이름이 바뀌었다면 이전 클라이언트는 옛 이름으로 호출해 404를 받게 됩니다.

0.27.0 이전에는 패키지 이름이 `trusca_client`였습니다. wheel에는 아직 `trusca_client` 별칭이 들어 있어 기존 스크립트도 그대로 동작합니다. 이 별칭은 `bomlens_portal_client`를 다시 내보내고, 가져올 때 `DeprecationWarning`을 냅니다. 별칭은 이후 릴리스에서 제거되므로 import 문을 `bomlens_portal_client`로 바꾸세요.

## 빠른 시작

[Postman 컬렉션](./postman-collection.md)과 같은 4단계 시나리오입니다. 로그인, 프로젝트 생성, 스캔 트리거, SBOM 다운로드 순서입니다.

`<your-host>`를 포털의 주소로 바꾸십시오.

```python
import bomlens_portal_client
from bomlens_portal_client.models.login_request import LoginRequest
from bomlens_portal_client.models.project_create import ProjectCreate
from bomlens_portal_client.models.scan_create import ScanCreate

configuration = bomlens_portal_client.Configuration(host="https://<your-host>")

with bomlens_portal_client.ApiClient(configuration) as api_client:
    auth_api = bomlens_portal_client.AuthApi(api_client)
    projects_api = bomlens_portal_client.ProjectsApi(api_client)

    # admin@demo.trustedoss.dev는 seed_demo로 시드된 인스턴스에서만 동작합니다.
    # 그 외에는 실제 계정을 쓰세요.
    token = auth_api.login_auth_login_post(
        LoginRequest(email="admin@demo.trustedoss.dev", password="DemoTest2026!")
    )
    configuration.access_token = token.access_token

    project = projects_api.create_project_endpoint_v1_projects_post(
        ProjectCreate(
            team_id="8f0c1e2a-...your team UUID...",
            name="checkout-service",
            slug="checkout-service",
            git_url="https://github.com/acme/checkout-service.git",
        )
    )

    scan = projects_api.trigger_scan_endpoint_v1_projects_project_id_scans_post(
        project_id=project.id, scan_create=ScanCreate(kind="source")
    )
    print(f"scan {scan.id} queued for project {project.id}")
```

API 키(`tos_<prefix>_<secret>` 형식, [API keys](../admin-guide/api-keys.md) 참고)도 같은 방식으로 보냅니다. `login_auth_login_post`를 부르는 대신 `configuration.access_token`에 키 원문을 그대로 넣으면 됩니다. 다만 위의 스캔 시작처럼 [API 키를 받는 주소](../reference/api-overview.md#api-key-endpoints)에서만 동작하며, 프로젝트 생성에는 액세스 토큰이 필요합니다.

다중 인증을 켠 계정은 이 로그인 호출만으로는 로그인할 수 없습니다. 로그인이 `202`와 `mfa_token`으로 답하는데 클라이언트의 로그인 메서드가 이 응답을 모델로 갖고 있지 않기 때문입니다. 엔드포인트가 API 키를 받는 스크립트라면 API 키를 쓰거나, 다중 인증을 켜지 않은 계정을 쓰세요.

wheel에 함께 들어 있는 전체 README(`.whl`이 zip 파일이니 그 안의 `METADATA` 파일을 읽으세요. `pip show -f`는 파일 이름만 보여 줍니다)에는 SBOM 다운로드 단계와 그때 주의할 점까지 함께 적혀 있습니다.

## 메서드 이름은 스펙의 operation id이지, 사람이 고른 이름이 아닙니다

FastAPI는 각 operation id를 그 동작을 구현한 Python 함수 이름에서 그대로 뽑아냅니다. 그래서 `POST /v1/projects/{project_id}/scans`에 대해 생성기가 본 이름은 `trigger_scan_endpoint_v1_projects_project_id_scans_post`이며, 다듬어진 SDK 메서드 이름이 아닙니다. 각 메서드의 정확한 시그니처와 파라미터가 받는 모델 클래스는 wheel 안의 `docs/` 디렉터리에 엔드포인트별로 문서화돼 있고, 이 역시 같은 스펙에서 생성됩니다.

## 직접 다시 생성하기

```bash
bash tools/python-sdk/generate.sh <버전>
```

Node(생성기의 npm 래퍼, `tools/python-sdk/package.json`에 버전 고정), JVM(생성기 자체가 JVM 위에서 동작합니다. 빌드 시점에만 쓰는 도구이며 배포된 제품에는 전혀 들어가지 않습니다), 그리고 마지막 패키징 단계를 위한 `pip install build`가 필요합니다. 생성기는 `docs-site/static/openapi.json`을 읽으므로, API를 바꿨다면 먼저 `python scripts/dump_openapi.py`로 재생성하세요. 그렇지 않으면 클라이언트에 빠진 엔드포인트가 생깁니다.

## 함께 보기

- [API 개요](./api-overview.md): 인증, 페이지네이션, 오류 형식.
- [Postman 컬렉션](./postman-collection.md): 코드 한 줄 없이 같은 4단계 시나리오를 실행합니다.
- [API keys](../admin-guide/api-keys.md): `configuration.access_token`에 넣을 자격 증명을 발급하는 방법.
