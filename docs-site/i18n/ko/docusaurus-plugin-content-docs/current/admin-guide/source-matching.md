---
id: source-matching
title: 소스 매칭
description: 저장소에 복사한 오픈소스 파일을 찾는 서비스를 등록하는 방법, 서비스로 보내는 정보, 매칭을 끄고 근거를 해제하는 방법을 설명합니다.
sidebar_label: 소스 매칭
---

# 소스 매칭 {#source-matching}

패키지 관리자가 선언하지 않은 오픈소스가 저장소에 들어 있을 때가 있습니다. 복사한 `zlib`
폴더나 헤더 파일 하나가 그렇습니다. 소스 매칭은 프로젝트 파일의 해시를 매칭 서비스에
물어보고, 서비스가 알아본 라이브러리를 라이선스와 함께 SBOM에 더합니다.

슈퍼 관리자가 서비스를 등록하고 프로젝트에서 켜기 전에는 꺼져 있습니다.
[BomLens 엔진](./scan-engine.md)으로 실행하는 소스 스캔에서만 작동합니다. 컨테이너 스캔,
SBOM 업로드, 공개 데모는 매칭하지 않습니다. 예전부터 있던
[`SCANOSS_ENABLED`](../user-guide/components-and-licenses.md#vendored-oss) 단계는 in-process
엔진의 기능이며 이 페이지와 관계가 없습니다.

## 서비스로 보내는 정보 {#sent}

매칭하는 프로젝트를 소스 스캔할 때마다 파일에 관한 다음 정보를 보냅니다.

| 항목 | 내용 |
|---|---|
| 경로 | 상대 경로와 파일 이름 그대로 |
| 해시 | 파일 크기와 MD5 해시. 텍스트 파일은 줄바꿈을 바꾼 해시도 함께 |
| 키 | 등록한 경우 요청 헤더 두 개에 |
| 클라이언트 | 엔진에 있는 클라이언트의 이름, 버전, 빌드 날짜와 무작위 요청 번호 |

파일 내용은 보내지 않습니다. 다만 경로와 이름으로 제품명, 고객명, 공개하지 않은 기능 이름이
드러날 수 있고, 이를 가리는 설정은 없습니다. 256바이트보다 작은 파일과 `node_modules`,
`vendor`, `dist` 같은 폴더는 제외합니다. 숨김 파일은 제외하지 않으므로, 저장소에 커밋한
`.env`는 이름과 해시를 보냅니다.

매칭하기 전에는 서비스가 응답하는지 확인하는 요청을 한 번 보냅니다. 이 요청에는 키와 스캔
정보가 없습니다.

## 서비스 등록 {#register}

슈퍼 관리자가 **관리 > 소스 매칭**(`/admin/source-match`)을 엽니다. 소스 스캔을 BomLens
엔진으로 실행할 때 메뉴에 나타납니다.

1. **주소**를 입력합니다. `https://`로 시작하는 호스트와 필요한 경우 포트입니다. 사내 주소도
   사용할 수 있습니다. 루프백, 링크 로컬, 클라우드 메타데이터 주소는 거절합니다.
2. 서비스에 키가 있으면 **키**를 입력합니다. 8자 이상이어야 합니다.
   [`GITHUB_APP_ENCRYPTION_KEY`](./encryption-key-rotation.md)로 암호화해 저장하며 다시
   보여 주지 않습니다.
3. **대상 프로젝트**를 고릅니다. 그룹 관리자가 켠 프로젝트만 매칭하거나, 기본 브랜치가 있는
   모든 프로젝트를 매칭합니다(끈 프로젝트 제외).
4. 보내는 정보를 읽고, 서비스의 이용 조건을 확인한 뒤 동의합니다. 이용 조건에 따라 결과를
   저장하거나 다른 곳에 제공하는 일이 제한될 수 있습니다.

**연결 시험**은 키와 가상 파일 하나의 해시를 보냅니다. 시험은 포털 백엔드에서 실행하고
스캔은 엔진 컨테이너에서 실행하므로 둘의 네트워크가 다를 수 있습니다. 그래서 시험에 실패해도
저장할 수 있고, 시험에 성공해도 스캔이 서비스에 연결된다는 보장은 없습니다. 이 화면에서 최근에
매칭한 스캔의 결과도 볼 수 있습니다.

주소를 바꾸면 키를 다시 입력하고 다시 동의해야 하며, 모든 프로젝트가 꺼진 상태로 시작합니다.

기본 브랜치가 없어 매칭하지 않는 프로젝트의 목록도 이 화면에 있습니다.

### Kubernetes에서 {#kubernetes}

포털에는 Secret을 읽거나 쓸 권한이 없습니다. 운영자가 Secret을 만들고 그 이름을 등록합니다.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: source-match-1
immutable: true
stringData:
  SCANOSS_API_URL: https://match.example.com
  SCANOSS_API_KEY: "<key>"
```

- 엔진 Job을 실행하는 네임스페이스에 만듭니다. 키가 없는 서비스라면 `SCANOSS_API_KEY`를
  뺍니다.
- 화면에는 Secret과 같은 주소를 입력합니다. 사용자에게 보여 주고 동의를 받는 주소이며, 포털은
  Secret의 주소와 같은지 확인할 수 없습니다. Secret의 내용이 바뀌어도 알 수 없으므로 예시처럼
  `immutable`로 만드세요.
- 주소를 바꿀 때는 새 이름으로 Secret을 만듭니다. 이름을 그대로 두고 주소만 바꾸면
  거절합니다. 이전 Secret은 그것을 쓰는 Job이 끝난 뒤 지웁니다.
- 연결 시험은 없습니다. 대신 최근 매칭의 결과를 확인합니다.
- 포털은 키를 모르므로 엔진 로그에 키가 나와도 가리지 못합니다.
- `networkPolicy.engineJobs.internet`은 공인 주소의 80번과 443번 포트를 허용합니다. 서비스가
  사설 주소나 다른 포트에 있으면 `networkPolicy.engineJobs.extraEgress`에 규칙을 추가합니다.
- `NO_PROXY`의 주소 범위(CIDR)는 도구마다 지원 여부가 다릅니다. 서비스의 호스트 이름으로
  적으세요.

### 스캔이 연결할 수 있는 곳 제한 {#egress}

포털은 매칭하기 전에 주소를 검사하지만, 엔진 컨테이너가 이름을 다시 조회하고 서비스가 다른
주소로 보내면 그대로 따라갑니다. 스캔이 이 서비스에만 연결해야 한다면 외부로 나가는 방화벽에서
이 주소만 허용하세요. Kubernetes에서는 `networkPolicy.engineJobs.internet.ipBlocks`도 좁혀야
합니다.

Docker에서는 호스트의 컨테이너 정보를 볼 수 있는 사람이 실행 중인 엔진 컨테이너의
환경변수에서 키를 읽을 수 있습니다.

## 프로젝트에서 켜기 {#project}

그룹 관리자가 프로젝트의 **설정** 탭에서 **소스 매칭**을 엽니다. 기본 브랜치를 확인하고
보내는 정보를 읽은 뒤 켭니다. 다음 소스 스캔부터 적용합니다. 개발자는 켜져 있는지 볼 수
있고, 서비스 주소는 켤 수 있는 사람에게만 보입니다.

기본 브랜치를 맞게 지정해야 합니다. 아직 매칭한 적이 없는 브랜치는 기본 브랜치에서 찾은
것으로 판정하기 때문입니다. 매칭을 켠 뒤 기본 브랜치가 바뀌었거나 코드 저장소가 최근에 준
값과 다르면 설정에서 알려 줍니다.

## 서비스가 응답하지 않을 때 {#unavailable}

스캔은 매칭 없이 끝나고 **식별 검토** 탭에 그 사실을 표시합니다. 이때는 해당 브랜치에서 마지막으로
확인한 매칭이 찾은 것으로 판정하고, 없으면 기본 브랜치의 것을 씁니다. 따라서 서비스가 멈춰도
문제없는 빌드를 막거나 막혀야 할 빌드를 통과시키지 않습니다. 이전 매칭이 없으면 판정할 근거가
없으며, 빌드 게이트에 그렇게 표시합니다.

실패가 반복되면 매칭을 30분 동안 일시 중지하고, 중지 상태가 이어지면
[슈퍼 관리자에게 알립니다](./alerting.md#operator-alerts). 그동안에도 스캔은 매칭 없이
진행합니다.

## 끄기와 근거 해제 {#off}

프로젝트에서 끄거나, 등록을 끄거나, 등록을 삭제하면 바로 전송을 멈춥니다. 대기 중인 스캔도
보내지 않습니다. 삭제하면 키도 지웁니다. 서비스를 다시 등록하면 모든 프로젝트가 꺼진 상태로
시작합니다.

이전 매칭에서 찾은 것은 사라지지 않습니다. 그 가운데 빌드를 막는 라이브러리가 있으면 그룹
관리자가 프로젝트 설정에서 사유를 적고 **근거 해제**를 할 때까지 계속 막습니다. 해제는 매칭이
꺼져 있을 때만 할 수 있고, 모든 브랜치에 적용되며, 근거의 사본으로 판정하는 끝난 스캔에도
적용됩니다.

한 사람이 해제할 수 있는지는 조직의
[`policy_change_approval`](../reference/check-policies-api.md#approval)에 달려 있습니다. `off`면
그룹 관리자 한 명이 매칭을 끄고 차단을 해제할 수 있습니다. 그렇지 않으면 해제는
[변경 요청](../user-guide/approvals.md#change-requests)이 되며, 관리자가 한 명뿐인 그룹에서는
슈퍼 관리자가 승인해야 합니다.

## 하지 않는 것 {#limits}

- **취약점을 확인하지 않습니다.** 이렇게 찾은 라이브러리는 대부분 취약점 데이터와 대조되지
  않습니다. 목록에 없어도 취약점이 없다는 뜻이 아니며, 취약점 탭에도 이 사실을 표시합니다.
- **검토 기능은 아직 없습니다.** 서비스가 판단하지 못한 항목은 개수만 보여 줍니다. 직접 작성한
  파일이라거나 우연히 일치했다는 결정은 기록할 수 없습니다.
- **선언한 패키지를 우선합니다.** 선언한 패키지와 이름이 같은 라이브러리는 식별 검토 탭에 보여 주고
  판정에는 넣지 않습니다. 선언하기 전부터 판정에 들어 있었다면 이전 근거로 계속 판정하며,
  사본의 버전이나 라이선스가 바뀌어도 마찬가지입니다.
- **브랜치마다 따로 판정합니다.** 브랜치에 자체 근거가 생긴 뒤에는 기본 브랜치를 병합해도 기본
  브랜치에서 이어 온 항목이 넘어오지 않습니다.
- "비교할 파일이 없음"과 "서비스가 응답하지 않음"은 구분합니다. 응답 일부만 비어 있는 경우는
  알 수 없습니다.

## 상태 코드 {#api}

모든 경로에 로그인한 사용자의 액세스 토큰을 씁니다. API 키로는 변경할 수 없습니다. 변경할 때는
마지막으로 읽은 `ETag`를 `If-Match`로 보냅니다. 등록이 없으면 `"none"`입니다.

| 요청 | 응답 |
|---|---|
| `GET /v1/admin/source-match` | 200, 401, 403, 404 |
| `PUT /v1/admin/source-match` | 200, 401, 403, 404, 409, 412, 422, 503 |
| `DELETE /v1/admin/source-match` | 200, 401, 403, 404, 412, 422, 503 |
| `POST /v1/admin/source-match/test` | 200, 401, 403, 404, 409, 429 |
| `GET /v1/projects/{project_id}/source-match` | 200, 401, 403, 404, 422 |
| `GET /v1/projects/{project_id}/source-match/settings` | 200, 401, 403, 404, 422 |
| `PUT /v1/projects/{project_id}/source-match/settings` | 200, 401, 403, 404, 409, 412, 422, 503 |
| `POST /v1/projects/{project_id}/source-match/release` | 200, 202, 401, 403, 404, 409, 422, 503 |

`409`는 `reason`에 막는 이유를, `422`는 `field`에 잘못된 값을 담습니다. `412`는 읽은 뒤에 다른
사람이 설정을 바꿨다는 뜻입니다. 해제는 두 번째 사람의 승인이 필요하면 `202`로 응답합니다.
`503`은 끝나는 중인 스캔이 있다는 뜻이므로 다시 시도합니다.

## 정상 동작 확인 {#verify}

<!-- docs-uat: id=source-matching-admin-200 kind=api auth=admin url=/v1/admin/source-match expect=status:200 tier=nightly -->
- 슈퍼 관리자는 등록이 없을 때도 등록 상태를 읽을 수 있습니다.

<!-- docs-uat: id=source-matching-admin-404 kind=api auth=user url=/v1/admin/source-match expect=status:404 tier=nightly -->
- 다른 사용자는 404를 받습니다.

<!-- docs-uat: id=source-matching-test-409 kind=api method=POST auth=admin url=/v1/admin/source-match/test expect=status:409 tier=nightly -->
- 등록된 서비스가 없으면 연결 시험은 409로 응답합니다.

<!-- docs-uat: id=source-matching-project-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/source-match expect=status:200 tier=nightly -->
- 매칭한 적이 없는 프로젝트는 결과 없이 200으로 응답합니다.

<!-- docs-uat: id=source-matching-settings-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/source-match/settings expect=status:200 tier=nightly -->
- 프로젝트 설정에서 매칭하지 않는 이유를 볼 수 있습니다.

<!-- docs-uat: id=source-matching-release-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/source-match/release expect=status:422 tier=nightly -->
- 사유 없이 해제를 요청하면 422로 거절합니다.

<!-- docs-uat: id=source-matching-first-scan kind=manual tier=manual -->
- 매칭을 켠 프로젝트를 다시 소스 스캔하면 **식별 검토** 탭이 생기고 "확인됨"이 표시됩니다.

## 문제 해결 {#troubleshooting}

### 시험은 성공하는데 스캔에서 확인하지 못합니다 {#the-test-passes-but-scans-are-not-confirmed}

식별 검토 탭에서 이유를 확인합니다. 매칭하기 전에 서비스에 연결하지 못했다면 엔진 컨테이너의
네트워크, 프록시, 인증서를 백엔드와 비교합니다.
[사설 인증 기관](./private-ca.md)을 참고하세요.

### 백업을 복원했더니 등록이 되살아났습니다 {#restore}

백업에는 등록과 암호화한 키가 들어 있습니다. 등록을 삭제하거나 바꾸기 전의 백업을 복원하면
이전 등록이 되살아나고 스캔이 다시 정보를 보냅니다. 복원한 뒤에는 이 화면을 열어 확인하세요.
다시 쓰면 안 되는 키는 서비스에서도 폐기해야 합니다.

### 이전 릴리스로 되돌리기 {#downgrade}

소스 매칭이 없던 릴리스는 이 기능의 변경 요청을 알지 못해 변경 요청 목록을 여는 데 실패할 수
있습니다. 되돌리기 전에 해당 요청을 결정하거나 취소하세요.

## 함께 보기 {#see-also}

- [프로젝트에 복사한 오픈소스](../user-guide/components-and-licenses.md#source-match)
- [이전 매칭 때문에 막힌 빌드 해결](../user-guide/merge-gates.md#source-match)
- [스캔 엔진](./scan-engine.md)
