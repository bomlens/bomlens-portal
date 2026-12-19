---
id: vcs-connections
title: 코드 호스트 연결
description: super_admin이 GitHub나 GitLab 호스트용 액세스 토큰을 등록해 그룹에 연결하는 방법과, GitHub App 자격 증명이 커밋 상태를 게시하도록 허용하는 방법입니다.
sidebar_label: 코드 호스트 연결
---

# 코드 호스트 연결

코드 호스트 연결은 GitHub나 GitLab 호스트 하나에 쓰는 액세스 토큰 하나입니다.
super_admin이 등록하고, 이 연결을 쓸 수 있는 프로젝트의 그룹에 연결합니다.
포털은 연결을 써서 프로젝트 대신 그 호스트에 씁니다. 빌드 게이트의 커밋 상태가
여기에 해당하고, 나중에는 풀 리퀘스트 코멘트도 해당합니다.

기본값은 꺼짐입니다. 켜려면 백엔드에 `VCS_CONNECTIONS_ENABLED=true`를 설정합니다.
꺼져 있는 동안 이 문서의 모든 경로는 404를 응답하고 어떤 기능도 연결을 쓰지
않습니다. 아직 화면은 없으며 아래 경로로 관리합니다.

## 누가 연결을 관리하나요 {#who}

super_admin만 관리합니다. 호스트 토큰은 보통 한 그룹이 가진 저장소보다 훨씬 많은
저장소에 닿으므로, 토큰을 붙이는 일은 그룹 관리자가 정할 일이 아닙니다. 아래
경로는 모두 `/v1/admin` 아래에 있고, 다른 사용자에게는 없는 경로와 같은 404를
응답합니다.

## 어떤 프로젝트가 연결을 쓰나요 {#matching}

다음 조건을 모두 만족할 때만 프로젝트가 연결을 씁니다.

- 연결이 프로젝트의 그룹에 연결되어 있습니다. 그룹 상속이 켜져 있으면 연결이
  있는 가장 가까운 상위 그룹의 연결을 씁니다.
- 프로젝트 `git_url`의 호스트가 연결의 호스트와 같습니다. `https` 주소라면
  포트도 같아야 하고, 연결 주소에 경로 접두어가 있으면(`/gitlab` 아래에서
  운영하는 GitLab) `git_url` 에도 그 접두어가 있어야 합니다.
- 그 그룹 연결의 `allowed_namespaces`가 비어 있거나, 저장소가 목록의
  네임스페이스와 같거나 그 아래에 있습니다.

포털이 쓰는 저장소는 프로젝트의 `git_url`에서 정합니다.
`https://gitlab.example.com/platform/api.git`이면 `platform/api` 입니다. 요청으로
받은 값은 쓰지 않습니다. `git_url`이 다른 호스트에 있거나 `git_url`이 없는
프로젝트는 연결을 쓰지 않습니다.

### 그룹 연결을 네임스페이스로 좁히려면 {#namespaces}

프로젝트를 고칠 수 있는 사람은 `git_url`도 바꿀 수 있습니다. 네임스페이스
목록이 없으면 연결된 그룹의 개발자가 `git_url`을 같은 호스트의 다른 팀 저장소로
바꿔, 연결의 토큰이 그 저장소에 쓰게 만들 수 있습니다. 토큰이 그룹 자신의
저장소보다 넓게 닿는다면 그룹 연결마다 `allowed_namespaces`를 반드시
설정하십시오.

네임스페이스는 대소문자를 구분하지 않고 경로 단위로 통째로 비교합니다.
`team-a`는 `team-a/api`와 `team-a/sub/api`를 포함하지만 `team-ab/api`나
`team-a-tools/api`는 포함하지 않습니다. `team-a/api`는 그 저장소 하나만
포함합니다. 목록이 비어 있으면 토큰이 그 호스트에서 닿는 모든 저장소에
씁니다.

호스트마다 가장 가까운 그룹 연결이 정합니다. 그 연결의 목록이
저장소를 포함하지 않으면, 더 위 그룹에 목록 없는 연결이 있더라도 프로젝트는
연결을 쓰지 않습니다.

한 그룹은 호스트마다 연결 하나에만 연결할 수 있습니다. 연결 주소의 스킴, 포트,
경로가 달라도 호스트가 같으면 같은 호스트로 봅니다. 그래서 가장 가까운 연결이
둘 이상이 되는 일은 없습니다. 같은 호스트의 연결이 이미 있는 그룹을 연결하면
409를 응답합니다.

## 연결 만들기 {#create}

```http
POST /v1/admin/vcs-connections
Content-Type: application/json

{
  "host_kind": "gitlab",
  "name": "Platform GitLab",
  "base_url": "https://gitlab.example.com",
  "token": "<액세스 토큰>",
  "bindings": [
    {"group_id": "<그룹 id>", "allowed_namespaces": ["platform"]}
  ]
}
```

- `host_kind`는 `github` 나 `gitlab` 입니다.
- `base_url`은 API 주소가 아니라 호스트의 웹 주소입니다. API 주소는 이 값에서
  정합니다. `https://github.com`이면 `https://api.github.com`, GitHub Enterprise
  Server면 `<base_url>/api/v3`, GitLab이면 `<base_url>/api/v4` 입니다. 응답의
  `api_base_url`에서 확인할 수 있습니다. `APP_ENV`가 `dev`나 `test`일 때를
  빼면(`staging` 포함) `https`만 받습니다.
- `bindings`에는 그룹과 그 그룹의 네임스페이스 목록을 넣습니다. 목록이 필요
  없는 그룹은 줄여서 `group_ids`로 줄 수 있으며, 한 요청에는 둘 중 하나만
  넣습니다.
- `token`은 저장하기 전에 확인합니다. 포털이 호스트에 토큰의 계정을 묻고, 그
  계정을 `token_user_id`와 `token_username`으로 기록합니다. 호스트가 토큰을
  거절하거나 포털이 호스트에 닿지 못하면 422를 응답하고 아무것도 저장하지
  않습니다.

토큰은 다른 저장 자격 증명과 같은 키로 암호화해 저장하며([암호화 키 교체](./encryption-key-rotation.md)
참고), 어떤 경로도 토큰을 돌려주지 않습니다. 응답에는 연결 id, 주소, 게시
계정, 연결된 그룹이 들어 있습니다.

토큰에 필요한 권한은 다음과 같습니다. GitLab은 `api` 범위와, 게시할 프로젝트에서
Developer 이상의 역할이 필요합니다. GitHub는 해당 저장소의 커밋 상태 쓰기
권한이 필요합니다.

## 변경, 토큰 교체, 삭제 {#manage}

| 경로 | 하는 일 |
|---|---|
| `GET /v1/admin/vcs-connections` | 연결 목록입니다. 토큰은 돌려주지 않습니다. |
| `GET /v1/admin/vcs-connections/{connection_id}` | 연결 하나입니다. |
| `PATCH /v1/admin/vcs-connections/{connection_id}` | 이름(`name`)을 바꾸거나 그룹 연결(`bindings`, 네임스페이스 목록이 없으면 `group_ids`)을 통째로 바꿉니다. 토큰과 주소는 바뀌지 않습니다. |
| `PUT /v1/admin/vcs-connections/{connection_id}/token` | 토큰을 바꿉니다(`{"token": "..."}`). 호스트에 다시 묻고, `token_user_id`는 새 토큰의 계정으로 바뀝니다. |
| `DELETE /v1/admin/vcs-connections/{connection_id}` | 연결과 그룹 연결을 삭제합니다. |

연결을 다른 호스트로 옮기려면 삭제하고 새로 만드십시오. 주소는 바꿀 수 없으므로,
확인하지 않은 주소로 토큰이 나가는 일은 없습니다.

## GitHub App 자격 증명과 커밋 상태 {#github-app}

그룹 관리자가 등록한 [GitHub App](./github-app.md) 자격 증명도 커밋 상태를
게시할 수 있지만, super_admin이 허용한 뒤에만 가능합니다.

```http
PUT /v1/admin/github-app-credentials/{credential_id}/commit-statuses
Content-Type: application/json

{"enabled": true}
```

허용은 그 자격 증명에만 붙습니다. 앱을 다시 등록하면(새 자격 증명) 꺼진 상태로
시작하고, 개인 키를 바꾸거나 앱 id를 바꾸거나 자격 증명을 폐기하면 꺼집니다.
저장소는 이때도 프로젝트의 `git_url`에서 정하며, 프로젝트에 연결된 설치가 그
저장소를 포함해야 합니다.

- 저장소 하나에 대한 설치는 그 저장소를 가리켜야 합니다.
- 계정 전체에 대한 설치는 저장소가 설치의 저장소 목록(같은 설치에 이름으로
  연결된 저장소)에 있거나 자격 증명의 네임스페이스 아래에 있을 때만 씁니다.
  둘 다 아니면 쓰지 않습니다.

자격 증명의 네임스페이스는 같은 요청에서 설정합니다. 그룹 연결의
`allowed_namespaces`와 같은 방식으로 비교하며, 필드를 빼면 저장된 목록을
그대로 둡니다.

```http
PUT /v1/admin/github-app-credentials/{credential_id}/commit-statuses
Content-Type: application/json

{"enabled": true, "namespaces": ["acme/payments", "acme-tools"]}
```

허용된 앱 설치와 토큰 연결이 모두 있는 프로젝트는 앱 설치를 씁니다.

## 무엇이 기록되나요 {#audit}

연결 생성, 변경, 토큰 교체, 삭제, 그룹 연결과 해제, 네임스페이스 목록 변경, 앱
허용의 켜고 끔과 그 네임스페이스 변경은 각각 감사 기록을 남깁니다. 토큰 열은
감사 기록의 변경 내용에 `***`로 나타납니다. 로그에는 연결 id와 호스트만 남고
토큰은 남지 않습니다. 호스트가 돌려준 오류는 상태 코드로, 네트워크 오류는 오류
종류로만 기록합니다.

## 외부 호출 {#outbound}

- 요청은 연결의 API 주소로만 갑니다. 리디렉션은 따라가지 않습니다.
- 요청마다 제한 시간은 10초입니다.
- 호스트 이름은 연결을 저장할 때와 쓸 때마다 다시 확인합니다. 루프백, 링크 로컬
  (클라우드 메타데이터 주소 포함), 멀티캐스트, 예약 주소로 확인되면 거절합니다.
  사내망 주소는 허용합니다. 회사 내부망의 GitLab이 일반적인 경우이고, 주소는
  super_admin만 입력할 수 있기 때문입니다.
- 호스트 이름은 쓸 때마다 한 번만 확인합니다. 포털은 확인한 주소로 접속하고
  이름을 다시 확인하지 않으므로, 확인과 요청 사이에 이름의 응답이 바뀌어도
  요청이 다른 곳으로 가지 않습니다. `Host` 헤더와 TLS에는 그대로 호스트 이름을
  씁니다.
- 코드 호스트 연결에는 배포 환경의 프록시를 쓰지 않습니다. 환경의 프록시 설정
  (`HTTPS_PROXY` 등)은 이 호출에서 무시합니다. 프록시를 거치면 프록시가 이름을
  따로 확인하기 때문입니다. 백엔드가 코드 호스트에 직접 닿아야 합니다.
- 호스트가 사설 인증 기관을 쓰면 다른 외부 호출과 같은 방법으로 설정합니다.
  [사설 인증 기관](./private-ca.md)을 보십시오.

나중에 포털이 연결을 통해 풀 리퀘스트 노트를 쓸 때는, 노트 작성자가 연결의
`token_user_id`인 경우에만 기존 노트를 포털의 노트로 봅니다. 다른 사람이
포털의 표식을 넣어 쓴 노트는 건드리지 않고 새 노트를 게시합니다.

## 배포 기본 연결 {#deployment-default}

`GITHUB_TOKEN`과 `GITLAB_TOKEN`(그리고 `GITLAB_API_BASE`)은 지금처럼 동작합니다.
이 값들이 배포 기본 연결입니다. 풀 리퀘스트 코멘트 엔드포인트는
`VCS_CONNECTIONS_ENABLED` 설정과 상관없이 이 값을 쓰고, 출력도 바뀌지 않습니다.
포털이 이 토큰의 게시 계정을 기록해 두지 않으므로 커밋 상태 게시에는 쓰지
않습니다.
