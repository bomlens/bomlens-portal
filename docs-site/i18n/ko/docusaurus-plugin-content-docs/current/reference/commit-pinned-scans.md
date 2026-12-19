---
id: commit-pinned-scans
title: 커밋 고정 스캔
description: 소스 스캔이 정확히 한 커밋을 체크아웃하도록 요청하고, 모든 소스 스캔이 실제로 스캔한 커밋을 확인합니다.
sidebar_label: 커밋 고정 스캔
---

# 커밋 고정 스캔

:::note 설정으로 켭니다
커밋 고정 스캔은 기본적으로 꺼져 있습니다. `COMMIT_PINNED_SCANS_ENABLED=true`
(Helm은 `env.commitPinnedScans=true`)로 켭니다. 설정이 꺼져 있는 동안
`commit_sha`를 담은 스캔 요청은 422로 거절되고, 웹훅은 커밋을 고정하지 않으며,
OpenAPI 문서(`/openapi.json`)에서도 이 필드가 빠집니다.
:::

소스 스캔은 보통 ref(브랜치, 태그, `refs/pull/N/merge`)를 가져와서, 작업자가
스캔을 집어 든 시점에 그 ref가 가리키는 코드를 스캔합니다. 그때 ref가 사라졌으면
기본 브랜치로 대신 스캔합니다. 어느 쪽이든 스캔을 일으킨 커밋과 다른 커밋을 설명할
수 있습니다. 커밋 고정 스캔은 ref 대신 커밋을 지정합니다.

## 커밋을 지정하는 방법 {#request}

`POST /v1/projects/{project_id}/scans`는 `commit_sha`를 선택적으로 받습니다.

```json
{
  "kind": "source",
  "commit_sha": "4f2c9a1b7d3e5081ac6420f9e8b1d7c3a5920e64",
  "metadata": {"ref": "refs/heads/main"}
}
```

- `commit_sha`는 전체 커밋 id여야 합니다. 16진수 40자(SHA-1)나 64자(SHA-256)입니다.
  대문자도 받으며 소문자로 저장합니다. 줄인 id, 브랜치 이름, `HEAD`, 공백이나
  맨 앞 대시나 `..`가 들어간 값은 422로 거절합니다(`application/problem+json`,
  오류의 `loc`는 `["body", "commit_sha"]`).
- 프로젝트 git 저장소의 소스 스캔만 고정할 수 있습니다. 컨테이너 스캔이나
  업로드한 압축 파일에 `commit_sha`를 주면 422로 거절합니다.
- ref는 여전히 스캔의 보존 묶음(새 스캔이 어떤 이전 스캔을 대체하는지)을 정합니다.
  체크아웃 대상은 아닙니다.

작업자는 커밋을 id로 가져와 체크아웃합니다. 커밋을 가져올 수 없거나(처음부터
없었거나, 강제 푸시로 떨어진 뒤 호스트가 정리했거나) 체크아웃한 커밋이 요청한
커밋과 다르면 스캔은 실패하고, `error_message`는 `fetch aborted:`로 시작합니다.
ref나 기본 브랜치로 대신 스캔하지 않습니다.

## 이미 진행 중인 스캔이 있을 때 {#conflict}

프로젝트와 ref마다 대기 중이거나 실행 중인 스캔은 하나뿐입니다. 같은 ref로 두 번째
요청을 보내면 `scan_already_in_progress: true`를 담은 409를 받습니다.

- `commit_sha`가 없는 요청은 지금까지와 같이 `active_scan_id`를 받습니다. 실행 중인
  스캔이 무엇을 체크아웃하든 상관없습니다.
- `commit_sha`가 있는 요청은 실행 중인 스캔이 같은 커밋을 요청했을 때만
  `active_scan_id`를 받습니다. 그렇지 않으면 409에 id 없이
  `active_scan_commit_differs: true`가 담깁니다. 실행 중인 스캔의 결과는 요청한
  커밋에 대해 아무것도 말해 주지 않으므로, 끝나기를 기다렸다가 다시 요청합니다.

## 웹훅 {#webhooks}

설정이 켜져 있으면 웹훅 스캔은 전달된 이벤트가 가리키는 커밋을 고정합니다.

| 이벤트 | 커밋 |
|---|---|
| GitHub push | `after` |
| GitHub pull request | `pull_request.head.sha`(병합 ref가 아니라 헤드) |
| GitLab push와 tag push | `checkout_sha` |
| GitLab merge request | `object_attributes.last_commit.id` |

전체 커밋 id가 아닌 값(예: 지운 브랜치의 `after`는 0으로만 채워져 있습니다)은
아무것도 고정하지 않고, 스캔은 고정하지 않은 스캔으로 진행합니다.

## 어떤 커밋을 스캔했는지 {#recorded}

git 저장소를 스캔하는 모든 소스 스캔은 고정 여부와 상관없이 체크아웃한 커밋
(`git rev-parse HEAD`)을 기록합니다. 스캔 행에는 값이 셋 있습니다.

| 열 | 뜻 |
|---|---|
| `requested_sha` | 요청이나 웹훅이 지정한 커밋입니다. 지정하지 않았으면 비어 있습니다. |
| `scanned_sha` | 작업자가 체크아웃해서 스캔한 커밋입니다. 컨테이너 스캔, 업로드한 압축 파일, SBOM 업로드, 이 기능 이전의 스캔, git이 답하지 못한 경우에는 비어 있습니다. |
| `sha_source` | `scanned_sha`와 요청의 관계입니다. `pinned`(요청한 커밋, 확인함), `ref_head`(가져온 시점의 지정한 ref 헤드), `default_branch`(ref를 지정하지 않음), `ref_fallback`(지정한 ref가 사라져서 기본 브랜치를 스캔함) 중 하나입니다. |

고정 스캔은 요청한 커밋과 다른 커밋을 기록할 수 없습니다. 데이터베이스가 거절합니다.
커밋에 대한 결과를 게시하는 빌드 게이트는 호출자가 보고한 커밋이 아니라
`scanned_sha`를 씁니다.

이 열들은 아직 스캔 API 응답에 들어 있지 않습니다.
