---
id: gate-mode
title: 커밋 상태 모드
description: CI 잡을 게이트로 실패시키는 대신, 파이프라인이 빌드한 커밋에 BomLens Portal이 커밋 상태를 게시하게 합니다.
sidebar_label: 커밋 상태 모드
---

# 커밋 상태 모드

[GitLab CI 템플릿](gitlab-ci.md)과 [GitHub Action](github-actions.md)은 병합을
두 가지 방식으로 막을 수 있습니다. 기본 방식에서는 게이트가 실패하면 CI 잡이
실패합니다. 커밋 상태 모드에서는 잡이 빌드한 커밋의 판정을 BomLens Portal에
요청하고, 포털이 그 커밋에 커밋 상태를 게시하며, 코드 호스트의 병합 규칙이 그
상태를 읽습니다. [Jenkins 예시](jenkins.md)는 종료 코드 방식을 유지하고, 스캔을
커밋에 고정하는 설정만 제공합니다.

## 두 가지 모드 {#modes}

| 모드 | GitLab | Action | 병합을 정하는 것 |
|---|---|---|---|
| 종료 코드(기본) | `TRUSTEDOSS_GATE_MODE: exit_code` | `gate-mode: exit-code` | `GET gate-result`로 정한 잡의 종료 코드 |
| 커밋 상태 | `TRUSTEDOSS_GATE_MODE: status` | `gate-mode: status` | `POST gate-verdicts`로 BomLens Portal이 게시한 커밋 상태 |

둘 다 설정하지 않은 파이프라인은 종료 코드 모드로 동작하며 이전과 똑같이
실행됩니다. 보내는 요청, 출력, 종료 코드가 모두 같습니다. 템플릿은 이 기본값을
유지하고, 이 안내서의 빠른 시작도 이 모드를 먼저 보여 줍니다. 커밋 상태 모드는
v0.31.0부터 쓸 수 있으며 선택 사항입니다.
아래의 포털 설정이 필요하고, 이 설정은 기본적으로 꺼져 있습니다.

커밋 상태 모드에서 잡은 다음 순서로 동작합니다.

1. 빌드한 커밋을 정확히 스캔하도록 요청합니다(스캔 요청의 `commit_sha`).
2. 이전처럼 스캔이 끝나기를 기다립니다.
3. 그 커밋과 ref의 전체 이름을 [`POST /v1/projects/{id}/gate-verdicts`](../reference/gate-verdicts-api.md)로
   보내고, 판정이 대기 중이면 다시 요청합니다.
4. 이전처럼 머지 요청이나 풀 리퀘스트에 코멘트를 남깁니다.
5. 커밋 상태가 게시되면 판정과 관계없이 0으로 끝납니다.

## 켜는 방법 {#turn-on}

:::warning 게이트가 실패해도 잡은 통과합니다
커밋 상태 모드에서는 게이트가 실패해도 잡이 0으로 끝나고, 결과는 커밋 상태에만
나타납니다. 호스트의 병합 설정이 CI 잡 자체를 요구하는 경우, 예를 들어 잡을 필수
검사로 지정했거나 필수 상태 없이 "파이프라인 성공 필요"만 켰다면, 이 모드로 바꾸는
순간 게이트에 실패한 병합 요청과 풀 리퀘스트가 그대로 병합될 수 있습니다. BomLens
Portal 커밋 상태를 [호스트에서 필수로 지정](../admin-guide/merge-gate-operations.md#require)할
때까지 종료 코드 잡을 그대로 두세요. 그 전에는 병합을 막는 것이 종료 코드 잡뿐입니다.
GitHub는 상태가 한 번 게시된 뒤에야 이름을 보여 주고 GitLab에는 필수 상태 목록이
없으므로, 그 문서의 절차를 따르세요. 잡을 함께 필수로 두어도 되지만, 커밋 상태는 반드시
필수여야 합니다.
:::

포털에는 `GATE_VERDICTS_ENABLED`와 `COMMIT_PINNED_SCANS_ENABLED`가 켜져 있어야
하고, 프로젝트 저장소에 상태를 게시할 수 있는 코드 호스트 연결이 있어야 합니다.
앞의 설정이 꺼져 있으면 판정 요청이 404로, 뒤의 설정이 꺼져 있으면 스캔 요청이
422로 답합니다. 두 경우 모두 잡이 해당 설정 이름을 출력합니다.

GitLab에서는 파이프라인 전체에 변수를 설정합니다. 프로젝트 CI/CD 변수나 최상위
`variables:`에 두어야 SARIF 업로드 잡도 같은 값을 읽습니다.

```yaml
variables:
  TRUSTEDOSS_GATE_MODE: status
```

`.trustedoss-sca` 잡의 `variables:`에만 두지 마세요. 그러면 업로드 잡이 상태를
게시하는 커밋 대신 소스 브랜치의 헤드를 계속 기록합니다. 판정은 그 커밋으로 올린
업로드를 세므로, SCA 잡은 SARIF 결과를 올리는 잡보다 뒤에 실행합니다
(`.trustedoss-sarif`를 확장한 잡의 stage를 SCA 잡보다 앞에 둡니다).

GitHub Actions에서는 다음과 같이 씁니다.

```yaml
- uses: bomlens/bomlens-portal/actions/scan@<commit>
  with:
    api-url: ${{ vars.TRUSTEDOSS_API_URL }}
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    gate-mode: status
```

이 상태를 [호스트에서 필수로 지정](../admin-guide/merge-gate-operations.md#require)할
때까지 종료 코드 잡을 그대로 두세요. 필수로 지정하지 않은 상태는 아무것도 막지 않습니다.

## 잡 로그에 나오는 내용 {#job-log}

포털이 판정을 저장하면 잡은 포털이 작성한 요약을 출력합니다. 전체 결과, 게이트별
상태와 커밋 상태 모드, 실패한 게이트의 가장 심각한 탐지 결과 5건과 나머지 건수,
그리고 링크 두 개(판정 화면, 예외를 신청하는 실패 게이트의 탐지 결과 화면)를
담습니다.

```text
=== BomLens Portal 게이트 판정 ===
게이트가 실패해도 이 잡은 실패하지 않습니다. 결과는 커밋 상태에서 확인하세요.
전체: fail (커밋 상태: failure, 게시: true)
  sca: violation [block] 차단 대상=2
  sast: no_run [observe] 차단 대상=0
심각한 순 탐지 결과:
  [critical] sca: CVE-2025-0001 left-pad@1.0.0
  [high] sca: CVE-2025-0002 openssl@3.0.1
게이트 판정 상세: https://portal.example.com/projects/<project>/gate-verdicts/<verdict>
예외 신청(sca 게이트의 탐지 결과): https://portal.example.com/projects/<project>?tab=devsecops&view=findings&gate_check=sca&gate_severity=critical,high
===================================
```

결과는 글자로 표시되므로 색 없이도 읽을 수 있습니다. 탐지 결과는 판정을 저장할 때
읽으므로 나중에 승인한 예외는 반영되지 않습니다. 링크는 포털의 `PORTAL_PUBLIC_URL`이
https 주소일 때만 나오고, 예외 신청 링크는 탐지 결과 상태 기능이 켜져 있을 때만
나옵니다. 신청 양식을 바로 여는 주소는 없습니다. GitHub Actions에서는 같은 내용이
단계 요약에도 들어갑니다.

글은 커밋 상태 설명, 머지 요청 코멘트와 마찬가지로 `HOST_TEXT_LANGUAGE`(`en` 또는
`ko`)로 작성합니다.

## 승인된 예외 {#exceptions}

조직의 [`gate_reflects_exceptions`](../reference/gate-result-checks.md#exceptions-in-gate)가
켜져 있으면 `gate`, 풀 리퀘스트나 머지 요청 코멘트,
[SARIF 문서](./github-actions.md#sarif-exceptions)가 같은 판정을 알립니다. 승인된 예외 때문에
`gate`가 세지 않은 critical 결과는 코멘트의 치명 건수와 권장 업그레이드 목록에서 빠지고,
코멘트에 그 건수가 적힙니다.

```text
- 승인된 예외로 해제되어 위 건수에서 뺀 결과: 1건
```

- 코멘트에는 건수만 적습니다. 풀 리퀘스트를 볼 수 있는 사람은 모두 코멘트를 읽으므로,
  예외의 사유와 승인자는 BomLens Portal에서 확인합니다.
- 다른 차단 사유(금지 라이선스, EPSS, KEV, 지원 종료, 불완전한 스캔, 악성 패키지)는
  그대로 게이트를 실패시킵니다. EPSS나 KEV 규칙이 막는 critical 결과는 예외가 있어도
  풀리지 않습니다. 건수와 문서에 그대로 남고, 사유에
  `1 critical CVE has an exception but EPSS or KEV still blocks it`이라고 적힙니다.
- critical보다 낮은 결과는 예외가 있어도 건수에 남습니다. `gate`가 원래 막지 않던
  결과입니다.
- 예외가 철회되거나 마지막 날이 지나면 다음 요청부터 그 결과를 다시 셉니다. 이미 게시한
  코멘트는 파이프라인을 다시 실행할 때 바뀝니다.
- 설정을 켰든 껐든 코멘트와 문서의 critical 결과가 `gate`의 건수보다 많을 수 있습니다.
  `gate`는 `GATE_REACHABLE_CRITICAL_ONLY`가 켜져 있으면 도달할 수 없다고 확인된 critical
  결과를 세지 않고, `DEPENDENCY_SCOPE_EXCLUDED_ENABLED`가 켜져 있으면 엔진이
  `scope: excluded`로 표시한 Go 모듈의 critical 결과를 세지 않습니다. 두 경우 모두
  코멘트의 치명 건수와 문서에는 남으며, 예외로 풀린 건수에는 들어가지 않습니다.
- 같은 결과가 풀 리퀘스트와 기본 브랜치에서 다르게 보일 수 있습니다. 경로 패턴
  예외(`path_pattern`)는 프로젝트의 현재 스캔에서만 결과를 풉니다. 기본 브랜치를 스캔한
  적이 있으면 그 브랜치의 가장 최근 스캔이 현재 스캔입니다. 이때 기본 브랜치의 문서에서는
  결과가 빠지지만, 풀 리퀘스트에서는 `gate`가 그 결과를 세고 코멘트와 문서에도 남습니다.
  그래서 코드 호스트가 풀 리퀘스트에 새 경보로 표시할 수 있습니다. 결과 하나를 지정한
  예외는 양쪽에 모두 적용됩니다.

이 설정은 조직마다 다릅니다. 0.32.0부터 만든 조직은 켜져 있고, 그 전에 만든 조직은 슈퍼
관리자가 [켤 때까지](../reference/check-policies-api.md#turn-on-gate-exceptions) 꺼져
있습니다. 꺼져 있는 동안 코멘트와 SARIF 문서는 이전처럼 풀린 결과도 셉니다.

## 어느 커밋에 게시하나 {#which-commit}

코드 호스트는 파이프라인이 빌드한 커밋에서 상태를 찾으므로, 상태도 그 커밋에
게시합니다.

- GitLab: `CI_COMMIT_SHA`입니다. 병합 결과 파이프라인에서는 소스 브랜치 헤드가
  아니라 병합 결과 커밋입니다. 커밋 상태 모드에서는 SARIF 업로드 잡도 같은
  커밋을 기록합니다. 종료 코드 모드에서는 `TRUSTEDOSS_UPLOAD_BUILT_COMMIT: "true"`로
  같게 할 수 있습니다(기본값은 꺼짐).
- GitHub: 풀 리퀘스트의 헤드 커밋이나 푸시한 커밋입니다. 다른 커밋을 쓰려면
  `commit-sha`를 지정합니다. 풀 리퀘스트 병합 ref의 커밋은 쓰지 않습니다. 그
  커밋에 게시한 상태는 풀 리퀘스트에 보이지 않기 때문입니다.

값은 16진수 40자나 64자의 전체 커밋 id여야 합니다. 그 밖의 값이면 첫 요청을
보내기 전에 잡이 멈춥니다. 컨테이너 스캔은 커밋을 체크아웃하지 않으므로 커밋에
고정하지 않으며, 이때 판정 요청은 스캔을 지정하지 않고 커밋만 보냅니다.

### GitLab 병합 결과 파이프라인 {#merged-results}

0.31.1부터 병합 결과 파이프라인과 병합 트레인에서도 커밋 상태 모드나
`TRUSTEDOSS_PIN_COMMIT: "true"`로 소스 스캔을 커밋에 고정할 수 있습니다. 이 커밋은
어느 브랜치에도 없으므로 포털이 병합 요청과 대조해 확인합니다
([조건](../reference/commit-pinned-scans.md#merged-results)). 템플릿을 다시 복사하십시오.
이전 사본은 병합 결과 커밋이라는 사실을 보내지 않으므로 스캔이
`the requested commit ... is not on <branch>`로 실패합니다.

어느 한쪽 브랜치가 바뀌면 GitLab이 병합 결과 커밋을 새로 만듭니다. 이때는 잡을 다시
실행해도 실패하므로 병합 요청의 파이프라인을 새로 시작하십시오.

## 판정이 정해질 때까지 기다리기 {#waiting}

`block` 모드인 게이트가 아직 끝나지 않은 실행을 기다리면 판정은 대기 중
(pending)입니다. 그 커밋에
[완료된 스캔이나 업로드가 없고](../reference/gate-verdicts-api.md#status) 실패한 `block`
게이트도 없을 때도 대기 중입니다. 그러면 잡은 판정이 정해질 때까지 `TRUSTEDOSS_POLL_INTERVAL`초
(Action에서는 `poll-interval-seconds`)마다 다시 요청하며, 최대
`TRUSTEDOSS_VERDICT_TIMEOUT`초(`verdict-timeout-seconds`, 기본 600)까지
기다립니다. 같은 커밋의 다른 판정을 쓰는 중이라는 답(409)이나 요청 한도에
걸렸다는 답(429)을 받아도 같은 한도 안에서 기다렸다가 다시 요청합니다. 답이
오지 않는 요청은 남은 시간(요청 하나에 최대 60초)이 지나면 끊고, 마지막 대기는
줄여서 한도 시점에 한 번 더 요청합니다. 시간이
다 되면 설정 이름을 알려 주는 메시지와 함께 잡이 실패하고, 커밋 상태는 대기
중으로 남습니다.

## 종료 코드 {#exit-codes}

| 모드 | 상황 | 종료 코드 |
|---|---|---|
| `exit_code` | 게이트 통과 | 0 |
| `exit_code` | 게이트 실패 | 1 |
| `exit_code` | 게이트 실패, fail-on-gate가 false | 0 |
| `exit_code` | 포털이 게이트 요청에 오류로 답함 | 1 |
| `status` | 커밋 상태 게시, 판정은 통과 | 0 |
| `status` | 커밋 상태 게시, 판정은 실패 | 0 |
| `status` | 판정은 저장했지만 커밋 상태를 게시하지 못함 | 1 |
| `status` | 기다리는 시간이 끝날 때까지 게이트가 실행 중 | 1 |
| `status` | 포털에 연결할 수 없음 | 1 |
| `status` | 포털에서 게이트 판정이 꺼져 있음 | 1 |
| `status` | 커밋 id가 올바르지 않음 | 1 |
| `status` | 대기 한도나 요청 간격이 올바르지 않음 | 1 |
| `exit_code` | 커밋 id가 올바르지 않고 고정이 켜져 있음 | 1 |
| `exit_code` | 커밋 id가 올바르지 않고 고정이 꺼져 있음 | 0 |
| 둘 다 | 게이트 모드가 올바르지 않음 | 1 |

Action에서는 첫 모드를 `exit-code`로 쓰고, fail-on-gate는 `fail-on-gate`
입력입니다. GitLab 템플릿에서는 `TRUSTEDOSS_FAIL_ON_GATE`입니다.
고정은 GitLab의 `TRUSTEDOSS_PIN_COMMIT`, Action의 `pin-commit`입니다
([아래](#pinning) 참고). 고정이 꺼져 있으면 종료 코드 모드는 커밋 id를 읽지
않습니다. 대기 한도는 `TRUSTEDOSS_VERDICT_TIMEOUT`(최대 5자리), 요청 간격은
`TRUSTEDOSS_POLL_INTERVAL`(최대 4자리, 300초보다 길게 잡아도 300초마다 요청)이며,
Action에서는 `verdict-timeout-seconds`와 `poll-interval-seconds`입니다.

저장소를 체크아웃한 곳에서 이 표를 템플릿과 대조하려면 저장소 루트에서 다음을
실행합니다(PyYAML이 있는 Python 3, bash, dash, curl, jq가 필요합니다).

<!-- docs-uat: id=ci-gate-mode-exit-codes kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
python3 tools/ci-exit-codes/check.py docs-site/docs/ci-integration/gate-mode.md
```

## 커밋 상태 모드 없이 스캔만 커밋에 고정하기 {#pinning}

GitLab 템플릿과 Jenkins 예시의 `TRUSTEDOSS_PIN_COMMIT: "true"`, Action의
`pin-commit: 'true'`를 쓰면 종료 코드 모드의 스캔도 브랜치의 최신 상태 대신
파이프라인이 빌드한 커밋을 정확히 체크아웃합니다. 포털에
`COMMIT_PINNED_SCANS_ENABLED`가 켜져 있어야 합니다. Jenkins에서는 그 커밋이
`GIT_COMMIT`입니다. 대상 브랜치를 로컬에서 병합하는 풀 리퀘스트 빌드는 코드
호스트에 없는 커밋을 만들어 포털이 가져올 수 없으므로, 이 설정을 켤 때는 풀
리퀘스트 자체의 리비전을 빌드하세요.

0.31.1부터 그 릴리스의 템플릿, 예시, Action을 쓰면 게이트는 ref의 최신 결과가 아니라
방금 실행한 스캔을 id와 커밋으로 지정해 판정합니다. Action의 `sarif-file`도 같은 스캔의 결과를 담습니다. 같은 커밋을
나중에 시작한 스캔이 먼저 끝나면 `GATE_CHECKS_ENABLED`를 켠 포털이 이전 스캔을 422로 거절해 잡이
실패합니다. 이때는 잡을 다시 실행합니다.

이 요청은 업로드한 SARIF 결과의 게이트도 같은 커밋으로 읽으므로, GitLab 병합 결과
파이프라인에서는 `TRUSTEDOSS_UPLOAD_BUILT_COMMIT: "true"`도 함께 설정합니다. 설정하지
않으면 업로드 잡이 소스 브랜치 헤드를 기록해 그 게이트가 실행 없음으로 표시됩니다.
