---
id: merge-gate-operations
title: 병합 게이트 운영
description: 게이트별 정책과 커밋 상태를 순서대로 켜고, GitHub와 GitLab에서 상태를 필수로 지정하고, 게이트를 관찰에서 차단으로 옮기고, 긴급 병합을 처리합니다.
sidebar_label: 병합 게이트 운영
---

# 병합 게이트 운영

:::note 대상 독자
병합 게이트를 켜는 슈퍼 관리자와 코드 호스트의 저장소 설정을 맡는 사람을 위한
문서입니다. 개발자 관점의 게이트 설명은
[병합 게이트와 게이트 판정](../user-guide/merge-gates.md)에 있습니다.
:::

병합이 막히려면 세 가지가 함께 갖춰져야 합니다. 포털이 커밋을 판정하고, 판정을 커밋
상태로 게시하고, 코드 호스트가 그 상태를 **필수로 요구**해야 합니다. 세 번째가
없으면 상태는 표시만 되고 병합은 허용됩니다.

## 설정을 켜는 순서 {#switches}

앞의 세 설정은 0.32.0부터 기본으로 켜져 있고, 나머지는 꺼져 있습니다. 아래 순서로 켜고,
바꿀 때마다 백엔드, 작업자, beat 프로세스를 다시 시작합니다. Helm을 쓰면 두 번째 열의 값을 사용합니다.

| 설정 | Helm 값 | 켜지는 것 | 필요한 것 |
|---|---|---|---|
| 1. `VCS_CONNECTIONS_ENABLED` | `env.vcsConnections` | [코드 호스트 연결](./vcs-connections.md). 0.32.0부터 기본으로 켜져 있음 | 토큰이나 GitHub App. 상태가 판정 화면으로 연결되도록 `PORTAL_PUBLIC_URL`(`env.portalPublicUrl`)에 포털의 https 주소를 지정합니다 |
| 2. `CHECK_POLICIES_WRITE_ENABLED`와 `CHANGE_REQUESTS_ENABLED` | `env.checkPoliciesWrite`, `env.changeRequests` | [게이트별 정책](../reference/check-policies-api.md)과 완화 변경의 승인. 0.32.0부터 기본으로 켜져 있습니다 | 그룹마다 관리자 두 명, 또는 슈퍼 관리자 두 명. 0.32.0부터 만든 조직은 [처음부터 승인을 요구합니다](../installation/upgrade.md#policy-change-approval) |
| 3. `GATE_CHECKS_ENABLED` | `env.gateChecks` | `gate-result`의 게이트별 결과와 [관찰 건수](../reference/gate-result-checks.md#observation-counts). 0.32.0부터 기본으로 켜져 있습니다 | 없음 |
| 4. `COMMIT_PINNED_SCANS_ENABLED` | `env.commitPinnedScans` | CI가 빌드한 커밋 그대로의 스캔 | 없음 |
| 5. `GATE_VERDICTS_ENABLED` | `env.gateVerdicts` | [판정과 커밋 상태](../reference/gate-verdicts-api.md) | 필수: beat 작업 `trustedoss.gate_verdict_repost`(기본 일정에 포함. 없으면 설정은 꺼진 것으로 다루고 로그에 `config.gate_verdicts_without_repost`가 남습니다). 권장: 상태를 게시하려면 1(없으면 판정은 저장되고 `posted: false`로 답합니다), 커밋을 고정하려면 4(CI의 커밋 상태 모드에 필요합니다) |
| 6. `COMMIT_STATUS_PENDING_ENABLED` | `env.commitStatusPending` | 파이프라인 시작 때 [대기 상태](./commit-status-guard.md) | 설정 5, beat 작업 `trustedoss.commit_status_guard`, 프로젝트별 웹훅 |
| 7. `COMMIT_STATUS_FORGERY_CHECK_ENABLED` | `env.commitStatusForgeryCheck` | 5분마다 [위조 검사](./commit-status-guard.md#forgery) | 설정 5와 같은 guard 작업 |

`HOST_TEXT_LANGUAGE`(`en`, `ko`)는 상태 설명, 머지 요청 코멘트, 작업 로그 요약의
언어를 정합니다. 예외에는 `SECURITY_FINDING_STATES_ENABLED`가 필요하며 기본적으로
켜져 있습니다.

## 코드 호스트 연결 {#connections}

[코드 호스트 연결](./vcs-connections.md)을 등록해 상태를 게시할 프로젝트의 그룹에
연결하거나, GitHub App 자격 증명에 게시를 허용합니다. 그런 다음 확인합니다.

- 연결마다 `allowed_namespaces`를 지정해 토큰이 의도한 저장소에만 쓰도록 합니다.
- 연결에는 사람도 CI 잡도 쓰지 않는 계정을 사용합니다. 위조 검사는 상태를 쓴
  계정으로 포털의 상태를 구분합니다.
- 프로젝트의 **설정** 탭을 열어 봅니다. 어느 연결이 상태를 게시하는지, 게시하지
  못하면 이유가 무엇인지 알려 줍니다. 호스트에는 접속하지 않습니다. 대기 상태를 켜면
  마지막 파이프라인 웹훅이 도착한 때도 알려 주며, 관리자 상태 화면의
  **파이프라인 웹훅** 패널이 전달이 멈춘 프로젝트를 보여 줍니다
  ([자세히](./commit-status-guard.md#webhook-disabled)).

환경 변수 토큰 `GITHUB_TOKEN`, `GITLAB_TOKEN`은 머지 요청 코멘트를 계속 게시하지만
커밋 상태는 게시하지 않습니다. 이 토큰은 0.32.0부터 폐기 예정입니다
([자세히](./vcs-connections.md#deployment-default)).

## 호스트에서 상태를 필수로 지정하기 {#require}

먼저 판정을 한 번 게시해 상태가 생기게 합니다. CI 잡을
[커밋 상태 모드](../ci-integration/gate-mode.md)로 실행하거나
[전환 절차 3번](#rollout)의 단계를 추가합니다. 상태를 필수로 지정하기 전까지 커밋
상태 모드의 잡은 아무것도 막지 않으므로, 그동안은 종료 코드 잡을 둡니다. 상태 이름은
`bomlens-portal/<project-slug>`이며, 정확한 이름은 판정 응답의 `status_name`과 커밋
화면에 있습니다.

### GitHub {#require-github}

1. 저장소의 **Settings > Rules > Rulesets**를 엽니다(브랜치 보호 규칙은
   **Settings > Branches**).
2. 대상 브랜치의 규칙을 선택하거나 새로 만듭니다.
3. **Require status checks to pass**를 켜고 `bomlens-portal/<project-slug>`를
   추가합니다. GitHub의 검색에는 저장소에서 최근에 보고된 이름만 나옵니다.
4. 포털이 GitHub App으로 게시하면 필수 검사의 예상 출처를 그 앱으로 고정합니다.
   고정하지 않으면 같은 이름의 check run이 요구를 충족하며, 포털은 이를 보고할 수는
   있어도 바꿀 수는 없습니다([한계](./commit-status-guard.md#limits)).
5. 규칙을 우회할 수 있는 사람을 정합니다. 관리자가 우회할 수 있으면 관리자에게는
   규칙이 적용되지 않습니다.

저장소 하나에 프로젝트가 여럿이면 프로젝트마다 필수 상태를 따로 지정해야 합니다.

### GitLab {#require-gitlab}

1. 프로젝트의 **Settings > Merge requests**를 엽니다.
2. **Merge checks**에서 **Pipelines must succeed**를 켭니다.
3. **Skipped pipelines are considered successful**을 끕니다.
4. `COMMIT_STATUS_PENDING_ENABLED`를 켜고
   [파이프라인 웹훅](./commit-status-guard.md#webhooks-gitlab)을 추가합니다.

GitLab에는 필수 상태 이름 목록이 없습니다. 외부 상태는 파이프라인의 한 항목이 되어
`failed`나 `pending`이면 병합이 막히지만, 포털 상태가 **없이** 성공한 파이프라인은
병합할 수 있습니다. 판정을 요청하는 잡을 지우면 4번의 대기 상태만이 병합을 계속
막습니다. GitLab은 전달이 계속 실패하는 웹훅을 비활성화하며, 그 뒤에는 대기 상태가
게시되지 않습니다.
[GitLab이 전송을 멈출 때](./commit-status-guard.md#webhook-disabled)를 참고하세요.

### 필수 상태가 없을 때 {#without-required}

| 빠진 것 | 결과 |
|---|---|
| GitHub에 필수 상태 검사 없음 | 상태는 실패로 보이지만 병합 버튼은 사용할 수 있습니다 |
| GitLab에서 "Pipelines must succeed"가 꺼짐 | 마찬가지로 실패 상태가 병합을 막지 않습니다 |
| GitHub 필수 검사에 예상 출처 미지정 | 상태 이름과 같은 check run이 요구를 충족합니다 |
| GitLab에 대기 웹훅이 없거나 GitLab이 웹훅을 비활성화함 | 판정 잡을 지우면 성공한 파이프라인이 병합됩니다 |
| 위 설정 없이 상태 모드 | 아무것도 막지 않습니다. CI 잡은 판정과 관계없이 0으로 끝납니다 |

## 관찰에서 차단으로 {#rollout}

이 릴리스에서는 SCA 게이트만 커밋 상태를 바꿀 수 있습니다
([이유](../user-guide/merge-gates.md#two-ways)). 관찰 건수는 여섯 게이트를 모두
보여 주며 `observe`나 `warn`으로 실행한 커밋만 세므로, 판정이 저장되기 전에는
0입니다.

1. 종료 코드 잡은 그대로 둡니다. `gate`는 게이트별 정책을 읽지 않으므로, 아래에서
   정책을 바꿔도 이전처럼 계속 막습니다.
2. 슈퍼 관리자가 **정책** 화면에서 **조직**의 SCA 게이트를 `observe`나 `warn`으로
   바꿉니다. SCA는 기본이 `block`이고 조직 행이 모든 그룹의 하한이라, 그룹이 혼자
   관찰로 낮출 수 없습니다. 하한을 낮추는 변경이므로 두 번째 슈퍼 관리자가 필요할 수
   있습니다.
3. 상태를 필수로 지정하지 않은 채 커밋 판정을 저장합니다. 스캔 뒤에
   [`POST gate-verdicts`](../reference/gate-verdicts-api.md#request)를 부르는 CI 단계를
   추가합니다. 게이트가 요청에 적은 커밋을 판정하도록 스캔을 커밋에
   고정합니다(`TRUSTEDOSS_PIN_COMMIT: "true"`, Action은 `pin-commit: 'true'`). GitLab 병합 결과 파이프라인에서
   종료 코드 모드의 업로드 잡은 원본 브랜치의 헤드를 기록하므로, 업로드 게이트는
   병합 결과 커밋에 실행이 없는 것으로 나옵니다. `TRUSTEDOSS_UPLOAD_BUILT_COMMIT: "true"`도
   설정하면 병합 결과 커밋을 기록합니다. 이 파이프라인에서 소스 스캔을 커밋에 고정하려면
   0.31.1과 그 릴리스의 템플릿이 필요합니다
   ([자세히](../ci-integration/gate-mode.md#merged-results)).
4. 몇 주 뒤 **정책** 화면이나
   [`observation-counts`](../reference/gate-result-checks.md#observation-counts)에서
   건수를 읽습니다. `would_block_commits`가 `block`이었다면 막혔을 커밋 수입니다.
   그 결과를 먼저 고치거나 예외 처리합니다.
5. 그룹 하나의 SCA 게이트를 `block`으로 올립니다(그룹은 조직보다 엄격할 수
   있습니다).
6. 종료 코드 잡과 3번의 단계를 그대로 둔 채 호스트에서 상태를 필수로 지정합니다.
   그러면 파이프라인마다 판정이 게시되고, 종료 코드 잡도 계속 막습니다. 아직 판정이
   없는 커밋의 변경은 파이프라인을 다시 실행할 때까지 막힙니다.
7. 상태를 필수로 지정한 뒤에만 그 그룹의 잡을 커밋 상태 모드로 전환하고 추가한
   단계를 없앱니다. 커밋 상태 모드의 잡은 게이트가 실패해도 0으로 끝나므로, 상태를
   필수로 지정하기 전에 전환하면 아무것도 막지 않습니다.
8. 다음 그룹에 반복합니다. 모든 그룹이 차단하면 조직의 SCA 게이트를 `block`으로
   되돌려, 새 그룹도 차단으로 시작하게 합니다.

`warn`은 상태를 `success`로 두고 설명에 `Warning:`을 붙입니다(`HOST_TEXT_LANGUAGE=ko`면
`경고:`).

## 긴급 병합 {#emergency}

아래 순서로 시도하고, 처음 되는 방법에서 멈춥니다.

1. **결과를 고치거나 받아들입니다.** 취약점 탭의 상태 변경이나, 다른 팀 관리자가
   승인한 [예외](../user-guide/merge-gates.md#request-exception)는 파이프라인을 새로
   돌리지 않아도 새 상태를 게시합니다. 예외는 그 결과 하나만 뺍니다. 금지 라이선스
   같은 다른 차단 사유가 남아 있으면 새 상태도 `failed`이고, 상태 설명과 판정 화면이
   그 사유를 알려 줍니다. 3단계로 넘어가기 전에 판정 화면을 확인하세요.
2. **판정을 다시 요청합니다.** 상태가 `pending`에 멈췄거나 게시에 실패했으면 판정을
   요청하는 CI 잡을 다시 실행합니다. 판정 화면에 전달 상태가 나옵니다.
3. **호스트의 요구를 잠시 풉니다.** 병합한 뒤 바로 되돌립니다. GitHub에서는 규칙이
   이미 허용한 우회를 쓰거나 필수 검사에서 상태를 뺍니다. GitLab에서는 Maintainer가
   **Pipelines must succeed**를 껐다가 다시 켭니다. 포털은 이 작업을 볼 수 없으므로
   누가, 왜, 어느 변경에 했는지를 티켓 시스템에 기록합니다. 호스트는 자체 감사 로그를
   남깁니다.

게이트 이름으로 `success`를 직접 게시하지 마세요. 위조 검사가 켜져 있으면 포털이 다음
검사에서 되돌리고 팀 관리자에게 알립니다. `GATE_VERDICTS_ENABLED`를 끄는 것도 우회가 아닙니다. 마지막
상태가 호스트에 남고 필수 지정도 그대로입니다.

## 끄는 순서 {#rollback}

1. 종료 코드 잡을 되살리고, 필수 상태가 계속 도착하도록 판정 게시는 유지합니다
   ([전환 절차 3번](#rollout)의 단계).
2. 호스트의 필수 상태 지정을 없앱니다.
3. 판정 단계를 없앤 뒤 설정을 끕니다.

순서를 바꾸면 한동안 아무것도 막지 않거나, 갱신되지 않는 상태 때문에 커밋이 막힌 채로
남습니다.

## 현재 버전의 기본값 확인 {#defaults}

실행 누락은 모든 게이트에서 기본적으로 실패이고, `block`으로 시작하는 것은 SCA
게이트뿐입니다. 개발용 체크아웃에서 아래 명령은 그렇다면 아무것도 출력하지 않고
0으로 끝납니다.

<!-- docs-uat: id=merge-gate-missing-run-default kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
docker-compose -f docker-compose.dev.yml exec backend python -c "from services.security_check_policy import BUILT_IN_DEFAULTS as d, COMMIT_STATUS_OBSERVE_ONLY as o; assert {v.missing_run_mode for v in d.values()} == {'failed'}; assert [c for c, v in d.items() if v.enforcement_mode == 'block'] == ['sca']; assert set(o) == set(d) - {'sca'}"
```

대기 상태 설정이 꺼져 있으면 앱 웹훅은 404로 답합니다.

<!-- docs-uat: id=merge-gate-pending-off-404 kind=api method=POST url=/v1/webhooks/github-app expect=status:404 tier=nightly -->
- 기본 설정에서 `/v1/webhooks/github-app`에 `POST`하면 404로 답합니다.

## 함께 보기

- [결과 관리 위협 모델](./findings-workflow-threat-model.md#gate-verdicts)
- [코드 호스트 연결](./vcs-connections.md)
- [대기 상태와 위조 경고](./commit-status-guard.md)
- [커밋 상태 모드](../ci-integration/gate-mode.md)
