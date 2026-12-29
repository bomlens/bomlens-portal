---
id: notifications
title: 알림
description: 스캔·게이트·CVE·SLA·승인 이벤트에 대한 인앱·이메일·Slack·Teams 알림을 읽고, 설정하고, 무음 처리합니다.
sidebar_label: 알림
---

# 알림

<!-- docs-uat: id=notifications-login kind=ui harness=login(dev@demo.trustedoss.dev,DemoTest2026!) tier=nightly -->
알림 시스템은 관심 있는 프로젝트의 이벤트를 알려 줍니다. 예약 스캔의 완료와 실패, 내가 올린 승인 요청의 결정, 조치 기한을 넘긴 결과, 새로 공개된 악성 패키지 권고, [트리거](#트리거)에 나열한 보안 검사 이벤트입니다. 알림은 **네 채널**(인앱·이메일·Slack·Microsoft Teams)로 나가며, 어떤 채널로 받을지는 전역으로 정합니다. 현재 어떤 이벤트가 어느 채널로 가는지는 [채널별로 보내는 알림](#channels-today)에 정리했습니다.

:::note 대상 독자
로그인된 모든 사용자. 다른 사람에게 새 CVE를 메일로 알리는 라우팅 규칙에는 화면이 없고 팀 관리자가 API로 씁니다([규칙 쓰기](#writing-a-rule)). 헤더 종 아이콘과 `/notifications` 페이지는 모든 역할에 표시됩니다. 운영자는 [환경 변수](../reference/env-variables.md)에 나온 `SMTP_*`, `SLACK_WEBHOOK_URL`, `TEAMS_WEBHOOK_URL` 설정으로 전송 경로를 구성합니다. 알림은 180일 뒤 삭제됩니다(`NOTIFICATION_RETENTION_DAYS`).
:::

:::note
트리거 목록의 모든 항목에 발송 코드가 있는 것은 아닙니다. [트리거](#트리거) 표에서
각 항목이 언제 발송되고 언제 발송되지 않는지 확인하세요. 직접 시작한 스캔은
알림을 보내지 않으며, 진행 상황은 스캔 화면에서 봅니다.
:::

## 헤더 종 아이콘

모든 페이지의 헤더 우측 상단에 종 아이콘이 있습니다. 배지는 **읽지 않은** 인앱 알림 수를 표시합니다.

- 0 — 배지 없음.
- 1–99 — 정확한 개수.
- 100+ — 레이아웃이 깨지지 않도록 <strong>99+</strong>로 상한 처리.

![헤더 종과 읽지 않은 카운트 배지 — 종 우상단의 빨간 원이 현재 읽지 않은 합계를 표시](/img/screenshots/user-notifications-bell.png)

종을 클릭하면 **`/notifications`** 인박스로 곧장 이동합니다. 현재 릴리스에서는 종에 드롭다운 미리보기가 노출되지 않습니다 — [이 릴리스에 없는 것](#roadmap) 참고.

## `/notifications` 인박스

`/notifications`는 본인이 받은 모든 알림 목록입니다(최신순). 20개 단위로 한 페이지씩 로드되며, 하단의 **이전** / **다음** 컨트롤로 이력을 탐색합니다.

![/notifications의 알림 인박스: 읽지 않은 알림 세 행, 읽지 않은 항목만 보기, 모두 읽음 표시, 수신 설정](/img/screenshots/user-notifications-inbox.png)

각 행은 다음을 표시합니다.

- **제목** - 읽지 않은 동안 굵게.
- **본문** - 한두 줄.
- **종류 아이콘**: 알림의 종류(스캔, 승인, 보안 등)를 나타내며 전달 채널을 뜻하지 않습니다.
- **타임스탬프** — 호버 시 절대시각, 평소에는 상대시각.
- **읽음 처리** — 행의 어디든 클릭하면 읽음 처리되며 행이 흐리게 표시됩니다.
- **열기** — 클릭하면 원본 리소스로 이동하며 도중에 읽음 처리됩니다.

일괄 동작: **모두 읽음 표시**는 보이는 페이지만이 아니라 읽지 않은 알림 전체를 읽음으로 바꿉니다.

제목과 본문은 포털에서 고른 언어로 표시됩니다. 알림은 어떤 메시지인지와
그 안에 들어갈 값(프로젝트 이름, 건수, 날짜)을 함께 저장하고, 화면이 이를
영어나 한국어 문장으로 만들며 날짜도 사용하는 언어 형식으로 보여 줍니다.
이번 릴리스 이전에 저장된 알림과 현재 버전이 아직 모르는 메시지는 저장된
영어 문장 그대로 표시됩니다.

<span id="환경설정"></span>

## 알림 채널 {#preferences}

인박스 아래의 **알림 채널** 섹션에는 **전역·채널별** 토글 4개가 있습니다. 선택은 모든 트리거에 동일하게 적용됩니다 — 현재 릴리스에서는 트리거별 매트릭스가 없습니다([이 릴리스에 없는 것](#roadmap) 참고).

![알림 환경설정 — 이메일·Slack·Teams 채널 토글과 항상 켜진 인앱 행 — KO locale](/img/screenshots/user-notifications-prefs-ko.png)

| 채널 | 기본값 | 비고 |
|---|---|---|
| 인앱 | 켜짐 | 폴백 채널. 끌 수 없습니다. |
| 이메일 | 켜짐(운영 알림만) | 운영자가 `SMTP_*`를 구성해야 동작합니다. 슈퍼 관리자는 이 스위치로 [운영 알림](../admin-guide/alerting.md#operator-alerts)을 계정의 이메일 주소로 받을지 정합니다. 다른 개인 알림은 계정 주소로 보내지 않으며, 나머지 이메일은 [라우팅 규칙](#routing-rules)이 추가한 주소로만 갑니다. [채널별로 보내는 알림](#channels-today)을 참고하세요. |
| Slack | 꺼짐 | `SLACK_WEBHOOK_URL` 구성 필요. |
| Teams | 꺼짐 | `TEAMS_WEBHOOK_URL` 구성 필요. |

### 새 Critical·High CVE를 받는 방법 {#new-cve-alerts}

재매칭이 찾은 새 Critical·High CVE는 내 알림함으로 오지 않습니다. 다음 방법 가운데 하나로 받습니다.

| 방법 | 설정하는 사람 | 받는 곳 |
|---|---|---|
| Slack 또는 Teams 메시지 | 운영자가 `.env`에 `SLACK_WEBHOOK_URL` 또는 `TEAMS_WEBHOOK_URL`을 설정합니다 | 웹훅의 채널. 웹훅 하나가 배포 전체를 맡습니다 |
| 이메일 | 팀 관리자가 종류에 `new_critical_cve`를 적고(0.31.1부터, 그 전 버전은 종류 목록 없이) 이메일 채널과 주소를 지정한 [라우팅 규칙](#writing-a-rule)을 씁니다 | 규칙에 적은 주소 |
| 포털 안 | 보내는 것이 없습니다. 프로젝트의 **취약점** 탭이나 [대시보드](./dashboard.md)를 엽니다 | 화면 |

### 채널별로 보내는 알림 {#channels-today}

| 채널 | 현재 보내는 것 |
|---|---|
| 인앱 | [트리거](#트리거) 표에서 발송 코드가 있는 모든 알림. |
| 이메일 | 비밀번호 재설정 메일, 그리고 [라우팅 규칙](#routing-rules)이 관리자가 추가한 주소로 보내는 메일입니다. 규칙에 주소와 함께 이메일 채널도 추가해야 합니다. `scan_completed`, 재매칭이 찾은 새 Critical·High CVE(0.31.1부터 `new_critical_cve`), 웹훅 재시도 소진(`webhook_capacity_retry_exhausted`)이 해당합니다. 슈퍼 관리자에게는 [운영 알림](../admin-guide/alerting.md#operator-alerts)(`operator_alert`)도 계정의 이메일 주소로 보냅니다. 그 밖의 개인 알림은 그 주소로 보내지 않습니다. |
| Slack, Teams | 내가 올린 승인 요청의 결정(`approval_state_changed`, 해당 채널 스위치가 켜져 있을 때), 재매칭이 찾은 새 Critical·High CVE(개인이 아니라 배포에 설정한 웹훅으로), 운영자에게 보내는 메시지(스캔 큐 적체, 웹훅 재시도 소진, Trivy DB 갱신 실패, 그리고 디스크, 백업, 감사 로그 내보내기, 예약 작업을 알리는 `operator_alert`). 라우팅 규칙으로 `scan_completed` 같은 메시지를 더할 수 있습니다. |

라우팅 규칙은 프로젝트가 있는 이벤트에만, 그리고 외부 채널용 문안이 있는 종류에만 적용됩니다. `scan_failed`와 `vuln_sla_breach`는 규칙이 맞아도 인앱에만 남습니다.

스위치는 바꾸는 즉시 저장되며 저장 버튼은 따로 없습니다. 저장하는 동안에는
스위치를 잠시 바꿀 수 없고 섹션 아래에 <strong>저장 중…</strong>이 표시됩니다. 저장에
실패하면 스위치가 저장된 값으로 돌아가고 스위치 위에 오류가 표시됩니다.
다시 바꾸면 저장을 다시 시도합니다.

## 라우팅 규칙: 누가 더 받는지 {#routing-rules}

개인 설정은 내가 무엇을 받을지를 정합니다. 라우팅 규칙은 그 밖에 누가 더
받을지를 정하고, 받는 사람이 아니라 관리자가 씁니다. 조직이 실제로 갖고 있는
규칙은 대개 이런 모양입니다. "심각도 critical 발견은 보안팀도 받는다",
"이 프로젝트의 스캔이 끝나면 release@ 로도 보낸다".

규칙은 조건과 대상으로 이루어집니다. 조건은 모두 선택이고, 비워 두면 전부
해당합니다.

- **종류** — 어떤 트리거를 대상으로 할지. 비우면 전부입니다.
- **최소 심각도** — 그 심각도와 그보다 심한 것. 심각도를 명시한 규칙은
  심각도가 아예 없는 알림에는 발동하지 않습니다. "심각도 없음"은 낮은 값이
  아니라 답이 없는 상태이기 때문입니다.
- **프로젝트** — 프로젝트 하나. 규칙의 범위 안에 있는 프로젝트여야 합니다.

대상은 추가할 채널, 추가할 주소, 또는 둘 다입니다. 아무것도 지정하지 않은
규칙은 거부됩니다. 아무 일도 하지 않는 행은 나중에 고장 난 행으로 읽히기
때문입니다.

<!-- docs-uat: id=notification-rules-list-api kind=api auth=admin url=/v1/notification-rules/teams/${TEAM_ID} expect=status:200 tier=nightly -->
팀 관리자는 `POST /v1/notification-rules/teams/{team_id}`으로 자기 팀 규칙을
쓰고, 슈퍼 관리자는 `/v1/notification-rules/org/{organization_id}`으로 배포
전체 규칙을 씁니다. 조회는 팀 구성원 누구나 할 수 있습니다. 자신에게 무엇이
오는지는 바꾸지 못하더라도 볼 수 있어야 하기 때문입니다. 팀 목록에는 조직
규칙도 함께 나옵니다. 그 규칙도 이 팀에 적용되기 때문입니다.

:::note 규칙은 더할 뿐 빼지 않습니다
조건이 맞는 규칙은 모두 적용되고 결과는 합쳐집니다. 규칙으로 수신자를 빼거나
누군가 켜 둔 채널을 끌 수는 없습니다. 규칙으로 알림을 끌 수 있으면 알림이
아무 표시 없이 끊기는 사람이 생기고 그 이유를 알 방법이 없으므로, 규칙은 더하기만
합니다.

규칙을 하나도 쓰지 않으면 아무것도 달라지지 않습니다. 모든 알림이 지금까지와
똑같은 곳으로 갑니다.

:::

### 규칙 쓰기 {#writing-a-rule}

규칙을 만드는 화면은 없으므로 API를 씁니다. 규칙은 그 팀의 팀 관리자 또는 슈퍼 관리자(`group_admin` 이상)만 쓸 수 있고, 개발자는 팀 관리자에게 요청해야 합니다. `TEAM_ID`는 `GET /auth/me` 응답에서 그 팀의 `team_id`입니다. 필드는 `name`(필수, 200자 이하), `kinds`, `min_severity`, `project_id`, `channels`, `email_recipients`(최대 50개), `is_active`입니다. 알 수 없는 종류, 심각도, 채널은 `422`로 거절합니다. 규칙은 프로젝트 정보가 있는 이벤트에만 적용되므로 `approval_state_changed`, `malicious_detected` 같은 이벤트에는 닿지 않습니다. 0.31.1부터 새 CVE를 받으려면 `new_critical_cve`를 적습니다. `cve_detected`도 같은 이벤트를 뜻합니다. 그 전 버전은 `new_critical_cve`를 거절하므로 `kinds`를 생략하세요. 한 팀의 High 이상 새 CVE를 보안 팀에 메일로 보내는 예시입니다.

`<your-host>`를 포털의 주소로 바꾸십시오. `ACCESS_TOKEN`과 예시의 ID(`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`)는 [토큰과 ID 얻기](../reference/api-overview.md#get-a-token-and-ids)에서 얻습니다.

<!-- docs-uat: id=notifications-rule-create-api kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-token -->
```bash
curl -sS -X POST "https://<your-host>/v1/notification-rules/teams/${TEAM_ID}" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" -H 'Content-Type: application/json' \
  -d '{"name": "Security team: high CVEs", "kinds": ["new_critical_cve"], "min_severity": "high", "channels": ["email"], "email_recipients": ["security@example.com"]}'
```

규칙은 `DELETE /v1/notification-rules/{rule_id}`로 지웁니다(`204`).

## 종 아이콘은 얼마나 자주 갱신되나요? {#how-fresh-is-the-bell}
<span id="종-아이콘은-얼마나-신선한가"></span>


프론트엔드는 탭이 활성 상태인 동안 **60초마다** 읽지 않은 개수를 폴링합니다. 두 가지 최적화로 채널을 가볍게 유지합니다.

- 브라우저 탭이 **숨겨진 상태**일 때(Page Visibility API가 `hidden`을 보고하면) 폴링이 **일시 정지**되어 배터리·서버 대역을 아낍니다.
- 탭이 다시 포커스를 받으면 프론트엔드는 **즉시** 한 번 확인하므로 다음 60초 주기보다 먼저 배지가 갱신됩니다.

여러 포털 탭을 열어둔 경우 각자 독립적으로 폴링하지만 — 읽지 않음 상태는 서버가 정답이므로 카운트는 수렴합니다.

## 트리거

다음 트리거가 알림을 발생시킵니다.

| 트리거 | 발생 시점 |
|---|---|
| `scan_completed` | 프로젝트의 **예약** 스캔이 성공으로 끝났을 때. 프로젝트 팀의 모든 구성원이 받습니다. 직접 시작한 스캔이나 웹훅·CI가 시작한 스캔은 알림을 보내지 않습니다. |
| `scan_failed` | 프로젝트의 **예약** 스캔이 실패했을 때. 받는 사람과 제한은 `scan_completed`와 같습니다. |
| `cve_detected` | 발송하지 않습니다. 재매칭이 찾은 새 CVE는 알림함이 아니라 배포에 설정한 Slack·Teams 웹훅으로 갑니다. [재탐지](../admin-guide/vulnerability-data.md#re-detection)를 참고하세요. |
| `license_violation` | 발송하지 않습니다. 금지 라이선스는 프로젝트의 **컴플라이언스** 탭에 표시되고 빌드 게이트를 실패시킵니다. |
| `approval_pending` | 컴포넌트 승인 요청을 만들 때는 발송하지 않습니다. 검토자는 **승인** 화면에서 대기 중인 요청을 확인합니다. 이 종류는 사용자 익명화 요청이 만료될 때 쓰이며, 컴포넌트 승인과는 관계가 없습니다. |
| `approval_state_changed` | 내가 올린 컴포넌트 승인 요청이 승인되거나 거절됐을 때. 검토 단계로 옮기는 것은 알리지 않습니다. 스캔이 자동으로 만든 요청에는 요청자가 없어 결과를 알리는 사람이 없습니다. |
| `policy_gate_failed` | 발송하지 않습니다. CI 잡은 종료 코드로, 커밋 상태 모드에서는 커밋 상태로 게이트 실패를 알립니다. |
| `vuln_sla_breach` | 프로젝트의 현재 스캔에 있는 미해결 결과가 직전 일일 sweep(02:45 UTC) 이후 조치 SLA 기한을 넘김. 놓친 실행은 다음 실행이 최대 7일 전까지 채웁니다. 결과 관리 기능이 켜져 있는 동안(기본값) 기한 초과 알림은 대부분 `security_check`로 옵니다. [초과 알림](./vulnerability-deadlines.md#breach-alerts)을 참고하십시오. 알림은 프로젝트당 1건이며, 해당 프로젝트 취약점 탭을 기한 초과로 미리 필터한 링크를 담습니다. 소유 팀의 활성 멤버 모두에게 전달됩니다. 보관된 프로젝트는 건너뜁니다. [조치 SLA와 경과시간 추적](./vulnerability-deadlines.md#sla) 참고. |
| `malicious_detected` | 프로젝트 최신 성공 스캔에 이미 들어 있던 컴포넌트가 새로 나온 악성 패키지 권고에서 지목됨(주간 재확인, 일요일 02:40 UTC). 아무도 지난 릴리스를 다시 스캔하지 않으므로 스캔으로는 나오지 않는 결과입니다. 소유 팀의 모든 멤버에게 전달합니다. 버전 올리기로 끝낼 일이 아니라 사고로 다루십시오 — 배포된 산출물 자체가 공격이므로 해당 패키지를 제거하고 빌드가 접근할 수 있었던 자격 증명을 모두 교체해야 합니다. [악성 패키지](./components-and-licenses.md#known-malicious-packages) 참고. |
| `security_check` | 보안 검사 업로드와 그 결과에 사람의 판단이 필요할 때 보냅니다. 근거 업로드 키가 곧 만료되거나 유효하지 않게 되었을 때, 해결이 보류되었을 때, 예외가 끝났을 때, 결과가 조치 기한을 넘겼을 때, 검사의 기준 출처가 바뀌었을 때입니다. 메시지별 내용과 받는 사람은 [보안 검사 알림](#security-check-notifications)에 있습니다. |
| `account_security` | 로그인 방식이 바뀌었을 때 보냅니다. 2단계 인증이 켜졌을 때, 새 복구 코드가 발급되었을 때, 관리자가 두 번째 인증 수단을 해제했을 때입니다. 해당 계정에 가며 프로필로 연결됩니다. 본인이 한 변경이 아니면 비밀번호를 바꾸고 관리자에게 알리십시오. |
| `change_request_decided` | 본인이 올린 변경 요청(정책, 서비스 연결, 그 밖의 보호된 설정)이 적용되거나 거절되거나 만료되었을 때 보냅니다. **승인** 화면으로 연결됩니다. |
| `commit_status_forged` | 포털이 아닌 계정이 프로젝트의 상태 이름으로 커밋 상태를 썼고, 포털이 자신의 상태를 다시 게시했을 때 보냅니다. 프로젝트의 팀 관리자에게 가며 프로젝트의 DevSecOps 탭으로 연결됩니다. |
| `exception_requested` | 누군가 [결과 예외](./devsecops-findings.md#exceptions-request)를 요청해 결정을 기다릴 때 보냅니다. 요청자가 결정할 팀 관리자를 지정했으면 그 사람에게만, 지정하지 않았으면 예외가 속한 그룹의 팀 관리자 모두에게 갑니다(그룹이 접근 권한을 아래로 물려주면 상위 그룹의 팀 관리자도 받습니다). 요청자에게는 보내지 않습니다. **승인** 화면으로 연결됩니다. |
| `exception_decided` | 내가 요청한 결과 예외가 승인되거나 거절되었을 때 보냅니다. 계정이 활성 상태이고 그 그룹을 아직 볼 수 있을 때만 받습니다. 승인 알림은 그 예외가 닿는 게이트 판정을 다시 매긴다는 것과, 금지 라이선스 같은 다른 차단 사유는 그대로 남는다는 것을 알려 줍니다. |
| `operator_alert` | 슈퍼 관리자에게만 보냅니다. 볼륨이 차거나 읽을 수 없을 때, 자동 백업이 실패했거나 늦을 때, 감사 로그 내보내기가 멈췄을 때, 예약 작업이 시작하지 않았을 때 알리고, 문제가 끝나면 한 번 더 알립니다. [포털이 직접 보내는 알림](../admin-guide/alerting.md#operator-alerts)을 참고하세요. |

채널 선택은 전역입니다. **알림 채널** 섹션이 모든 트리거의 전달 채널을 결정합니다. 다만 `vuln_sla_breach`, `malicious_detected`, `account_security`, `change_request_decided`, `commit_status_forged`, `security_check`, `exception_requested`, `exception_decided`는 **인앱 채널로만** 전달되며 이메일·Slack·Teams로는 나가지 않습니다.

예외 관련 두 트리거는 `SECURITY_FINDING_STATES_ENABLED`와 `GATE_VERDICTS_ENABLED`가 모두 켜져 있을 때만 보냅니다. 게이트 판정이 꺼져 있으면 결정을 기다리는 병합이 없으므로, 승인자는 **승인** 화면을 직접 엽니다.

### 보안 검사 알림 {#security-check-notifications}

`security_check` 알림은 모두 인앱으로만 전달합니다. 보관된 프로젝트에는 보내지
않습니다. 결과에 관한 메시지는 결과 관리 기능(`SECURITY_FINDING_STATES_ENABLED`,
기본값 켜짐)이 켜져 있을 때만 보냅니다.

| 메시지 | 보내는 때 | 받는 사람 |
|---|---|---|
| 근거 업로드 키 만료 예정 | 매일 03:10 UTC, 지정된 키가 14일 안에 만료될 때. 지정마다 한 번. | 프로젝트의 팀 관리자 |
| 근거 업로드 키가 더 이상 유효하지 않음 | 매일 03:10 UTC, 지정된 키가 폐기·만료되었거나 발급한 사람이 역할을 잃었을 때. 지정마다 한 번. | 프로젝트의 팀 관리자 |
| 근거 키 서비스 계정에 관리자가 없음 | 매일 03:10 UTC. 지정마다 한 번. | 프로젝트의 팀 관리자 |
| 검사 대상 확인 필요 | 매일 03:10 UTC, 한 검사의 활성 검사 대상이 20개를 넘거나 7일 안에 새 대상이 셋 이상 생겼을 때. 그 상태가 이어지면 7일마다 다시. | 프로젝트의 팀 관리자 |
| 판단을 기다리는 결과 | 매일 03:10 UTC, 열린 [보류](./devsecops-findings.md#holds)가 있는 프로젝트와 검사마다 하나. 보류가 열려 있으면 7일마다 다시. 보조 출처 결과만 담은 보류는 알리지 않습니다. | 프로젝트의 팀 관리자. 그중 한 사람에게라도 보내면 남은 7일은 알린 것으로 치므로, 그사이 팀 관리자가 된 사람은 다음 재알림 때 받습니다. |
| 결과 예외 만료 | 매일 02:55 UTC, 승인된 [예외](./devsecops-findings.md#exceptions)가 마지막 날을 지났을 때. | 예외가 속한 그룹의 팀 관리자, 요청자, 승인자. 요청자와 승인자는 그 그룹에(그룹이 접근 권한을 아래로 물려주면 상위 그룹에) 역할이 남아 있을 때만 받습니다. 멤버십 없이 요청하거나 승인한 슈퍼 관리자는 받지 않습니다. |
| 보안 결과 조치 기한 초과 | 매일 03:05 UTC, 직전 실행 이후 조치 기한을 넘긴 열린 결과가 있을 때 프로젝트마다 하나. 기한 계산이 멈춘 결과, 보조 출처 결과, 보관된 프로젝트의 결과는 빼고 셉니다. | 프로젝트 그룹에 역할이 있는 모든 사람. 그룹이 접근 권한을 아래로 물려주면 상위 그룹의 사람도 포함 |
| SCA 판정 계층 불일치 | 매일 03:25 UTC, 판정 계층 일관성 검사가 결함을 찾았을 때. 결함이 계속되면 매일 한 번. 결함이 없으면 보내지 않습니다. 결함 수와 쌍 수를 알리고 **/admin/health**로 연결됩니다. | 활성 슈퍼 관리자 모두 |
| SARIF 업로드가 기준 출처로 바뀜, 포털 자체 스캔이 기준 출처로 바뀜 | 팀 관리자가 SCA나 컨테이너 검사의 [기준 출처](../admin-guide/security-check-uploads.md#baseline-source)를 바꿨을 때. | 프로젝트의 팀 관리자 |
| SARIF 업로드가 보조 출처가 됨 | 검사를 처음 판정할 때 아무도 고르지 않은 채 포털 자체 스캔이 기준 출처가 되면 한 번. | 프로젝트의 팀 관리자 |

## 정상 동작 확인

<!-- docs-uat: id=notifications-scan-completed-badge kind=manual tier=manual -->
- 팀 프로젝트의 예약 스캔이 끝나게 두거나([예약 스캔](../ci-integration/scheduled-scans.md) 참고), 내가 올린 요청을 승인받거나 거절받습니다. 종 배지가 증가하고 `/notifications`에 새 행이 나타납니다.
<!-- docs-uat: id=notifications-mark-read-decrements kind=ui harness=notificationsMarkReadDecrements tier=nightly -->
- 두 번째 탭에서 `/notifications`를 열고 한 행을 읽음 처리하면 첫 번째 탭의 종 배지가 60초 내에 감소합니다.
<!-- docs-uat: id=notifications-email-disable-inapp-only kind=ui harness=notificationsEmailDisableInappOnly tier=nightly -->
- **알림 채널**에서 Slack 채널을 전역 비활성화(스위치는 바꾸는 즉시 저장됨)한 뒤 다음 `approval_state_changed` 이벤트가 오면, 그 알림은 인앱으로만 도착합니다.

## 트러블슈팅

- **종 배지가 갱신되지 않음** — 탭이 다른 창 뒤에 숨어 있을 수 있습니다. 전면으로 가져오면 포커스 시 즉시 폴링이 카운트를 새로 고칩니다.
- **발송되지 않은 이유를 확인하려면** 슈퍼 관리자가 [알림 발송](../admin-guide/notification-delivery.md)에서 채널별 결과를 볼 수 있습니다.
- **이메일이 도착하지 않음** — 슈퍼 관리자가 받는 운영 알림을 빼면 포털은 개인의 알림을 이메일로 보내지 않습니다. 운영 알림과 비밀번호 재설정 메일 말고는 관리자가 라우팅 규칙으로 추가한 주소로만 메일이 갑니다. SMTP를 설정해도 이 점은 바뀌지 않습니다.
- **Slack 메시지가 도착하지 않음** — 운영자가 `SLACK_WEBHOOK_URL`을 설정했는지, 채널이 여전히 존재하는지 확인하세요. Webhook이 폐기되면 Slack은 조용히 404로 응답합니다.

## 이 릴리스에 없는 것 {#roadmap}

- 종 아이콘은 `/notifications`로 바로 이동하며 드롭다운 미리보기가 없습니다.
- 알림함은 무한 스크롤이 아니라 이전·다음 페이지 이동을 씁니다.
- 채널 선택은 모든 트리거에 전역으로 적용되며 트리거별 스위치는 없습니다.

## 함께 보기

- [인증과 프로필](./auth-and-profile.md): 로그인, 비밀번호 재설정, 프로필을 설명합니다.
- [통합](./integrations.md) — Webhook 시크릿은 알림 채널과 별개입니다.
- [디스크와 시스템 상태](../admin-guide/disk-and-health.md) - SMTP / Slack / Teams의 운영자 셋업.
