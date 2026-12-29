---
id: ticket-integration
title: 티켓 연동
description: 티켓을 낼 만한 사건을 조직이 운영하는 트래커로 보내는 일반 웹훅. 기본은 꺼짐.
sidebar_label: 티켓 연동
---

# 티켓 연동

티켓을 낼 만한 일이 생기면 포털이 지정한 주소로 사건을 보냅니다. 그것을 받아
조직이 쓰는 트래커의 티켓으로 만드는 것은 조직이 작성한 어댑터의 몫입니다.

기본은 꺼짐입니다. 주소를 지정하지 않으면 아무것도 호출하지 않습니다. 요청도,
큐에 넣는 작업도, 발송을 건너뛰었다는 로그도 없습니다.

## 왜 일반 웹훅인가

특정 트래커용 어댑터를 내장하지 않은 것은 빠뜨린 것이 아니라 결정입니다.
사건을 티켓으로 옮기는 방식은 조직마다 가장 크게 갈리고, 설정으로 담기 어려운
방식으로 갈립니다. 어느 프로젝트에 넣을지, 이슈 유형은 무엇인지, 필수 사용자
정의 필드가 무엇인지, 담당자를 누구로 둘지, 새로 만들지 기존 티켓을 갱신할지가
전부 다릅니다. 트래커 하나에 맞춘 어댑터는 한 조직에만 맞고 나머지 조직에는
"우리 것도 되겠지"라는 오해를 줍니다.

조직이 작성할 것은 크지 않습니다. JSON POST를 받아 트래커 API를 호출하는
엔드포인트 하나입니다.

## 설정

| 설정 | 뜻 |
|---|---|
| `TICKET_WEBHOOK_URL` | 보낼 주소. 비우면 꺼짐입니다. |
| `TICKET_WEBHOOK_TOKEN` | 선택적 토큰. 비우면 없음이고, 주소 자체에 비밀이 들어 있는 형태라면 그것이 맞습니다. |
| `TICKET_WEBHOOK_EVENTS` | 티켓을 낼 사건 종류, 쉼표로 구분. 받을 종류를 지정하세요([사건 이름](#event-names) 참고). 비우면 전부입니다. 한 사람에게만 가는 종류(`account_security`, `password_reset`, `user_deactivated`)는 보내지 않습니다. |

대개는 몇 가지만 지정합니다. 스캔 완료는 채팅 채널에 한 줄 남길 일이지 누군가
닫을 티켓을 만들 일은 아니고, 새 critical CVE는 대개 그렇습니다. 처음에는
`TICKET_WEBHOOK_EVENTS=new_critical_cve,malicious_detected`로 시작하세요. 받을 종류를
항상 지정하세요.

비밀번호 재설정 메시지는 그 계정의 이메일 주소로만 갑니다.

### 사건 이름 {#event-names}

`TICKET_WEBHOOK_EVENTS`에 적는 이름은 문서의 `event` 값입니다. 알림 설정 화면의
이름과 항상 같지는 않습니다. 화면에 나오는 `cve_detected`는 포털이 보내지 않으므로
여기에 적으면 티켓도 오류도 없습니다. 철자를 틀린 이름도 같은 방식으로 조용히
무시됩니다.

| 사건 | 발생 시점 | 한 건을 받는 단위 |
|---|---|---|
| `new_critical_cve` | 재매칭이 프로젝트에서 새 High 또는 Critical CVE를 찾았을 때. Trivy 데이터베이스 갱신 실패도 이 이름으로 오며 `cve_id`가 `TRIVY-DB-REFRESH-`로 시작합니다 | 프로젝트의 새 CVE와 컴포넌트 버전마다. 스캔 하나에서 10건을 넘으면 나머지는 요약 한 건 |
| `scan_completed`, `scan_failed` | 예약 스캔이 끝났을 때(사람이나 웹훅이 시작한 스캔은 보내지 않음) | 팀 구성원마다 |
| `approval_state_changed` | 컴포넌트 승인 요청이 승인되거나 거절되고 요청자가 기록되어 있을 때 | 요청자 |
| `vuln_sla_breach` | 02:45 UTC 점검에서 기한이 지난 열린 결과를 찾았을 때. 결과 관리 기능이 켜져 있는 동안(기본값) 대부분 `security_check`로 옵니다([초과 알림](../user-guide/vulnerability-deadlines.md#breach-alerts)) | 구성원마다, 프로젝트별 |
| `malicious_detected` | 주간 재점검이 프로젝트에 이미 있는 컴포넌트를 악성으로 표시했을 때 | 팀 구성원마다 |
| `security_check` | 결과 워크플로(기한이 지난 결과 포함), 기준 점검, 매일의 정합 점검이 문제를 알릴 때 | 알림을 받는 사람마다(슈퍼 관리자, 프로젝트의 팀 관리자, 기한이 지난 결과는 프로젝트 그룹에 역할이 있는 모든 사람, 만료된 예외의 요청자와 승인자) |
| `approval_pending` | 익명화 요청이 만료됐을 때 | 요청자와 활성 슈퍼 관리자마다 |
| `queue_backlog_alert` | 작업 큐가 임계값을 넘은 채 유지됐을 때 | 배포 전체 |
| `webhook_capacity_retry_exhausted` | 웹훅 스캔이 재시도 뒤에도 빈 용량을 찾지 못했을 때 | 배포 전체 |
| `operator_alert` | 디스크, 자동 백업, 감사 로그 내보내기, 예약 작업에 [새 문제](./alerting.md#operator-alerts)가 생겼을 때(0.32.0부터) | 배포 전체 |

"검토를 기다리는 컴포넌트"에 대한 사건은 없습니다. 승인 요청을 만들어도 아무것도
보내지 않습니다.

사건은 알림 하나에 한 번 보내고, 여러 사람에게 가는 알림은 사람마다 한 번씩
보냅니다. 구성원이 10명인 팀이면 예약 스캔 사건이 같은 POST로 10번 오고,
`vuln_sla_breach`, `malicious_detected`, `security_check`도 같습니다. 어댑터에서
안정적인 키로 중복을 거르세요. 스캔과 SLA 위반은 `project_id`, `event`, 날짜를,
매일의 정합 점검은 `context.checked_at`을, `new_critical_cve`는 `project_id`와 `context.cve_id`를, `malicious_detected`는 패키지 URL과
권고 ID를 키로 삼으면 됩니다.

[포털이 직접 보내는 알림](./alerting.md#operator-alerts)(`operator_alert`)은 슈퍼 관리자
수와 관계없이 새 문제마다 한 번 보내고, 다시 알릴 때와 문제가 끝났을 때는 보내지 않습니다.
`context`에는 `alert`(`disk`, `backup`, `audit_export`, `tasks` 중 하나), `state`(항상 `problem`), `severity`, `title`,
`body`, `link`가 들어 있습니다.

## 보내는 문서

```json
{
  "version": 1,
  "event": "new_critical_cve",
  "occurred_at": "2026-08-20T09:12:44.128301+00:00",
  "source": "bomlens-portal",
  "context": {
    "cve_id": "CVE-2026-1234",
    "project_id": "3f1c…",
    "project_name": "payments-api",
    "severity": "CRITICAL"
  }
}
```

`version`은 필드의 뜻이 바뀌거나 사라질 때 올립니다. 필드가 늘어나는 것으로는
올리지 않으니, 어댑터는 모르는 키를 무시하도록 작성하십시오.

`context`는 포털이 만든 그대로 전달되고 키 구성은 사건 종류에 따라 다릅니다.
필요한 것만 읽고 나머지는 무시하면 새 사건 종류가 생겨도 어댑터를 고칠 일이
없습니다.

## 트래커가 응답하지 않을 때

본 흐름에는 영향이 없습니다. 전송은 별도 백그라운드 작업이 하고 사건을 만든
흐름은 기다리지 않습니다. 그래서 트래커가 느린 날이 스캔이 11분 걸리는 날이
되지 않고, 트래커가 죽은 날이 스캔이 실패하는 날이 되지 않습니다.

| 받는 쪽 응답 | 포털의 처리 |
|---|---|
| 2xx | 완료 |
| 5xx·타임아웃·연결 거부 | 백오프를 두고 첫 시도 뒤 최대 5회 재시도(모두 6번 시도) |
| 4xx(`429` 포함) | 즉시 포기. `429`를 돌려주는 수신자는 사건을 잃으므로 재시도를 원하면 `5xx`로 답하세요. 문서를 거부한 수신자는 10분 뒤에도 거부하고, 그 재시도만 상대 로그에 쌓입니다 |

전달하지 못한 사건은 로그를 남기고 버립니다. 그 사건이 가리키는 일 자체는
포털에 남아 있고 담당자는 그 일에 해당하는 화면에서 보게 됩니다. 티켓은 그
위에 얹는 편의이지 기록 자체가 아닙니다.

## Jira 자격증명 등록하기 (관리자) {#ticket-status-credential}

결과의 **티켓 상태 새로 가져오기** 버튼은 Jira Cloud에서 티켓을 읽습니다([티켓 상태 다시 가져오기](../user-guide/vulnerability-deadlines.md#ticket-status) 참고). 이 절에서 설명하는 자격증명이 있어야 합니다.

슈퍼 관리자는 조직마다 Jira Cloud 사이트 하나당 로그인 정보 하나를 등록합니다. 계정
이메일과
[API 토큰](https://id.atlassian.com/manage-profile/security/api-tokens)이며,
비밀번호가 아닙니다.

`<your-host>`를 포털의 주소로 바꾸십시오. `ACCESS_TOKEN`과 예시의 ID(`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`)는 [토큰과 ID 얻기](../reference/api-overview.md#get-a-token-and-ids)에서 얻습니다.

<!-- docs-uat: id=vuln-ticket-credential-put kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-token -->
```bash
curl -X PUT \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"host":"mycompany.atlassian.net","username":"bot@example.com","api_token":"'"$JIRA_API_TOKEN"'"}' \
  "https://<your-host>/v1/admin/organizations/$ORG_ID/ticket-credentials"
```

`host`는 붙여 넣은 티켓 링크에 그대로 나오는 추적 시스템의 호스트입니다
(`mycompany.atlassian.net`). `https://mycompany.atlassian.net/`처럼 붙여 넣어도
알아서 정리됩니다. 토큰은 쓰기 전용입니다. 암호화해서 저장하고, 등록한 요청을 포함해 어떤
엔드포인트도 다시 돌려주지 않습니다. 조회하면 호스트와 사용자 이름만 보입니다.

같은 Jira 사이트로 링크를 붙여 넣는 조직 안의 모든 팀이 자격증명 하나를 함께 씁니다. 위의
[컨테이너 레지스트리 자격증명](../user-guide/scans.md#사설-레지스트리)과 같은 구조이고 이유도
같습니다. Jira 사이트는 팀별 비밀이 아니라 조직 전체의 인프라이기 때문입니다. 자신이 수정할
수 있는 finding에 티켓 링크를 넣을 수 있는 사람은 누구든 그 링크가 가리키는 이슈에 대해
확인을 걸 수 있습니다. 포털은 이슈 키를 항상 링크 자체에서 읽으므로, 확인이 공유 사이트의
관련 없는 이슈로 향하는 일은 없습니다. 저장된 토큰이 속한 계정에 Jira 자체의 이슈별 권한은
그대로 적용되며, 이는 그 계정을 쓰는 다른 누구에게나 마찬가지입니다.

## 정상 동작 확인

<!-- docs-uat: id=ticket-webhook-off-by-default kind=manual tier=manual -->
1. `TICKET_WEBHOOK_URL`을 지정하지 않은 상태에서 critical 발견이 나오는 스캔을
   돌리고, 받는 쪽에 아무 기록도 남지 않는지 확인합니다.
<!-- docs-uat: id=ticket-webhook-delivers kind=manual tier=manual -->
2. `TICKET_WEBHOOK_URL`을 요청 확인용 주소로 지정하고 같은 과정을 반복해, 위
   형식의 POST가 한 번 도착하는지 확인합니다.

## 함께 보기

- [알림](../user-guide/notifications.md): 누가 소식을 받는지는 무엇이 티켓이
  되는지와 별개의 질문입니다.
