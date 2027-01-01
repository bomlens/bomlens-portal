---
id: audit-log
title: 감사 로그
description: BomLens Portal에서 데이터 변경을 남기는 추가 전용 감사 로그를 읽고 필터하고 내보냅니다.
sidebar_label: 감사 로그
---

# 감사 로그

포털 데이터의 변경은 바뀐 행마다 한 건씩 **추가 전용** 감사 로그에 기록됩니다. 예외는 [무엇이 기록되는가](#what-gets-logged)에 있습니다. 로그는 "누가 언제 무엇을 무엇에 했는가"의 진실의 원천이며, 사고 조사나 컴플라이언스 요청에 답할 때 가장 먼저 보는 곳입니다.

`/admin/audit` 페이지는 툴바와 라이브 데이터의 행 표를 보여 줍니다. 툴바에는 actor 필터와 diff 검색이 있고, **필터 추가**로 target table, action, 시간 범위 필터를 더합니다:

![Admin 감사 로그: actor 필터, diff 검색, 필터 추가 메뉴와 행 표](/img/screenshots/admin-audit-list.png)

:::note 대상 독자
조직 단위 읽기는 `super_admin`; 팀 단위 읽기는 `group_admin`.
:::

## 스키마 {#schema}

각 항목 필드:

| 필드 | 타입 | 설명 |
|---|---|---|
| `id` | UUID | 기본 키. |
| `created_at` | timestamptz | 작업 발생 시각(서버 시계, UTC). |
| `actor_user_id` | UUID | 작업 수행 사용자. 가입, 로그인, 세션 갱신, 로그아웃, 비밀번호 재설정 완료는 해당 계정으로 기록합니다. 외부 로그인은 공급자가 계정을 확인하면 두 번째 요소를 내기 전이라도 해당 계정으로 기록합니다. 시스템 작업과 웹훅, 비밀번호 재설정 요청처럼 누가 했는지 알 수 없는 요청은 null입니다. |
| `team_id` | UUID | 해당 시 작업의 팀 범위(조직 단위 쓰기는 null). |
| `action` | text | `create`, `update`, `delete` 또는 [동작 목록](#actions)의 이름 있는 동작. 테이블은 `target_table`에 별도 캡처. 예: `target_table=projects&action=create`로 필터. |
| `target_table` | text | 영향 받은 객체가 속한 테이블(`projects`, `groups`, `users`, `vulnerability_findings` 등). `backups`처럼 테이블이 아닌 이름을 쓰는 이벤트도 있습니다. |
| `target_id` | String(64) | 영향 받은 객체의 식별자. |
| `request_id` | text | 구조화 로그(`X-Request-ID`)와 상관. |
| `diff` | jsonb | 바뀐 열의 새 값만 담습니다(이전 값은 없음). 상태 변경에는 `previous_status`, `new_status`가, 결과 판정에는 `verdict_status`가 더해집니다. [게이트 판정](../reference/gate-verdicts-api.md#refs)에는 삭제되어 뺀 ref(`deleted_refs`)와 그룹 관리자가 비운 ref(`cleared_refs`)가 더해집니다. PII는 마스킹(`mask_pii`). |
| `ip` | inet | 출처 IP. |
| `user_agent` | text | 잘린 UA 문자열. |

추가 전용 계약은 **두 계층에서** 강제됩니다.

1. **애플리케이션** — 감사 리스너는 insert 만 발신하며 API가 update / delete 엔드포인트를 노출하지 않습니다.
2. **데이터베이스** — 두 개의 트리거(마이그레이션 `0012`)가 모든 변경 시도에 `SQLSTATE 23000` (integrity_constraint_violation)을 발생시킵니다.
   - `audit_logs_immutable_trigger` — BEFORE UPDATE OR DELETE, FOR EACH ROW.
   - `audit_logs_immutable_truncate` — BEFORE TRUNCATE, FOR EACH STATEMENT (PostgreSQL은 row 트리거를 UPDATE / DELETE 에서만 발사 — TRUNCATE는 BEFORE-row를 우회하므로 테이블 wipe 경로에는 별도 statement-level 가드가 필요).
   
   슈퍼 관리자가 raw `psql`로 `UPDATE audit_logs ...`, `DELETE FROM audit_logs ...`, `TRUNCATE TABLE audit_logs`를 실행하면 `ERROR: audit_logs is append-only (TG_OP=…)`와 함께 트랜잭션이 abort 됩니다. INSERT는 영향받지 않으므로 리스너 경로는 정상 동작합니다.

**알려진 잔여 우회**: 기본 설치에서는 마이그레이션 역할과 실행 중인 애플리케이션의 역할이 같은 PostgreSQL 역할(`trustedoss`)입니다. 이 역할이 함수와 트리거를 소유하므로 트리거를 지우고 행을 바꾼 뒤 트리거를 다시 만들 수 있습니다. 포털을 이 테이블의 소유자가 아닌 역할로 실행하려면 [데이터베이스 역할 분리](./hardening.md)를 설정하세요.

### 하나뿐인 예외와 그 범위

마이그레이션 `0080` 이후로 트리거가 허용하는 UPDATE는 정확히 하나입니다. 익명화 대상 사용자의 행에서 `ip`와 `user_agent`를 비우는 것입니다. 0.32.0부터는 [수행자가 없지만 대상자에 관한 행](./user-anonymisation.md#rows-without-an-actor)도 포함합니다. 범위는 설계상 좁습니다. 호출자가 테이블 소유자 역할의 구성원이어야 하고, 그 두 열은 NULL 방향으로만 바뀔 수 있으며, `diff`를 포함한 나머지 모든 열이 그대로여야 하고, 실행하는 함수는 요청 테이블에 그 대상자에 대한 승인된 요청이 없으면 거부합니다.

**역할을 분리한 설치에서는 애플리케이션 역할이 소유자 역할의 구성원이 아니므로 실행 중인 포털에서 이 경로에 닿을 수 없습니다. 단일 역할 설치에서는 닿습니다.** 그 경우 런타임 역할과 소유자가 같은 역할이어서 구성원 검사가 무조건 참이 되고, 소유자의 암묵적 EXECUTE 권한은 REVOKE로 사라지지 않습니다. 바로 위 문단의 기본 설치 설명이 여기에도 그대로 적용됩니다. 이 예외를 형식이 아니라 실제 경계로 만드는 것은 역할 분리입니다. [사용자 익명화](./user-anonymisation.md)를 참고하십시오.

함수의 승인 검사는 행이 존재하는지를 보는 것이지 두 사람이 동의했음을 증명하는 것이 아닙니다. `user_anonymisation_requests`에 쓸 수 있는 것은 무엇이든 그런 행을 만들 수 있습니다. 그 뒤를 받치는 것은 제품 안의 2인 승인 절차, 화면에 표시된 두 사람을 확인할 수 있는 운영자, 그리고 데이터베이스에 직접 쓴 요청은 이 로그에 대응하는 항목을 남기지 못한다는 사실입니다.

`diff`는 의도적으로 예외 밖입니다. 변경의 내용을 고쳐 쓸 수 있을 만큼 넓은 예외는 이 테이블을 증거로 만드는 성질을 없앱니다. 그 결과로 옛 주소가 `diff` 안에 남을 수 있다는 사실은 [사용자 익명화](./user-anonymisation.md)에 적었습니다. 구멍을 넓혀서 조용히 해결하지 않았습니다.

직접 시험해 보기 전에 알아 둘 것이 하나 있습니다. 트리거는 값이 실제로 바뀌었는지로 판정하므로, 이미 가진 값을 다시 쓰는 UPDATE는 아무것도 바꾸지 않아 통과합니다. `ip`가 이미 NULL인 행에 위조된 스크럽을 겨누면 `UPDATE 1`이 돌아오는데, 예외가 뚫린 것처럼 읽히지만 그렇지 않습니다.

## `diff`에 남는 계정 이름과 주소 {#account-names}

레지스트리, 티켓 시스템, 코드 호스트 연결의 계정 이름(`username`,
`token_username`)은 `{"sha256": "…"}`으로 기록하므로, 두 행이 같은 값인지는
비교할 수 있습니다. 소셜 로그인의 프로필 사진 주소(`avatar_url`)와 로그인 제공자의
사용자 ID(`provider_user_id`)는 `***`로 기록합니다. 의무 이행 증빙
주소에서는 호스트 앞에 적은 사용자 이름이나 토큰을 `***`로 기록하고, 첫 `?`나 `#`부터
끝까지는 남기지 않습니다. 비밀번호에 인코딩하지 않은 `/`가 있으면 경로와 구분할 수 없어
입력한 그대로 기록됩니다. 증빙 주소에는 자격 증명을 넣지 마세요. 의무사항 자체에는
입력한 주소가 그대로 저장됩니다.

이 마스킹이 적용되기 전에 기록된 행에는 위 값이 평문으로 남아 있을 수 있습니다.
감사 행은 고칠 수 없으므로 로그를 보관하는 동안 계속 남고, CSV 내보내기와
[상시 반출](#continuous-export)(이미 보낸 사본은 수집 시스템에 남습니다),
데이터베이스 백업에도 포함됩니다. 아래 질의는 값을 출력하지 않고 건수만 셉니다
(문제가 없는 `?`나 `#`이 있는 증빙 주소도 함께 세고, 비밀번호에 인코딩하지 않은
`/`가 있는 주소는 세지 못합니다).
행을 확인하려면 `count(*)`를 `id, target_table, created_at`으로 바꿉니다. 이렇게
기록된 토큰은 폐기하는 것이 좋습니다.

<!-- docs-uat: id=audit-plaintext-before-masking kind=sql ctx=postgres expect=rows:0 tier=nightly -->
```sql
SELECT count(*)
  FROM audit_logs
 WHERE (target_table IN ('registry_credentials', 'ticket_credentials')
        AND jsonb_typeof(diff -> 'username') = 'string')
    OR (target_table = 'vcs_connections'
        AND jsonb_typeof(diff -> 'token_username') = 'string')
    OR (target_table = 'oauth_identities'
        AND (diff ->> 'avatar_url' <> '***'
             OR diff ->> 'provider_user_id' <> '***'))
    OR (target_table = 'obligation_fulfilments'
        AND (diff ->> 'evidence_url' ~ '[?#]'
             OR diff ->> 'evidence_url' ~ '^([^/@]*:/+)?[^/@]*[^/@*][^/@]*@'));
```

<span id="무엇이-기록되는가"></span>

## 무엇이 기록되는가 {#what-gets-logged}

인증된 `POST`, `PATCH`, `PUT`, `DELETE`는 바뀐 데이터베이스 행마다 항목 하나를 만듭니다. 행이 여러 개 바뀌면 항목도 여럿이고, 아무것도 바꾸지 않은 요청은 항목이 없습니다. 읽기 요청(`GET`)은 보통 기록하지 않습니다. 다만 화면에서 [진단 자료](./disk-and-health.md#diagnostics)를 만들면 `diagnostics.exported`와 항목 이름을 기록합니다. `security_check_results`, `report_downloads`, `audit_export_cursors` 등 11개 테이블은 제외됩니다. SBOM 내보내기는 structlog `sbom_exported` 이벤트를 발신하지만 현재 릴리스에서는 `audit_logs` 행을 **생성하지 않습니다** — 내보내기를 감사 테이블에 통합하는 것은 로드맵 항목입니다.

:::note 감사하지 **않는** 항목
다음 사용자 가시 작업은 `structlog` 이벤트를 발신하지만 이번 릴리스에서는
`audit_logs` 행을 **생성하지 않습니다**:

- SBOM 내보내기(`sbom_exported`)
- NOTICE 파일 다운로드
- API 키 폐기 명시 이벤트(`api_key.revoked`; 기저 `api_keys.update`
  ORM 행은 `audit_logs`에 들어갑니다)

누가 언제 무엇을 내려받았는지 확인할 때는
[내려받기 기록](./download-history.md)을 사용합니다. 모든 프로젝트의 SBOM, NOTICE,
취약점 보고서, VEX 내려받기가 나옵니다. 프로젝트 하나의 기록은 그 프로젝트
**보고서** 탭의 **최근 활동**에도 있습니다.
:::

백그라운드 작업(Celery)은 다릅니다. 자동 기록기는 API 프로세스에만 붙어 있으므로, 작업자는 코드가 명시적으로 기록하는 경우(백업, 익명화, 승인 자동 등록 등. 아래 표)에만 행을 남깁니다.

### 동작 목록 {#actions}

`create`, `update`, `delete` 외에 다음 동작이 기록됩니다.

| 동작 | 시점 | 대상 테이블 |
|---|---|---|
| `archive`, `unarchive` | 프로젝트 보관 또는 복원 | `projects` |
| `anonymise` | 사용자 익명화 | `users` |
| `approvals.auto_enrolled` | 스캔이 컴포넌트를 승인 대상으로 자동 등록 | `component_approvals` |
| `backup.requested`, `backup.completed`, `backup.failed`, `backup.deleted`, `backup.pruned` | 백업 수명 주기 | `backups` |
| `backup.restore_requested`, `backup.restored`, `backup.restore_failed` | 복원 수명 주기 | `backups` |
| `commit_status.forged` | 포털이 게시하지 않은 상태를 위조 검사가 발견 | `commit_statuses` |
| `diagnostics.exported` | 상태 화면에서 진단 자료를 만듦. `diff`에 항목 이름을 기록 | `diagnostics` |
| `oauth.identity.unlinked` | 로그인 신원 연결 해제 | `oauth_identities` |
| `sca_pr_comment.posted`, `sca_pr_comment.updated` | 풀 리퀘스트나 머지 리퀘스트의 스캔 댓글 | `projects` |
| `service.moved_in` | 프로젝트가 서비스로 이동 | `services` |
| `source_archive.uploaded` | 소스 `.zip` 업로드 | `projects` |
| `source_match.connection_tested` | 슈퍼 관리자의 매칭 서비스 [연결 시험](./source-matching.md#register). 등록의 세대와 시험 결과가 `diff`에 남음 | `source_match_registrations` |
| `source_match.evidence_released` | 이전 [소스 매칭](./source-matching.md#off)의 근거 해제. 해제한 내용과 영향을 받은 끝난 스캔의 수가 `diff`에 남음 | `source_match_evidence` |
| `source_match.ref_deleted` | 스캔한 적이 있는 브랜치나 태그가 삭제되었다고 코드 호스트가 알림. 이름, 시각, 함께 끝난 항목이 `diff`에 남음 | `source_match_bundles` |
| `source_match.decided` | 스캔의 [매칭에 대한 결정](../user-guide/components-and-licenses.md#source-match-decide). 검토, 브랜치, 매칭별 결정이 `diff`에 남고 사유는 남지 않음 | `source_match_decisions` |
| `source_match.confirmed` | 결정의 미리보기가 효력을 가짐. 한 사람이 확정했거나 두 번째 사람이 승인한 경우. 브랜치, 건수, 변경 요청(있을 때)이 `diff`에 남음 | `source_match_bundles` |
| `source_match.request_replaced` | 새 미리보기로 바꾸려고 대기 중인 결정 사용 요청을 철회. 브랜치, 두 미리보기, 이전 요청자가 `diff`에 남음 | `change_requests` |
| `user.mfa_cleared` | 관리자가 2단계 인증 해제 | `users` |
| `user.sessions_revoked` | 관리자가 사용자의 모든 세션을 로그아웃. `diff`에 세션 수를 기록 | `users` |
| `user.sign_in_unlocked` | 잠긴 로그인 해제 | `users` |

조회 문자열 예시:

- `target_table=scans&action=create`(포털, API, Webhook에서 스캔을 시작함)
- `target_table=backups&action=backup.completed`
- `target_table=notifications&action=update`(알림 하나를 읽음으로 표시함)

:::note 필터에 쓸 수 있는 `target_table` 값
필터는 포털이 기록하는 모든 이름을 받습니다. 감사하는 모든 테이블, 자체 테이블 없이 기록하는 이벤트(`backups`, `diagnostics`), 그리고 `groups`의 이름을 바꾸기 전 이름인 `teams`입니다. 업그레이드 전에 기록한 행은 고칠 수 없으므로 `target_table=groups`와 `target_table=teams`는 어느 쪽을 써도 두 이름의 행을 모두 돌려줍니다. 그 밖의 값은 `422`를 반환합니다. 이전 버전이 지금 목록에 없는 이름으로 남긴 행은 `action`, 날짜 범위, `q`로 찾습니다.
:::

## 감사 로그 페이지

**/admin/audit**은 페이징되고 필터 가능한 뷰입니다.

### 필터 {#filters}

현재 릴리스의 상단 인라인 필터 바:

- **행위자**: 사용자 선택 목록입니다. 이름이나 이메일 일부를 입력한 뒤 사람을 고릅니다. 비활성화된 계정도 목록에 나옵니다. URL에는 사용자 id(`actor=<uuid>`)가 남으므로, 링크를 공유하면 같은 사람이 선택됩니다. **모든 행위자**를 고르면 선택이 해제됩니다.
- **대상 테이블**: `target_table`에 들어갈 수 있는 모든 이름을 검색해서 고르는 목록입니다. 포털이 모르는 값이 URL에 있으면 전체 행 대신 오류를 보여 줍니다.
- **대상 ID**: `target_id`와 정확히 일치하는 행을 찾습니다. 대상 테이블이 있어야 하며, 고르기 전에는 입력할 수 없습니다.
- **요청 ID**: `request_id`와 정확히 일치하는 행, 즉 한 요청이 남긴 모든 행을 찾습니다. 이 값은 호출자가 `X-Request-ID` 헤더로 정할 수 있으므로 행의 행위자와 시각도 함께 확인하세요.
- 64자를 넘거나 공백만 있는 대상 ID와 요청 ID는 잘라 쓰거나 무시하지 않고 거절합니다(`422`).
- **동작**: 포털이 기록하는 모든 동작을 고르는 선택 목록입니다. 일반 동작인 `create`, `update`, `delete`, `archive`, `unarchive` 다음에 `backup.restore_requested`, `user.mfa_cleared`, `sca_pr_comment.posted` 같은 이름 있는 이벤트가 이어집니다. 이 화면은 대소문자를 구분하지 않는 정확한 일치(`action_match=exact`)로 조회합니다. 그래서 `archive`를 고르면 `archive` 행만 나오고 `unarchive` 행은 나오지 않으며, `update`를 골라도 `sca_pr_comment.updated` 행은 나오지 않습니다. CSV 내보내기도 같은 방식으로 비교합니다. API는 기본값으로 부분 문자열 비교를 유지합니다. 자세한 내용은 [API에서 동작으로 거르기](#action-match)를 참고하세요.
- **날짜 범위** — `from`과 `to`(사용자 지정).
- **검색** — 자유 텍스트 쿼리(`q`). JSON 인코딩된 `diff` 컬럼에 대해 `ilike` 매칭을 수행합니다. `action`과 `target_table`은 별도 필터 파라미터(`action=`, `target_table=`)이며 `q`는 이 두 컬럼을 매칭하지 않습니다.

필터는 결합됩니다. URL이 갱신되므로 필터를 적용한 화면을 동료와 공유할 수 있습니다. 행을 열면 같은 요청의 다른 기록과 같은 대상의 다른 기록으로 가는 링크가 있습니다. 다중 선택 목록과 프리셋 날짜 범위는 로드맵 항목입니다(아래 참고).

### 테이블

기본 컬럼: 시각, 행위자, 대상 테이블, 동작, 대상 ID, 요청 ID. 행을 클릭하면 diff가 펼쳐집니다.

테이블은 가상화 — 1만 항목도 부드럽게 스크롤.

![감사 로그 드로어 — 단일 행의 요청 ID와 전체 diff JSON 패널](/img/screenshots/admin-audit-row-diff.png)

## CSV 내보내기

페이지 머리글 오른쪽의 **CSV 내보내기**는 **현재 필터된** 결과 집합을 한 번에 최대 100,000행까지(넘으면 `413`으로 거절하고 파일을 만들지 않습니다) 내보냅니다. CSV는 UTF-8 이며 선두에 byte-order mark (`EF BB BF`)가 붙어 있습니다 — 한국어 / 일본어 / 중국어 로케일의 Excel이 CP949 / SJIS / GB18030으로 폴백하지 않고 UTF-8을 자동 인식하므로, 비ASCII actor 이메일이나 감사 행 diff가 mojibake로 깨지지 않습니다. 이미 UTF-8을 자동 인식하는 도구(LibreOffice, awk, Python `csv` / `utf-8-sig` 코덱)는 BOM을 자동으로 제거합니다.

`<your-host>`를 포털의 주소로 바꾸십시오. `ACCESS_TOKEN`과 예시의 ID(`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`)는 [토큰과 ID 얻기](../reference/api-overview.md#get-a-token-and-ids)에서 얻습니다.

더 큰 윈도는 API로 페이지네이션:

<!-- docs-uat: id=audit-api-paginate kind=api auth=admin url=/v1/admin/audit?page=1&page_size=10 expect=status:200 tier=nightly -->
```bash
curl -sS \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  "https://<your-host>/v1/admin/audit?from=2026-01-01&to=2026-01-31&page=1&page_size=200"
```

응답이 `page` + `page_size`로 페이지됩니다. `page_size` 상한은 **200**이며(초과
값은 `422` 반환), 더 넓은 범위는 `page`를 증가시켜 조회하십시오.

### API에서 동작으로 거르기 {#action-match}

`GET /v1/admin/audit`, `GET /v1/admin/audit/export.csv`, 팀 범위 조회인
`GET /v1/audit`는 `action`과 함께 `action_match`를 받습니다.

- `action_match=contains`(생략하면 이 값)는 `action`을 대소문자 구분 없는
  부분 문자열(`ilike`)로 비교합니다. `action=archive`는 `archive` 행과
  `unarchive` 행을 모두 돌려주고, `action=backup.`은 백업 이벤트를 모두
  돌려줍니다. 값에 든 `%`와 `_`는 와일드카드로 동작합니다. `action_match`가
  생기기 전에 작성한 스크립트도 결과가 달라지지 않습니다.
- `action_match=exact`는 대소문자만 무시하고 값 전체가 같은 행만 돌려줍니다.
  `action=archive&action_match=exact`는 `archive` 행만,
  `action=CREATE&action_match=exact`는 `create` 행을 돌려줍니다. 관리자 화면이
  보내는 값이 이것입니다.

그 밖의 `action_match` 값은 `422`를 반환합니다.

<!-- docs-uat: id=audit-api-action-match-422 kind=api auth=admin url=/v1/admin/audit?action=archive&action_match=prefix expect=status:422 tier=nightly -->
```bash
curl -sS \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  "https://<your-host>/v1/admin/audit?target_table=projects&action=archive&action_match=exact"
```

## 흔한 쿼리

### "프로젝트 X를 누가 삭제했나?"

필터: `target_table=projects&action=archive&action_match=exact`(관리자 화면은 `action_match=exact`를 자동으로 붙입니다. 이 값이 없으면 `archive`가 `unarchive`와도 일치합니다). 한 프로젝트를 찾으려면 `target_id=<project-uuid>`(관리자 화면의 **대상 ID**)를 더합니다. 이 값이 없으면 보관된 프로젝트를 모두 보여 줍니다. 프로젝트 삭제는 *soft delete*(행의 `archived_at`만 채워지고 물리 삭제 없음)라 감사 동사가 `archive`입니다. `action=delete`는 물리 삭제된 행(memberships, teams의 hard delete 등)에만 해당합니다. 보관된 프로젝트를 복원하면 대응하는 `action=unarchive` 행이 남습니다.

### "사용자 Y가 지난주에 무엇을 했나?"

필터: **행위자**에서 Y를 이메일로 골라 선택하고, 날짜 범위는 지난 7일로 둡니다. 동작 목록이 활동을 요약합니다.

### "모든 프로젝트에 걸쳐 CVE-2024-12345를 누가 억제했나?"

`target_table=security_findings`로 판정 변경만 걸러 볼 수 있지만, `diff` 안의 값으로 거르는 필터는 없으므로 SQL을 씁니다. `SELECT created_at, actor_user_id, target_id FROM audit_logs WHERE target_table = 'security_findings' AND diff->>'verdict_status' = 'suppressed';` 쿼리가 돌려주는 행들이 억제한 기록입니다. diff에는 CVE ID가 없습니다. 행의 `target_id`가 결과의 ID이므로, 해당 프로젝트의 [결과 목록](../user-guide/devsecops-findings.md#drawer)에서 `?finding=<target_id>`로 열어 확인합니다. 프로젝트의 판정을 결과 기록으로 옮기기 전의 변경은 `target_table=vulnerability_findings`에 `diff.status`로 남아 있습니다. (1급 CVE 필터는 로드맵 항목)

### "한 요청을 end-to-end 추적"

사용자가 오류를 신고하면 오류 페이지에 표시된 `X-Request-ID`를 요청하세요. 필터: `request_id=<request-id>`(관리자 화면의 **요청 ID**). 그 요청이 일으킨 모든 감사 대상 쓰기의 기록을 얻습니다. 구조화 로그와 교차 참조:

<!-- docs-uat: id=audit-log-correlate kind=shell ctx=host tier=nightly waiver=illustrative-log-grep-no-deterministic-assertion -->
```bash
docker-compose -f docker-compose.yml logs backend \
  | jq -c "select(.request_id == \"$REQ\")"
```

## 로그 수집 시스템으로 상시 반출 {#continuous-export}

위의 CSV 내보내기는 사람이 눌러야 합니다. 로그를 중앙에서 수집한다면
`AUDIT_EXPORT_URL`로 감사 기록을 자동으로 넘길 수 있습니다. 백그라운드 작업이
5분마다 실행되며, 지정한 주소로 행 묶음을 보냅니다. 한 번 실행되면 밀린 행을 다
보내거나 4분이 지날 때까지 계속 보내므로, 이미 쌓인 기록이 수십만 행이어도 몇
주가 아니라 처음 몇 번의 실행 안에 넘어갑니다.

기본은 꺼짐이고, 켜든 끄든 감사 페이지와 CSV 내보내기는 그대로입니다. 밀어
보내는 경로가 하나 늘 뿐 기존 기능이 줄지 않습니다.

각 묶음은 페이지에 보이는 것과 같은 열을 담습니다. `diff`도 포함되는데, 이미
기록 시점에 마스킹된 값입니다. 비밀번호·토큰·API 키는 애초에 그 열에 들어가지
않으므로 수집 시스템에도 가지 않습니다.

```json
{
  "version": 1,
  "source": "bomlens-portal",
  "destination": "https://logs.example.com/ingest/bomlens-portal-audit",
  "count": 500,
  "rows": [
    {
      "id": "…", "created_at": "2026-08-20T02:11:44.912+00:00",
      "actor_user_id": "…", "team_id": "…",
      "action": "update", "target_table": "projects", "target_id": "…",
      "request_id": "…", "ip": "10.0.0.4", "user_agent": "…",
      "diff": {"name": "payments-api"}
    }
  ]
}
```

켜기 전에 알아 둘 동작이 셋 있습니다.

처음부터 보냅니다. 새로 지정한 주소에는 앞으로 생길 것만이 아니라 이미 쌓인
기록도 넘깁니다. 설정한 순간부터 조용히 시작하면 아무도 찾아볼 생각을 못 하는
구멍이 남습니다.

건너뛰지 않고 멈춥니다. 위치는 수집 시스템이 묶음을 받아들인 뒤에만
움직입니다. 수집 시스템이 죽었거나 문서를 거부하면 재시도한 뒤 더 나아가지
않고 멈춥니다. 의도한 동작입니다. 재시도하지 않는다는 것은 행을 건너뛴다는
뜻이고, 그것이 바로 이 기능이 막으려는 상황입니다. 어디까지 갔는지는 커서
행의 `rows_exported`와 `last_run_at`에 있습니다.

최소 한 번 전달하고, 한 번에 하나만 실행합니다. 한 목적지에는 한 번에 하나의
실행만 작업합니다. 재시도가 다음 예약 실행과 겹치면 나중에 시작한 쪽이 앞의
실행이 아직 진행 중인 것을 보고 물러나므로, 둘이 같은 묶음을 보내는 일은
없습니다. 다만 수집 시스템이 묶음을 받았는데 포털이 그 사실을 알지 못하면 같은
묶음이 다시 갈 수 있습니다. 응답이 유실되었거나
`NOTIFICATION_HTTP_TIMEOUT_SECONDS`가 지난 뒤에 도착해 작업이 재시도하는 경우와,
워커가 전달 사실을 기록하기 전에 멈춘 경우입니다. 중복이 문제라면 수집
시스템에서 행의 `id`로 중복을 걸러 냅니다.

열려 있는 트랜잭션을 기다립니다. 행의 `created_at`은 트랜잭션이 커밋된 시각이
아니라 시작된 시각입니다. 그래서 오래 열려 있는 트랜잭션은 현재보다 이른 시각이
찍힌 행을 씁니다. 반출이 그런 트랜잭션보다 뒤까지 읽으면 위치가 나중에야
나타날 행을 지나쳐 버리고, 그 행은 영영 전달되지 않습니다. 그래서 매 실행은
데이터베이스에 아직 열려 있는 가장 오래된 트랜잭션의 시작 시각보다 이른 행만
읽습니다. 그 트랜잭션이 얼마나 오래 열려 있었든 마찬가지입니다. 또한 현재
시각보다 최소 `AUDIT_EXPORT_LAG_SECONDS`(기본값 30초)만큼 이전까지만 읽습니다.

반출이 쓰는 데이터베이스 역할로는 시작 시각을 볼 수 없는 트랜잭션도 있습니다.
그런 트랜잭션이 열려 있으면 끝날 때까지 아무것도 읽지 않습니다. 역할을 분리한
배포에서는 소유자 역할이나 슈퍼유저의 세션이 여기에 해당합니다. 익명화
스크립트나, 관리자가 트랜잭션을 연 채로 둔 `psql` 세션이 그 예입니다.
`pg_read_all_stats` 권한이 있는 역할은 모든 시작 시각을 볼 수 있으므로 실제로 더
오래된 트랜잭션에만 막힙니다.

보장하는 범위는 이렇습니다. 데이터베이스 세션이 쓴 감사 행은 그 트랜잭션이
커밋된 뒤에 모두 전달됩니다. 다만 두 가지는 이 보장에 들지 않습니다. 첫째,
준비된(2단계 커밋) 트랜잭션은 세션에 묶여 있지 않습니다. 포털은 이런 트랜잭션을
만들지 않으므로, 다른 무언가가 그 방식으로 감사 행을 쓸 때만 문제가 됩니다.
둘째, `track_activities`를 끄면 데이터베이스가 시작 시각을 아예 알리지 않습니다.
그러면 반출은 열린 트랜잭션이 하나도 없는 순간에만 읽고, 워커는
`audit_export_activity_tracking_off`를 WARNING으로 남깁니다.

트랜잭션을 연 채로 남은 세션이 있으면 그 세션이 끝날 때까지 반출도 그 앞에서
멈춥니다. 이때 실행은 `idle`이 아니라 `held_back` 상태로 끝나고, 워커는
`audit_export_held_back_by_open_transaction`을 WARNING으로 남깁니다. 밀린 시간은
`held_back_seconds`에 적히고, 시작 시각을 볼 수 없는 트랜잭션이면
`hidden_transactions`에 그 수가 적힙니다. 기다리는 행이 없으면 아무것도 남기지
않습니다. 실행할 때마다 이 값이 커진다면 트랜잭션을 끝내지 않는 연결이 있다는
뜻입니다. `pg_stat_activity`에서 상태가 `idle in transaction`이고
`xact_start`가 가장 오래된 세션을 찾습니다. 데이터베이스에
`idle_in_transaction_session_timeout`을 설정하면 그런 세션을 자동으로 끊을 수
있습니다. 포털의 연결은 서버 쪽 TCP keepalive를 켜 두므로, 연결을 닫지 않고
사라진 워커나 API 호스트도 데이터베이스가 2분 안팎에 알아챕니다. 연결 풀러를
거치는 배포에서는 데이터베이스가 호스트 대신 풀러를 보므로, 이 시간은 풀러의
keepalive 설정이 정합니다.

:::note 감사 기록 자체는 바뀌지 않습니다
반출은 `audit_logs`에 아무 표시도 남기지 않습니다. 그 테이블은 추가 전용이고
트리거가 그것을 강제하므로, `exported_at` 같은 열을 두면 이 기록을 신뢰할 수
있게 만드는 성질에 예외를 파는 일이 됩니다. 위치는 별도 테이블에 둡니다.
:::

## 보존 정책 {#retention}

감사 로그는 **자동 정리되지 않습니다**. 컴플라이언스 가치 대비 저장소 비용이 저렴합니다(전형적 설치는 활성 사용자당 연 ~50 MB 증가). 테이블 크기를 줄여야 한다면 **archive then truncate**(운영자 확인 포함) 권장:

:::tip 삭제해도 되는 시점을 알려면
매일 도는 `trustedoss.audit_log_retention_report` beat가 이미 로그 수집기로 반출된([연속 반출](#continuous-export) 커서보다 앞선) 행 중 `AUDIT_LOG_RETENTION_DAYS`보다 오래된 것의 수를 셉니다. 삭제는 하지 않는, 읽기 전용 신호입니다. [데이터 보존 → 감사 로그 보존만 수동으로 남긴 이유](./data-retention.md#audit-log-retention-why-this-one-stays-manual)를 봅니다.
:::

<!-- docs-uat: id=audit-archive-truncate kind=shell ctx=host tier=nightly waiver=destructive-retention-archive-on-production-compose -->
```bash
# 1. 보관본을 만듭니다. -T는 Compose가 터미널을 할당하지 않게 합니다.
#    터미널이 할당되면 덤프의 줄바꿈이 바뀝니다.
docker-compose -f docker-compose.yml exec -T postgres \
  pg_dump -U trustedoss -t audit_logs trustedoss | gzip > audit-archive-2024.sql.gz

# 2. 삭제하기 전에 보관본을 확인합니다. 처음 두 명령은 성공해야 하고,
#    세 번째는 보관본의 행 수를 출력합니다.
gzip -t audit-archive-2024.sql.gz
zcat audit-archive-2024.sql.gz | grep -q '^-- PostgreSQL database dump complete$'
zcat audit-archive-2024.sql.gz | awk '/^COPY /{f=1;next} /^\\\.$/{f=0} f' | wc -l

# 3. 정리로 지워질 행 수를 셉니다. 보관본에는 테이블 전체가 들어 있으므로
#    2번의 숫자가 이 값 이상이어야 합니다.
docker-compose -f docker-compose.yml exec -T postgres \
  psql -U trustedoss -d trustedoss -tA \
  -c "SELECT count(*) FROM audit_logs WHERE created_at < '2025-01-01';"
```

`gzip -t`나 `grep`이 실패하거나 보관본의 행 수가 3번의 값보다 적으면 진행하지 마십시오. 보관본은 데이터베이스가 있는 호스트가 아닌 다른 곳에 둡니다. 가능하면 임시 데이터베이스에 복원해 한 번 열어 봅니다.

삭제를 위한 UI는 없으며 의도적으로 수동 SQL 세션이 필요합니다. immutability 트리거가 `DELETE`를 **DB 레이어에서 차단합니다**([스키마](#schema) 참고). 의도된 retention purge 시에는 소유자 역할로 `psql` 세션을 열어, 한 유지보수 트랜잭션 안에서 두 트리거를 drop하고 `DELETE`를 실행한 뒤 commit 전에 트리거를 다시 만듭니다.

<!-- docs-uat: id=audit-retention-purge kind=sql ctx=postgres tier=nightly waiver=destructive-drops-triggers-and-deletes-rows -->
```sql
BEGIN;
DROP TRIGGER audit_logs_immutable_truncate ON audit_logs;
DROP TRIGGER audit_logs_immutable_trigger ON audit_logs;
DELETE FROM audit_logs WHERE created_at < '2025-01-01';
CREATE TRIGGER audit_logs_immutable_trigger
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION audit_logs_prevent_mutation();
CREATE TRIGGER audit_logs_immutable_truncate
  BEFORE TRUNCATE ON audit_logs
  FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_prevent_mutation();
COMMIT;

-- 유지보수 윈도 종료 전 두 트리거가 복원됐는지 검증.
SELECT tgname FROM pg_trigger
 WHERE tgrelid = 'audit_logs'::regclass AND NOT tgisinternal;
-- 기대 결과: 정확히 두 행
--   audit_logs_immutable_trigger
--   audit_logs_immutable_truncate
```

운영자 동작 자체는 별도로 기록하세요(트리거 DDL 자체는 감사 행을 발신하지 않습니다). 두 명의 운영자가 함께 있는 상태에서 실행하며, 두 번째 운영자가 위 `pg_trigger` 검증 쿼리를 실행해 두 트리거가 모두 등록됐음을 확인한 뒤 세션을 닫습니다.

## 정상 동작 확인

권한 작업 후, 예를 들어 데모 스택에서 팀을 만든 뒤:

<!-- docs-uat: id=audit-verify-action kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
SLUG=audit-verify-probe-$(date +%s)
ACCESS_TOKEN=$(curl -fsS -X POST http://localhost:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@demo.trustedoss.dev","password":"DemoTest2026!"}' | jq -r .access_token)
curl -fsS -X POST http://localhost:8000/v1/admin/teams \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"name\":\"$SLUG\",\"slug\":\"$SLUG\"}"
```

<!-- docs-uat: id=audit-verify-new-row kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
1. **/admin/audit**이 ~1초 이내 최상단에 새 행을 표시.

   ```sql
   SELECT count(*) FROM audit_logs
    WHERE target_table = 'groups'
      AND action = 'create'
      AND diff ->> 'slug' LIKE 'audit-verify-probe-%'
      AND created_at > now() - interval '1 hour';
   ```

<!-- docs-uat: id=audit-verify-request-id kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
2. `request_id`가 원래 요청의 `X-Request-ID` 응답 헤더와 일치.

   ```sql
   SELECT count(*) FROM audit_logs
    WHERE request_id IS NOT NULL
      AND created_at > now() - interval '1 hour';
   ```

<!-- docs-uat: id=audit-verify-diff-masked kind=sql ctx=postgres expect=rows:0 tier=nightly -->
3. `diff`가 예상과 일치. PII 필드(이메일·비밀번호 해시·API 키)가 마스킹되어 표시.

   ```sql
   -- 새로 적재되는 감사 행의 자격증명 컬럼은 항상 '***'로 마스킹되어야 합니다.
   -- 0은 모두 마스킹됨, -1은 로그인으로 생긴 확인할 행이 없음.
   SELECT CASE WHEN count(*) = 0 THEN -1
               ELSE count(*) FILTER (WHERE diff ->> 'token_hash' IS DISTINCT FROM '***'
                                        OR diff ->> 'jti' IS DISTINCT FROM '***') END
     FROM audit_logs
    WHERE target_table = 'refresh_tokens'
      AND action = 'create'
      AND created_at > now() - interval '1 hour';
   ```

## 트러블슈팅

### 예상한 항목이 누락

세 가지 가능성:

- 동작이 읽기 전용(감사 행 없음).
- 동작이 감사 hook 발신 전 실패(commit 전 500). `request_id`로 구조화 로그 확인.
- 행위자가 본 행을 읽을 권한 없음(팀 관리자 범위는 다른 팀 행을 숨김). 슈퍼 관리자 세션 사용. 팀 관리자는 `GET /v1/audit`로 자기 팀의 행을 읽습니다(화면은 없음).

<span id="csv-내보내기가-잘림"></span>

### CSV 내보내기가 거절됨(413)

내보내기는 100,000행 상한이며 넘으면 잘라 주지 않고 거절합니다. 필터를 좁히거나 페이지네이션 API, 상시 반출, SQL을 쓰세요. CSV에는 `diff`, `ip`, `user_agent` 열이 없으므로 이 값은 API나 SQL로 읽으세요.

### diff grep 불가

`diff` 컬럼은 `jsonb`. 마이그레이션이 만든 GIN 인덱스로 SQL 쿼리가 빠릅니다.

<!-- docs-uat: id=audit-diff-query kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
SELECT * FROM audit_logs
 WHERE diff @> '{"verdict_status": "suppressed"}'::jsonb
 ORDER BY created_at DESC LIMIT 100;
```

`super_admin` SQL 세션 필요(UI 없음).

## 로드맵

다음 기능들은 초기 문서에 언급되었으나 이번 릴리스에는 **반영되지 않았습니다**.

- `/admin/audit`의 다중 선택 필터(동작 다중 선택, 대상 테이블 다중 선택)와 프리셋 날짜 범위(지난 1시간 / 오늘 / 지난 7일).
- `actor_kind` 컬럼 / 필터(현재는 감사 행의 행위자가 `actor_user_id`로 식별되며 API 키 행위자는 동작 컨텍스트에서 추론).
- SBOM 내보내기(`sbom_exported`), NOTICE 파일 다운로드, API 키 폐기 이벤트를 `structlog` 전용에서 `audit_logs` 행으로 승격 — 예정.

## 함께 보기

- [사용자 및 팀](./users-and-teams.md)
- [백업·복원](./backup-and-restore.md)
- [API 개요](../reference/api-overview.md)
