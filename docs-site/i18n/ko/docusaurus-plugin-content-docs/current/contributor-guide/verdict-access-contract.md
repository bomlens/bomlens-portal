---
id: verdict-access-contract
title: 판정과 이력 접근 규칙
description: SCA 판정을 읽을 수 있는 모듈과 결과 이력을 쓰는 단 하나의 함수.
sidebar_label: 판정과 이력 접근
---

# 판정과 이력 접근 규칙

이 쪽은 테스트가 강제하는 두 가지 계약을 기록합니다. SCA 판정을 읽는 모듈과 결과 이력을 쓰는 함수가 여기에 해당합니다. 두 계약은 [테스트 보강 규칙](./test-hardening-rules.md)의 규칙을 적용한 것입니다.

## SCA 판정을 읽는 모듈 목록 {#judgment-read-sites}

SCA 판정(`status`, `analysis_*` 열, `vex_origin`, `analyst_user_id`, `analyzed_at`), 담당과 기한(`assignee_user_id`, `due_on`, `ticket_url`, `ticket_key`), 마지막 티켓 확인(`ticket_status`, `ticket_resolved`, `ticket_checked_at`, `ticket_check_error`), `first_detected_at`은 스캔마다 생기는 `vulnerability_findings` 행에 있다가 2b 단계에서 `security_findings`로 옮겨 갔고, 마이그레이션 0117(0.31.0)이 스캔 행에서 지웠습니다. `analysis_response`는 여기에 들지 않습니다. 이 열은 Trivy가 남긴 일치 항목이라 스캔에 남습니다. 이 열들을 읽고 쓰는 곳은 `apps/backend/services/sca_verdict.py`입니다. 식별 행을 읽는 SQL 선택식 하나와 쓰기 진입점 하나가 있고, 선택식은 읽기 방식(`scan_pinned` 또는 `current`)을 반드시 받습니다.

0.31.0부터 아래 목록은 비어 있고, `VulnerabilityFinding`에서 이 열을 읽거나 쓰는 코드가 하나라도 있으면 시험이 실패합니다. 속성, 생성자 키워드(`VulnerabilityFinding(status=...)`), 이 클래스로 만든 문장의 `.values()` 키워드, 행에 대한 속성 대입, 테이블과 열 이름이 들어 있는 SQL이 모두 해당합니다. 모델에 이 열이 하나도 없는지도 따로 단언하므로, 검사가 따라가지 못하는 경우도 잡힙니다.

`apps/backend/tests/unit/judgment_read_sites.json`은 이 열을 읽는 백엔드 모듈을 모두 적은 목록입니다. 모듈마다 한 줄 이유와 세 가지 표시를 둡니다. 옮긴 뒤 `security_findings`를 읽어야 하는지, PR 게이트 경로에 있는지, `security_findings.active_exception_id`를 읽는지입니다. 그 모듈을 옮기는 2b 단위와 앞으로 쓸 읽기 방식도 적습니다. 접근 모듈 자신도 목록에 있습니다.

`tests/unit/test_judgment_read_sites.py`가 이 목록을 코드와 정확히 맞춥니다. 각 모듈을 `ast`로 파싱하고, 읽는 대상이 `VulnerabilityFinding`으로 확인될 때만 읽기로 셉니다. 클래스 속성, `__table__.c`나 테이블에 묶인 이름, 타입을 따라갈 수 있는 인스턴스, `filter_by`, 테이블 이름이 들어 있는 `text()` SQL이 여기에 해당합니다. 그래서 `Scan.status`나 `SecurityFinding.status`는 걸리지 않습니다. 목록에 없는 모듈에서 읽으면 모듈, 줄, 열 이름을 담아 실패합니다. 목록에 있는데 더 이상 읽지 않는 모듈은 오래된 항목으로 실패합니다. `active_exception_id` 표시도 코드와 대조합니다. PR 게이트가 이 열을 읽기 시작하면 위협 모델을 다시 봐야 하기 때문입니다. PR 게이트 경로의 모듈은 목록에서 빠진 뒤에도 이 열을 읽지 않는지 따로 확인합니다. 접근 모듈의 `SITE_READ_MODES` 표는 목록에 적힌 읽기 방식과 같아야 합니다. 이미 옮겨 간 모듈(선택식을 거쳐 읽고 목록에서 빠진 모듈)은 선택식을 부를 때 쓰는 읽기 방식과 같아야 합니다. PR 게이트 경로의 모듈은 `scan_pinned`로 읽어야 합니다.

읽기 검사는 `__table__.c["열"]`, 열 이름을 문자열로 준 `getattr`, `literal_column()`과 `exec_driver_sql()`에 넘긴 SQL도 셉니다.

같은 파일의 `status_write_sites`에는 `security_findings.status`나 `verdict_status`를 쓰는 모듈을 모두 적습니다. 패키지 결과에서 두 열은 사람의 판정과 생명주기이므로, 둘 중 하나만 쓰는 모듈이 새로 생기면 이유와 함께 목록에 넣거나 접근 모듈을 거칠 때까지 시험이 실패합니다. 쓰기 검사는 다른 이름으로 가져온 `update()`와 `insert()`, 테이블 자체의 `update()`와 `insert()`, 일괄 매핑, 새 행, 행에 대한 `setattr`와 속성 대입, 키워드 인자와 사전 키(문자열, `F.status`, `table.c.status`, 모듈 수준 매핑으로 풀리는 컴프리헨션 키)를 셉니다. 풀리지 않는 컴프리헨션 키는 `?`로 셉니다. `ONLY`, 스키마, 별칭이 붙은 SQL도 셉니다.

접근 모듈의 `verdict_view`와 `verdict_select`를 부르는 곳도 검사합니다. 읽기 방식은 문자열이거나 `VERDICT_READ_*` 이름이어야 하고, 부르는 모듈이 `SITE_READ_MODES`에 그 방식으로 적혀 있어야 하며, PR 게이트 경로의 모듈은 `scan_pinned`만 쓸 수 있습니다. PR 게이트 경로 목록은 시험 안에 따로 두므로, 스냅샷을 직접 읽지 않게 된 모듈도 계속 이 규칙을 따릅니다.

검사가 보지 못하는 것도 있습니다. 실행 중에 만든 열 이름(`getattr(VF, name)`, 변수로 조립한 SQL), 타입 표시 없는 이름으로 받은 행, 다른 모듈의 도우미 함수가 하는 쓰기입니다.

변경 때문에 이 시험이 실패하면 `services/sca_verdict.py`를 거쳐 판정을 읽도록 바꿉니다. 스캔 행에는 그런 열이 없습니다. 선택식을 부르는 모듈은 `SITE_READ_MODES`에 줄을 두고, 시험이 그 줄을 모듈의 선택식 호출과 대조합니다. 시험이 감시하는 열 집합은 마이그레이션 0117의 `DROPPED_COLUMNS`와 같아야 합니다.

## 결과 이력은 한 함수가 기록한다 {#finding-episode-write-sites}

`security_findings.status`나 `resolved_at`을 쓰는 곳은 모두 그 변경을
`services/finding_episodes.record_episodes`에 알립니다. 쓰기와 같은 트랜잭션,
같은 함수 안에서 호출합니다. 지금 쓰는 곳은 셋입니다. 스캔 판정
(`services/security_finding_ingest.py`의 `write_finding_transitions`, 업로드
판정과 포털 판정이 함께 씁니다), `services/security_finding_write_service.py`의
사람의 상태 변경, `services/sca_verdict.py`의 패키지 판정 쓰기입니다. 호출하는
쪽은 결과마다 쓰기 전에 열려 있었는지(`services/security_finding_sla.is_open`의
열린 상태 기준), 스캔이 바꿨는지 사람이 바꿨는지, 그리고 시각을 넘깁니다.
`record_episodes`는 쓰기 뒤의 결과를 읽어 구간을 열지, 닫을지, 되돌림으로
표시할지, 아무것도 하지 않을지를 스스로 정합니다. `FINDING_HISTORY_ENABLED`가
꺼져 있으면 SQL 문을 하나도 보내지 않고 돌아갑니다.

`tests/unit/test_finding_episode_write_sites.py`가 `ast`로 이를 확인합니다.
두 열 중 하나를 쓰는 함수([판정 목록](#judgment-read-sites)과 같은 쓰기 검사)는
자기 본문 안에서 `record_episodes`를 직접 또는 `run_sync`로 호출해야 하고, 그
호출은 모든 쓰기가 거쳐 가는 자리, 즉 쓰기와 같은 블록이나 그 바깥 블록에 있어야
합니다. 다른 분기(`if`/`else`, `try`/`except`)에만 있거나 안쪽에 정의한 함수나
람다에서만 부르는 것은 인정하지 않습니다. 이 테스트는 호출이 어떤 결과를 알리는지는
보지 못합니다. 쓴 행 일부를 `if`가 있는 컴프리헨션으로 걸러 낸 이벤트 목록을 넘겨도,
쓰기와 호출 사이에 `return`이 있어도 통과합니다. 쓰는 곳마다 자기가 쓴 행을 모두
알리는지는 `tests/integration/test_finding_episodes*.py`의 통합 테스트가 확인합니다.
예외는 테스트 안에 이유와
함께 적혀 있습니다(호출하는 쪽이 기록하는 SQL 문 생성 함수, 열린 상태를 바꿀 수
없는 쓰기). 쓰기가 사라진 예외는 오래된 항목으로 실패합니다. SQL 문 생성 함수의 예외는 그 함수를
부르는 곳에 같은 규칙을 적용해 확인하며, 람다 안에서 부른 것은 그 람다를 둘러싼
함수의 호출로 셉니다. 그래서 `(lambda: session.execute(_transition_statement(...)))()`
같은 두 번째 호출 위치가 생기면 테스트가 실패합니다. 내 변경에서 테스트가
실패하면 쓰기 전에 읽은 상태로 쓰는 함수 안에서 `record_episodes`를 부르십시오.
결과를 열거나 닫을 수 있는 쓰기에 예외를 더하지 마십시오.
