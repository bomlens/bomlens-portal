---
id: testing-guide
title: 테스트 가이드
description: pytest 레이아웃, Playwright PortalPage 하네스, 적대적 입력 parametrize, 80% coverage 머지 게이트.
sidebar_label: 테스트 가이드
---

# 테스트 가이드

테스트는 1급 시민입니다. PR 머지 게이트는 <strong>변경된 코드의 line coverage ≥ 80 %</strong>이며, Playwright E2E 스위트는 PR에서 실행되지 않습니다(아래 [커버리지 게이트](#coverage-gate) 참고). 이 페이지는 레이아웃, 하네스 패턴, 정적 분석으로는 못 잡는 버그를 잡는 적대적 입력 규칙을 다룹니다.

:::note 대상 독자
모든 컨트리뷰터. `apps/backend/`나 `apps/frontend/`를 건드리는 모든 PR에 적용.
:::

## Backend — pytest {#backend--pytest}

테스트는 `apps/backend/tests/` 아래에 있으며 세 계층으로 분리됩니다.

```
apps/backend/tests/
├── unit/             # 순수 함수 테스트, DB·네트워크 없음
├── integration/      # FastAPI TestClient + 직접 띄운 실제 PostgreSQL
└── e2e/              # golden/: 실제 도구로 픽스처를 스캔; Playwright 스위트와 다름
```

공용 fixture는 `apps/backend/tests/conftest.py`에 있고, 일부 디렉터리에는 따로 둔 `conftest.py`가 있습니다. 계층 간 공용 헬퍼(factory, time freezing)도 여기에 있습니다.

<span id="집중된-셋만-실행"></span>

### 집중된 셋만 실행 {#run-a-focused-set}

```bash
cd apps/backend

# 전체 스위트
pytest -q

# 단일 계층
pytest -q tests/unit

# 키워드로
pytest -q -k "api_key and revoke"

# 단일 테스트 + print
pytest -s tests/integration/test_api_keys_api.py -k revoke
```

<span id="git-worktree-안에서-작업할-때"></span>

### git worktree 안에서 작업할 때 {#working-in-a-git-worktree}

세 가지가 예상과 다릅니다.

`tools/` 아래 저장소 도구가 저장소 루트를 찾는 방식이 서로 다릅니다. `tools/em-dash/lint.mjs`는 git에게 물으므로 실행 위치를 따릅니다. `tools/ko-style/lint.mjs`는 자기 파일 위치에서 루트를 계산하므로, 메인 체크아웃의 복사본을 절대경로로 부르면 워크트리 안에서 실행하든 워크트리 파일을 인자로 주든 메인 트리를 검사합니다. 워크트리 자기 복사본을 쓰십시오. 린트가 내 파일을 읽고 있는지 확인하려면 그중 하나에 위반을 심어 정확한 줄에서 잡히는지 보고 되돌립니다. 검사한 파일 수는 내 브랜치가 파일을 추가했을 때만 달라지므로 그것만으로는 알 수 없습니다.

내 앞 리비전이 아직 다른 사람 브랜치에 남아 있어 `alembic upgrade head`가 풀리지 않을 때는 자리표시자 마이그레이션을 만들되, 파일 이름에 `_local_stub`을 넣고 `.git/info/exclude`에는 그 정확한 경로를 적습니다. 글롭이 아닙니다. 그 파일은 git 공통 디렉터리에 하나뿐이라 모든 워크트리에 적용되므로, `0081_*.py`라고 적으면 동료의 진짜 `0081_finding_assignment.py`가 그쪽 `git status`에서 사라지고 마이그레이션이 빠진 채로 PR이 열립니다. 그리고 진짜 리비전이 `main`에 들어오는 즉시, 리베이스하기 전에 자리표시자를 지우십시오. 같은 `revision` 문자열을 선언한 파일이 둘이면 alembic이 아예 멈춥니다. 그때 `.git/info/exclude`의 해당 줄도 함께 지웁니다. 남은 줄은 무해하지 않습니다. 공용 파일이고, 이제는 아무도 볼 수 없는 경로를 가리키며, 다음 사람이 그 줄이 무엇을 막고 있었는지 알아내야 합니다.

리베이스한 결과에 낯선 파일이 없는지 볼 때 `git diff --name-only origin/main`을 쓰는 것도 예상과 다릅니다. 이 명령은 "무엇이 다른가"에 답하므로 내 변경과 브랜치를 딴 뒤 `main`이 얻은 것을 함께 보여 줍니다. 그래서 남이 머지한 파일이 내가 지운 파일처럼 보입니다. 병합 기준과 비교하거나, 리베이스한 뒤에 보십시오. 낯선 이름이 나왔을 때 `main`이 움직인 것인지 내가 움직인 것인지는 `git log HEAD..origin/main`이 가릅니다. 이것이 헷갈리는 것으로 끝나지 않는 이유는 소음입니다. 확인할 때마다 낯선 이름이 나오면 목록을 훑고 넘기게 되고, 진짜 사고는 그 목록 안에 있습니다.

<span id="자리표시자가-닿은-데이터베이스는-버린다"></span>

### 자리표시자가 닿은 데이터베이스는 버린다 {#a-database-a-placeholder-touched-is-spent}

자리표시자 마이그레이션을 적용하면 DDL은 하나도 실행하지 않은 채 그 리비전만 적용됨으로 기록됩니다. 나중에 진짜 리비전이 들어오면 alembic이 `alembic_version`에서 그 id를 보고 건너뛰고, `alembic upgrade head`를 몇 번 돌려도 복구되지 않습니다. 데이터베이스는 최신 리비전이라고 보고하면서 그 리비전이 추가한 컬럼이 없는 상태로 남습니다. 없는 컬럼 때문에 테스트 하나가 실패하기 전까지 이상해 보이는 것이 없고, 그 실패는 지금 손에 든 코드의 결함처럼 읽힙니다. 여기서 실제로 그랬고, 기록된 리비전과 실제 스키마를 대조하기 전에 이미 엉뚱한 곳을 뒤지기 시작한 뒤였습니다.

그러니 자리표시자가 필요한 작업에는 버릴 데이터베이스를 하나 두고 끝나면 지우십시오. 사슬을 잇는 것이 자리표시자의 목적이라 기록 자체는 피할 수 없습니다. 피할 수 있는 것은 재사용뿐입니다.

<span id="부재를-확인하는-질의는-존재하는-것에-먼저-걸어-본다"></span>

### 부재를 확인하는 질의는 존재하는 것에 먼저 걸어 본다 {#check-for-absence-with-a-query-you-have-seen-return-something}

아무것도 찾지 못한 질의와 잘못 쓴 질의는 같은 답을 냅니다. 위의 오염을 확인하던 대조가 `findings.assignee_user_id`를 물었는데 실제 테이블은 `vulnerability_findings`라, 어느 데이터베이스에서든 0이 나왔습니다. 데이터베이스가 실제로 오염돼 있었으므로 결론은 그대로 살아남았고 어긋나 보이는 곳이 없었습니다. 이 종류가 잡기 어려운 이유가 그것입니다. 답은 맞았고 근거만 비어 있었습니다.

같은 질의를 존재한다고 아는 것에 먼저 걸어 보십시오. 그 양성 대조가 없으면 0은 아무 뜻도 없습니다.
<span id="단언에-그것이-무엇을-지키는지-적습니다"></span>

### 단언에 그것이 무엇을 지키는지 적습니다 {#say-in-the-assertion-what-it-is-protecting}

빨간 테스트는 둘 중 하나입니다. 그 테스트가 지키려던 것을 내가 깨뜨렸거나, 그 테스트가 더 이상 없는 세계를 서술하고 있거나입니다. 둘은 똑같이 생겼고, 고치는 방법은 하나뿐입니다. 지금 필요해진 것으로 감싸서 통과시키는 쪽이 언제나 더 짧으니, 그 모호함은 가드를 지우는 방향으로 풀립니다.

빠져나오는 길은 단언이 자기 용도를 적어 두는 것입니다. 본문 내용 테스트 스물한 건이 "No QueryClient set"으로 붉어졌을 때 당연한 수는 provider로 감싸는 것이었습니다. 그런데 그 파일의 독스트링이 본문은 의도적으로 표면 비의존이며 안쪽이 드로어에 하드 의존을 가지면 여기가 먼저 깨진다고 적어 두었습니다. 그 한 문장이 기계적 수정을 설계 변경으로 바꿨습니다. 편집기는 표면이 채워 주는 슬롯이 되었습니다.

이유는 커밋 메시지가 아니라 실패가 읽히는 자리에 적습니다.

<span id="절반만-맞는-화면이-전부-틀린-화면보다-어렵습니다"></span>

### 절반만 맞는 화면이 전부 틀린 화면보다 어렵습니다 {#a-screen-that-is-half-right-is-harder-than-one-that-is-all-wrong}

아무것도 실패하지 않고 오류도 없으며 화면 일부는 제대로 갱신됩니다. 캐시 무효화 키가 틀리면 이렇게 됩니다. 뮤테이션은 성공하고 드로어는 자기 쓰기로 갱신되며 표만 낡습니다. 시선은 틀려 보이는 절반인 표로 가는데 원인은 맞아 보이는 절반에 있습니다.

화면 일부만 낡았으면 낡은 쪽보다 그 둘을 잇는 것을 먼저 의심하십시오. 맞는 절반은 그 경로가 온전하다는 증거가 아닙니다. 깨진 단계를 아예 건너뛰는 이유로 맞은 경우가 많습니다.

### 통과하는 이웃은 허가가 아닙니다 {#neighbour-passing}

옆 파일이 쓰는 방식대로 썼는데 내 것만 검사에 걸리는 일은 여기서 흔합니다. 그러면 내가 세부를 틀렸다고 결론짓게 됩니다. 실제로 그럴 때도 있습니다. 그러나 이웃이 통과하는 이유가 나에게는 적용되지 않는 경우가 많고, 적어도 셋입니다.

- **기록된 예외입니다.** `token:lint`와 같은 계열은 새로 추가된 위반만 막고 기존 위반은 예산으로 들고 있습니다. 그래서 health 패널마다 있는 `text-slate-600`은 누군가 적어 둔 부채이지 관례가 아닙니다. 같은 방식으로 쓴 새 패널은 걸리고 옆의 것들은 통과합니다.
- **그 자리에서만 정당했습니다.** 저장소 전체에 `nosemgrep`이 세 곳 있는데, 어떤 디렉터리에는 같은 형태 스물세 곳이 그것 없이 쓰여 있습니다. 거기에 네 번째 억제를 다는 것은 다음 사람에게 그 규칙은 눌러도 된다고 가르치는 셈이었습니다.
- **검사가 그것을 보지 못합니다.** 옆 컴포넌트의 i18n 키가 추출 검사를 통과하고 똑같아 보이는 내 키는 걸린 적이 있는데, 그쪽 키가 템플릿 리터럴이라 정적 분석기가 읽지 못하고 동적 키로 분류한 것이었습니다. 그 위치는 애초에 검증된 적이 없습니다.

셋은 밖에서 보면 똑같이 생겼고, 그것이 셋을 다 적는 이유입니다. 베이스라인만 아는 사람은 베이스라인을 확인하고 아무것도 없으니 이웃이 관례라고 결론짓습니다. 복사하기 전에 어느 쪽인지 확인하십시오.

네 번째는 이웃이 통과하는 것과는 다른 경우입니다. 이웃에서 가져온 것이 옳으면서 동시에 틀릴 수 있고, 한 덩어리로 가져오면 그 이음매가 안 보입니다. 배정 캐리포워드 테스트가 옆 파일에서 픽스처 둘을 가져와야 했습니다. 세션과 데이터베이스 게이트입니다. 테스트가 파라미터 이름으로도 쓰는 픽스처를 import하면 재정의가 되므로 둘 다 로컬로 옮겨 썼습니다. 세션 픽스처는 공용 버전이 없었고 게이트는 있었습니다. 함께 옮기면서 ER66이 없애려던 사설 게이트를 다시 만들었습니다. 게이트를 가리키는 것은 아무것도 없었습니다. 멀쩡한 것에 붙어서 왔기 때문입니다. 하나보다 많이 가져올 때는 각각에 대해 따로 물으십시오.

<span id="로컬-실행-postgres도-redis도-실행마다-따로-씁니다"></span>

### 로컬 실행: Postgres도 Redis도 실행마다 따로 씁니다 {#running-locally}

이 스위트는 실제 Postgres와 실제 Redis에 붙고, 둘 다 자동으로 격리되지 않습니다. 같은 데이터베이스나 같은 Redis 인덱스를 가리키는 실행 둘은 서로 간섭하는데, 간섭하는 방식이 아주 다릅니다.

**데이터베이스**를 공유하면 곧바로 드러납니다. alembic이 거부하거나, 테스트가 자기가 쓰지 않은 행을 읽습니다. "브랜치마다 데이터베이스 하나"가 관행으로 자리 잡은 이유가 그것입니다. 실행마다 따로 만드십시오.

```bash
createdb bomlens_portal_mybranch          # 또는 docker exec ... psql -c 'CREATE DATABASE ...'
export DATABASE_URL=postgresql+asyncpg://trustedoss:trustedoss@localhost:5432/bomlens_portal_mybranch
```

**Redis 인덱스**를 공유하면 조용합니다. 그래서 관행이 생기지 않았습니다. Celery 브로커가 거기 있으므로, 다른 실행이 띄운 워커가 이 실행이 발행한 메시지를 그대로 가져갑니다. 작업은 도착하지 않고 테스트는 시간 초과까지 기다리며, 그 실패는 지금 손에 든 코드의 결함처럼 보입니다. 아무도 쓰지 않는 인덱스를 잡으십시오.

```bash
export REDIS_URL=redis://localhost:6379/7   # 비어 있는 아무 인덱스
```

`conftest.py`가 세션 시작 시 이것을 확인해, 인덱스에 이미 키가 있으면 개수와 표본을 찍고 실행을 멈춥니다. 아무것도 지우지 않습니다. 공유 중인 인덱스를 비우면 실행 중인 다른 쪽이 깨지기 때문입니다. 자기 실행이 남긴 것이면 직접 지우고, 아니면 자리를 옮기십시오.

CI에는 이 준비가 필요 없습니다. 잡마다 Postgres와 Redis 컨테이너를 따로 받으므로 워크플로의 고정된 URL이 이미 그 잡 전용입니다.

### 데이터베이스가 없을 때의 판정은 실행 환경이 정한다 {#db-required}

스키마가 필요한 테스트는 `tests._db_required`를 부릅니다. 이 모듈이 예전에는 같이 다루던 두 상황을 나눕니다.

데이터베이스가 없는 것은 환경의 사실입니다. Postgres를 띄우지 않은 노트북이거나 존재하지 않는 데이터베이스를 가리키고 있으면 그 테스트들은 건너뜁니다. 아무것도 준비하지 않고도 스위트를 돌릴 수 있는 것이 이 덕분입니다. `BOMLENS_PORTAL_TESTS_REQUIRE_DB`가 다스리는 것이 이 경우입니다. CI에서는 켜 둡니다. 거기서는 데이터베이스가 있다고 약속된 환경이므로 없는 것이 잘못입니다.

데이터베이스는 응답하는데 마이그레이션이 되지 않는 것은 결함입니다. 그리고 CI에서든 노트북에서든 같은 결함입니다. 그래서 이쪽은 플래그와 무관하게 어디서나 실패합니다. 로컬에서 건너뛰면 마이그레이션을 깨뜨린 사람이 방금 돌린 실행이 아니라 CI에서 그 사실을 알게 됩니다.

둘 중 어느 쪽인지는 연결을 열어 판정하고, 마이그레이션이 낸 오류 문구를 읽어 판정하지 않습니다. 드라이버마다 판마다 문구가 달라지므로 맞춰 볼 대상이 아닙니다.

이렇게 나눈 이유는 알아 두는 편이 좋습니다. 이전 동작은 무해해 보였기 때문입니다. `alembic upgrade head`가 실패하면 모든 모듈이 건너뛰었으므로, 마이그레이션을 깨뜨린 PR은 스키마가 필요한 테스트를 전부 건너뛰게 만들고, 깨진 마이그레이션을 잡아야 할 잡이 0으로 끝났습니다. 일부러 깨뜨린 마이그레이션으로 확인한 값은 이렇습니다. 통합 쪽이 1824건, 단위 쪽이 989건을 건너뛰었고, 두 잡을 빨갛게 만든 것은 게이트가 아예 없던 소수의 모듈이었습니다. 게이트가 작동해서가 아닙니다.

같은 측정에서 헬퍼의 두 가지 성질이 따라 나옵니다.

- 마이그레이션은 프로세스당 한 번만 시도하고 결과를 기억합니다. 실패도 기억합니다. 예전에는 모듈마다 각자 시도했으므로, 하나가 깨지면 첫 모듈만 진짜 오류를 보고하고 나머지는 중간에 멈춘 체인을 다시 올리다 만난 `relation "..." already exists`를 보고했습니다. 다시 시도해도 성공할 수 없고, 참인 진단을 거짓 진단으로 바꾸기만 합니다.
- 데이터베이스를 쓰는 모듈은 그것에 대한 게이트를 가져야 합니다. 세션만 열고 마이그레이션을 부르지 않는 모듈은 앞선 다른 모듈이 스키마를 만들어 둔 동안만 통과하고 혼자 돌리면 실패합니다. `test_database_gates_are_shared.py`가 그런 모듈이 있으면 실패하고, 새 모듈이 헬퍼를 부르는 대신 게이트를 자기 손으로 복사하면 역시 실패합니다.

CI와 같은 조건으로 보려면 값을 켜고 돌립니다.

```bash
BOMLENS_PORTAL_TESTS_REQUIRE_DB=1 pytest tests/integration
```

### Coverage {#coverage}

```bash
pytest --cov=. --cov-report=term-missing --cov-report=xml
```

**변경된 라인** 기준 line coverage ≥ 80 %를 목표로 합니다. CI는 두 스위트를 별도 잡(`test (backend-unit)`, `test (backend-integration)`)으로 돌리고, `coverage-gate (backend)`가 두 잡의 커버리지 데이터를 합쳐 두 가지를 판정합니다. 전체 트리는 `fail_under = 80`으로, 브랜치가 바꾼 라인은 `diff-cover`로 같은 80 % 기준을 적용합니다. 둘 중 하나라도 미달이면 잡이 실패합니다.

<span id="샤드와-테스트별-시간-제한"></span>

### 샤드와 테스트별 시간 제한 {#shards-and-the-per-test-timeout}

CI는 `tests/unit`과 `tests/integration`을 각각 여러 샤드로 나눠 돌립니다. 샤드마다 별도 잡이고, PostgreSQL과 Redis도 각자 따로 씁니다. `pytest --shard K/N`은 파일 단위로만 나누며 `tests/unit/shard_durations.json`과 `tests/integration/shard_durations.json`의 소요 시간을 가중치로 씁니다. `test (backend-unit)`과 `test (backend-integration)` 잡이 각 샤드의 결과를 모읍니다. 두 잡은 모든 샤드가 성공하고, 수집된 파일이 모든 샤드를 통틀어 정확히 한 번씩 실행됐을 때만 통과합니다. 백엔드 테스트를 작성할 때는 다음 두 가지를 지킵니다.

- 다른 파일이 남긴 행, 키, 파일에 의존하지 않습니다. 두 파일이 서로 다른 샤드에서 실행될 수 있습니다. 한 파일 안의 실행 순서는 이전과 같습니다.
- 샤드 실패는 같은 옵션으로 로컬에서 재현합니다. 예: `pytest --shard 2/8 tests/integration`, `pytest --shard 1/4 tests/unit`.

가중치를 갱신하려면 최근 실행의 `backend-unit-durations`와 `backend-integration-durations` 아티팩트를 내려받아 `tests/unit/shard_durations.json`과 `tests/integration/shard_durations.json`에 덮어씁니다. 가중치가 오래되면 샤드 간 시간 차이가 커질 뿐, 파일이 빠지거나 두 번 실행되지는 않습니다. 가중치 파일에 없는 단위 테스트 파일에는 목록에 있는 파일들의 중앙값을 가중치로 씁니다.

<span id="프런트엔드만-바꾼-풀-리퀘스트"></span>

### 프런트엔드만 바꾼 풀 리퀘스트 {#frontend-only-pull-requests}

풀 리퀘스트가 바꾼 파일이 모두 `apps/frontend/` 아래에 있으면, CI는 백엔드만 읽는 잡을 건너뜁니다. 대상은 `lint`와 `typecheck`의 백엔드 잡(잡은 시작하지만 단계를 실행하지 않고 통과합니다), 통합 테스트 샤드, `postgres-init L1 role contract`, `image-scan (worker)`, `coverage-gate (backend)`입니다. 브랜치 보호 규칙은 건너뛴 잡을 통과로 봅니다. `test (backend-integration)`은 샤드를 의도적으로 건너뛰었다는 안내를 남기고 통과합니다. 백엔드 단위 테스트 샤드는 그대로 실행합니다. 단위 테스트가 `apps/frontend` 아래 파일(카탈로그 미러, 로캘 파일, `apps/frontend/src` 라이선스 검사)을 읽기 때문입니다. `docs-site/`나 `apps/frontend/` 밖의 파일을 바꾸면 모든 잡이 실행되고, `main` 푸시, 야간 정기 실행, 수동 실행도 마찬가지입니다.

`apps/frontend`를 읽는 백엔드 테스트를 새로 추가한다면 `tests/unit` 아래에 둡니다. `tests/integration` 아래의 테스트는 프런트엔드만 바꾼 풀 리퀘스트에서 실행되지 않으므로, 그 테스트를 깨뜨리는 프런트엔드 변경이 그대로 머지될 수 있습니다.

CI는 모든 백엔드 테스트에 테스트별 시간 제한(`--timeout`, pytest-timeout의 thread 방식)을 겁니다. 제한을 넘긴 테스트가 있으면 실행이 끝나고 모든 스레드의 스택이 출력됩니다. 메인 스레드 스택의 제목이 `MainThread running <테스트 ID>`이므로, 픽스처에서 멈춘 경우에도 어느 테스트인지 알 수 있습니다.

<span id="레이아웃-가이드"></span>

### 레이아웃 가이드 {#layout-rule-of-thumb}

- **Unit:** 테스트 대상 함수는 DB, HTTP, Celery를 사용하지 않습니다. 경계에서 mock합니다.
- **Integration:** 라우트를 FastAPI TestClient로 종단 간 실행합니다. 이미 실행 중인 실제 PostgreSQL에 접속하며([로컬 실행](#running-locally) 참고) **SQLAlchemy는 mock하지 않습니다.**
- **E2E (backend):** `tests/e2e/golden/`이 픽스처 프로젝트를 실제 도구로 스캔해 커밋된 baseline과 비교합니다([골든 게이트](./golden-and-ui-gates.md#golden-trivy-db) 참고). 브라우저 E2E는 Playwright가 주력입니다.

<span id="frontend--portalpage-하네스-기반-playwright"></span>

## Frontend — `PortalPage` 하네스 기반 Playwright {#frontend--playwright-with-the-portalpage-harness}

`apps/frontend/tests/_harness/PortalPage.ts`가 도메인 언어로 된 Page Object를 정의합니다. **테스트 코드는 `page.click(...)`을 직접 호출하지 않습니다.**

<span id="왜-하네스인가"></span>

### 왜 하네스인가 {#why-the-harness}

도메인 동사로 표현된 테스트는 UI 변화에도 살아남습니다. 동일 시나리오를 비교해 보세요.

```ts
// ❌ 부서지기 쉬움 — 마크업이 바뀌면 깨짐
await page.goto("/projects");
await page.click("a:has-text('Projects')");
await page.waitForSelector("table");

// ✅ 안정적 — 제품 언어로 표현
await portal.gotoProjects();
```

<span id="하네스에-동사-추가"></span>

### 하네스에 동사 추가 {#add-a-verb-to-the-harness}

새 화면이나 흐름을 추가할 때는 **먼저 `PortalPage`에 동사를 추가**한 다음 시나리오를 작성하세요.

```ts
// apps/frontend/tests/_harness/PortalPage.ts
async gotoProjects(): Promise<void> {
  await this.page.goto(`${this.baseUrl}/projects`);
  await this.expectProjectListVisible();
}
```

하네스의 동사는 100개를 훌쩍 넘어, `PortalPage.ts`와 그 옆의 화면별 하네스 클래스에 나뉘어 있습니다. 동사를 추가하기 전에 시험하려는 화면의 동사를 먼저 읽으십시오. 그 동사들만 읽고도 제품의 사용자 여정을 다시 풀어낼 수 있어야 합니다.

<span id="실행"></span>

### 실행 {#run}

```bash
cd apps/frontend
npm run test:e2e          # 모든 시나리오
npm run test:e2e -- --grep "api keys"   # 필터링
npm run test:e2e -- --headed   # 브라우저 표시, 디버깅 시 유용
```

E2E 실행 전 dev 스택이 떠 있어야 합니다(`docker-compose -f docker-compose.dev.yml up -d`).

<span id="적대적-입력--parametrize-필수"></span>

## 적대적 입력 — parametrize 필수 {#adversarial-input--parametrize-is-mandatory}

**신뢰할 수 없는 입력**을 파싱하는 코드는 적대적 케이스의 parametrize 매트릭스로 반드시 검증해야 합니다. 포털은 이미 한 번 당했습니다 — chore PR #7의 재귀적 `normalize_spdx_id`는 88 % 커버리지에서도 separator-only 토큰으로 DoS를 허용했습니다.

<span id="적용-대상"></span>

### 적용 대상 {#surfaces-in-scope}

- 레지스트리 메타데이터 파서(`packages/`, `npm`, `pypi`, `cargo`, `go.mod`).
- Webhook URL·페이로드 파서(GitHub, GitLab, Slack, Teams).
- SPDX·CycloneDX 표현식 정규화기.
- OAuth `state`·`code` 파서.
- 사용자 콘텐츠가 regex, 경로, 셸로 보간되는 모든 곳.

<span id="매트릭스"></span>

### 매트릭스 {#the-matrix}

각 표면에 대해 **최소** 다음 적대적 입력으로 parametrize.

| 분류 | 예시 |
|---|---|
| Separator-only 토큰 | `"AND"`, `"OR"`, `"WITH"`, `"OR OR OR"`, `" "` |
| Scheme 남용 | `"javascript:alert(1)"`, `"file:///etc/passwd"`, `"data:text/html,..."` |
| 과대 크기 | 1 MiB 문자열, 65 535 nested parens, 10 000자 URL |
| 제어 바이트 | CRLF (`"\r\n"`), null byte (`"\x00"`), BOM (`"﻿"`) |
| Unicode 트릭 | RTL override (`"‮"`), homoglyph(`"аpple"` 키릴), zero-width(`"​"`) |
| 빈 / 공백 | `""`, `"   "`, `"\t\n"` |

`pytest.mark.parametrize`를 사용하고 각 케이스에 라벨을 붙여 실패 메시지가 진단 정보가 되게 하세요.

```python
@pytest.mark.parametrize(
    "raw,expected",
    [
        pytest.param("MIT", "MIT", id="happy-path"),
        pytest.param("MIT OR Apache-2.0", "MIT", id="or-takes-the-first"),
        pytest.param("MIT AND Apache-2.0", None, id="and-is-refused"),
        pytest.param("AND", None, id="separator-only-token"),
        pytest.param("javascript:alert(1)", None, id="scheme-abuse"),
    ],
)
def test_normalize_spdx_id(raw: str, expected: str | None) -> None:
    assert normalize_spdx_id(raw) == expected
```

적대적 parametrize는 fuzzing의 대체가 아니라 보완입니다. 이미 알려진 케이스를 회귀 차단하기 위해 parametrize에 의존합니다.

## 옮긴 절 {#moved-sections}

이 쪽의 절 가운데 일부를 다른 쪽으로 옮겼습니다. 이 쪽의 옛 앵커로 연결된 링크는 여기로 옵니다. 새 위치는 다음과 같습니다.

- [보강 규칙 — 2026-06 검증 캠페인이 가르쳐 준 것](./test-hardening-rules.md)<span id="보강-규칙--2026-06-검증-캠페인이-가르쳐-준-것"></span><span id="hardening-rules--what-the-2026-06-validation-campaign-taught-us"></span><span id="1-보안-단언은-권한--상태-매트릭스로"></span><span id="1-security-assertions-are-permission--state-matrices"></span><span id="2-같은-어휘가-두-곳에-있으면-정합-테스트가-의무"></span><span id="2-duplicated-vocabularies-require-a-contract-test"></span><span id="3-persist-경계-테스트는-실물-도구-출력-채록-픽스처로"></span><span id="3-persistence-boundary-tests-use-recorded-real-tool-output"></span><span id="4-문서가-오라클이다"></span><span id="4-the-docs-are-an-oracle"></span><span id="5-라이프사이클-시퀀스는-별도-테스트-카테고리"></span><span id="5-lifecycle-sequences-are-a-test-category"></span><span id="6-쓰기를-하는-코드는-그것을-실행하는-테스트를-가진다"></span><span id="6-code-that-writes-owns-a-test-that-runs-it"></span><span id="7-새-단언이-지키는-것을-깨뜨려-실패하는지-본다"></span><span id="7-break-what-a-new-assertion-guards-and-watch-it-fail"></span><span id="8-변이가-이유-없이-살아남으면-적용-여부를-먼저-보고-그다음-두-번째-층을-찾는다"></span><span id="8-when-a-mutation-survives-for-no-clear-reason-check-it-landed-then-look-for-a-second-layer"></span>
- [SCA 판정을 읽는 모듈 목록](./verdict-access-contract.md#judgment-read-sites)<span id="judgment-read-sites"></span><span id="sca-판정을-읽는-모듈-목록"></span><span id="which-modules-read-the-sca-verdict"></span><span id="finding-episode-write-sites"></span><span id="결과-이력은-한-함수가-기록한다"></span><span id="one-function-writes-the-finding-history"></span>
- [회귀망은 의도적으로 두 겹](./golden-and-ui-gates.md#two-regression-nets-on-purpose)<span id="회귀망은-의도적으로-두-겹"></span><span id="two-regression-nets-on-purpose"></span><span id="golden-trivy-db"></span><span id="골든-게이트와-고정한-취약점-db"></span><span id="the-golden-gate-and-its-pinned-advisory-database"></span>
- [디자인 게이트 — 색과 픽셀](./golden-and-ui-gates.md#design-gates)<span id="design-gates"></span><span id="디자인-게이트--색과-픽셀"></span><span id="design-gates---colour-and-pixels"></span>

## Coverage 게이트 상세 {#coverage-gate}

머지 게이트는 `.github/workflows/ci.yml`에서 강제됩니다.

- **Unit + integration 합산:** 전체 line coverage ≥ 80 %, 그리고 **PR이 바꾼 라인** 기준 ≥ 80 %. 두 스위트는 별도 잡으로 돌고 `coverage-gate (backend)`가 합친 뒤에 판정합니다. 한쪽 잡만 놓고 보는 숫자는 뜻이 없기 때문입니다.
- **E2E (Playwright):** PR 게이트에 포함되지 않습니다. 이 스위트는 나이틀리 일정과 수동 `workflow_dispatch`에서만 실행되므로 PR을 올려도 돌지 않습니다. 핵심 시나리오는 `apps/frontend/tests/e2e/`에 있고 해당 기능과 함께 추가합니다. 사용자에게 보이는 흐름을 바꿨다면 직접 실행하거나 메인테이너에게 워크플로 실행을 요청하세요. 나머지 CI 없이 Playwright만 돌리려면 `gh workflow run e2e.yml --ref <branch>`를 실행합니다. `gh workflow run ci.yml`은 다른 작업과 함께 모두 돌립니다.
- **디자인 토큰:** [골든 게이트와 디자인 게이트](./golden-and-ui-gates.md#design-gates)에서 설명한 `token:lint` 래칫.
- **시각·접근성:** [골든 게이트와 디자인 게이트](./golden-and-ui-gates.md#design-gates)에서 설명한 `ui-gates.yml`.

합쳐진 `coverage.xml`은 실행에 `backend-coverage` 아티팩트로 첨부되고, 빠진 라인은 `coverage-gate` 로그에 나옵니다. diff coverage 실패는 `apps/backend`에서 `diff-cover coverage.xml --compare-branch=origin/main`으로 로컬에서 재현할 수 있습니다.

<span id="함께-보기"></span>

## 함께 보기 {#see-also}

- [시작하기](./getting-started.md) — 먼저 dev 스택부터.
- [코딩 표준](./coding-standards.md) — 테스트가 검증하는 규칙.
- [테스트 보강 규칙](./test-hardening-rules.md) - 새 테스트가 따르는 규칙
- [판정과 이력 접근 규칙](./verdict-access-contract.md) - SCA 판정을 읽는 모듈
- [골든 게이트와 디자인 게이트](./golden-and-ui-gates.md) - 야간 점검과 디자인 게이트
