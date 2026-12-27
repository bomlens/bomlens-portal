---
id: users-and-teams
title: 사용자 및 팀
description: BomLens Portal의 사용자·팀 관리 — RBAC 역할, 마지막 슈퍼 관리자 보호, 초대, 조직 vs. 팀 모델.
sidebar_label: 사용자 및 팀
---

# 사용자 및 팀

포털은 권한을 조직 하나, 팀 여러 개, 역할 네 가지(슈퍼 관리자, 팀 관리자, 개발자, 열람자)로 모델링합니다. 사용자는 여러 팀에 속할 수 있고, 슈퍼 관리자는 팀이 없을 수도 있습니다. 프로젝트는 팀에 귀속됩니다. 배포당 정확히 하나의 조직이 존재합니다.

:::note 대상 독자
배포를 구성하고 팀과 멤버를 관리하는 슈퍼 관리자, 그리고 자기 역할의 권한을 확인하려는 팀 관리자.
:::

## 모델

```
Organization (배포당 하나)
├── 슈퍼 관리자            - 시스템 전반(install.sh 이후의 본인)
├── Team A
│   ├── 팀 관리자          - 팀의 프로젝트와 승인 처리
│   └── 개발자             - 스캔 실행, 결과 분류
└── Team B
    └── ...
```

- **Organization** — 배포의 경계. 슈퍼 관리자는 조직 단위.
- **Team** — 프로젝트·스캔·결과가 속하는 단위.
- **User** — 이메일 + 비밀번호(또는 데모 SaaS의 OAuth ID)를 가진 사람.

## 역할 {#roles}

| 화면의 역할 이름 | CSV·API·`.env`의 값 | 범위 | 권한 |
|---|---|---|---|
| **슈퍼 관리자** | **`super_admin`** | 조직 전반 | 모든 admin 화면(`/admin/**`). 팀 생성·삭제. 모든 프로젝트 편집. 모든 감사 로그 읽기. |
| **팀 관리자** | **`group_admin`** | 팀별 | 팀 소유 프로젝트 편집. 팀의 라이선스 정책·게이트 정책·알림 라우팅 설정. 승인 처리. 팀 API 키와 서비스 계정 관리. 사람을 추가·제거하거나 팀의 이름·slug·설명을 바꾸는 일은 슈퍼 관리자가 합니다. |
| **개발자** | **`developer`** | 팀별 | 팀 프로젝트 읽기. 프로젝트 생성·편집. 스캔 실행·취소. 결과 분류(VEX 상태). 멤버·설정 관리는 불가. |
| **열람자** | **`viewer`** | 팀별 | 포털 전반 읽기 전용: 프로젝트, 컴포넌트, 취약점, 라이선스, 의무사항, SBOM, 보고서, 검색, 승인 대기열, 라이선스 정책. 스캔 실행이나 편집은 할 수 없고, 소스 트리·자격 증명·감사 로그에도 접근할 수 없습니다. |

역할은 **여러 팀에 걸쳐 누적**됩니다 — 사용자는 한 팀에서 `group_admin`이고 다른 팀에서 `developer`일 수 있습니다. 역할은 프로젝트 소속 팀 기준으로 평가됩니다. 모든 쓰기 동작은 역할이 정확히 일치하는지가 아니라 등급을 기준으로 판단하므로, `viewer`는 별도의 권한 체계가 아니라 `developer`보다 한 단계 낮은 등급입니다.

두 번째 열의 값만 CSV 가져오기, API, `DEFAULT_MEMBER_ROLE`·`OIDC_GROUP_ROLE_MAP` 설정이 받아들이는 표기입니다. 팀 관리자의 값은 `group_admin`이며, 0.31.0 이전 문서가 쓰던 `team_admin`은 받지 않습니다. 가져오기 화면은 이 값이 든 CSV를 거부하고, API는 요청 전체를 `422`로 거절합니다. `DEFAULT_MEMBER_ROLE=team_admin`은 경고만 남기고 `viewer`로 처리하며, 이 값을 쓴 `OIDC_GROUP_ROLE_MAP` 항목은 버려져 해당 사용자는 다음 로그인 때 `viewer`로 내려갑니다.

`super_admin`은 팀별 역할이 **아닙니다** — 팀 멤버십과 무관하게 조직 전반 접근을 부여합니다.

## Users 페이지

<!-- docs-uat: id=users-list-api kind=api auth=admin url=/v1/admin/users expect=status:200 tier=nightly -->
`/admin/users` 페이지는 배포 내 모든 계정을 역할 배지, 활성화 상태, 마지막 로그인 시간, 팀 멤버십 카운트와 함께 보여줍니다. 이메일·이름으로 검색하고 역할·상태로 필터링할 수 있습니다. 적용된 필터는 바 아래에 칩으로 표시됩니다. **내보내기**는 필터 바 오른쪽 끝에, **가져오기**는 페이지 머리에 있고 둘 다 보조 버튼입니다. 페이지 크기와 페이지 이동은 표 아래에 있습니다.

![Admin Users 페이지 — 검색·필터 툴바와 역할·상태 컬럼이 있는 사용자 표](/img/screenshots/admin-users-list.png)

<!-- docs-uat: id=teams-list-api kind=api auth=admin url=/v1/admin/teams expect=status:200 tier=nightly -->
`/admin/teams` 페이지는 팀 목록과 각 팀이 보유한 프로젝트·멤버 수를 보여줍니다:

![Admin Teams 페이지 — 팀별 멤버·프로젝트 카운트](/img/screenshots/admin-teams-list.png)

## 여러 명을 한 번에 추가하기 {#bulk-onboarding}

**/admin/users → 가져오기**에 CSV를 넣으면 파일에 있는 사람을 모두 추가하고,
행마다 결과를 알려 줍니다. 첫 줄이 열 이름입니다.

```csv
email,full_name,team_id,role
ada@example.com,Ada Lovelace,3f1c...,developer
grace@example.com,Grace Hopper,3f1c...,viewer
```

필수는 `email` 하나입니다. `role`은 `group_admin`(팀 관리자)·`developer`·`viewer` 중
하나여야 하고, 비워 두면 배포 설정 `DEFAULT_MEMBER_ROLE`을 따릅니다. 이 값을
지정하지 않았다면 `developer`입니다. `super_admin`은 여기서 부여할 수 없습니다.

<!-- docs-uat: id=users-export-api kind=api auth=admin url=/v1/admin/users/export expect=status:200 tier=nightly -->
**내보내기**는 같은 열을 씁니다. 내려받은 파일을 고쳐서 그대로 다시 넣을 수
있고, 양쪽 어디에도 비밀번호는 담기지 않습니다.

password 열도 받지만 대개 필요하지 않습니다. 통합 인증으로 로그인하는
배포라면 비워 두십시오. 비밀번호가 없는 계정으로 만들어지고, 그 사용자는 통합
인증으로 로그인합니다. 비밀번호가 필요하면 사용자가 로그인 화면의 **비밀번호를
잊으셨나요?** 링크로 직접 설정합니다. 값을 넣으면 가입할 때와 같은 정책으로
검사합니다.

형식이 틀린 값(알 수 없는 역할 등)이 있는 행이 하나라도 있으면 요청 전체가 거절됩니다. 화면은 파일을 보내지 않고(`unknown_role`), API는 요청 전체를 `422`로 거절합니다. 서비스 단계의 실패만 행마다 독립입니다. 이미 계정이 있는 주소 하나가 앞뒤 행을 막지 않고 결과 표는 모든 행을 보여 줍니다. 한 요청은 500행까지이므로 큰 파일은 나누세요. 내보내기는 `is_active`와 `last_login_at`를 더하고 사람마다 팀 하나만 담으며 50,000행을 넘으면 `413`입니다.

**일괄 비활성화**는 API 전용이며(`POST /v1/admin/users/bulk-deactivate`, 본문 `{"user_ids": ["<uuid>", ...]}`) 화면이 없습니다. 보호 장치는 그대로입니다. 자기 계정과
마지막 활성 관리자는 비활성화할 수 없으며, 목록에 넣더라도 실패한 행 하나로
돌아올 뿐 전체가 거부되지는 않습니다. 이미 비활성인 사람은 변경 없음으로
표시됩니다. 비활성화하면 그 사람의 세션이 끊기고, 그 사람이 발급한 API 키도
멈춥니다. [서비스 계정](./api-keys.md)의 키는 예외입니다.

:::note 자동화가 사람과 함께 멈춥니다
API 키 인증은 발급자가 아직 활성인지 확인합니다. 그래서 사람을 비활성화하면
그 사람이 발급한 키를 쓰던 파이프라인이 함께 멈춥니다. 퇴사 전에 해당 키를
서비스 계정으로 옮기십시오.
:::

## 새 사용자 온보딩

이번 릴리스에서 포털은 초대 이메일을 보내지 않습니다. 새 사용자는 회사 이메일로 `/register`에서 **셀프 가입**하며, 비밀번호 정책은 가입 시점에 강제됩니다(8자 이상, bcrypt cost 12, 흔한 비밀번호 제외).

가입 후, `super_admin`이 사용자를 적절한 팀에 추가하고 역할을 배정합니다.

1. 사용자에게 `/register`에서 가입을 요청합니다.
2. **/admin/users**에 사용자가 나타나면 사용자 드로어를 엽니다.
3. [동료 온보딩](#onboarding-teammates)의 방법으로 선택한 역할의 팀 멤버십을 부여합니다.

<span id="동료-온보딩"></span>

## 동료 온보딩 {#onboarding-teammates}

`<your-host>`를 포털의 주소로 바꾸십시오.

팀 구성원 관리는 슈퍼 관리자만 할 수 있으며 팀 관리자에게 위임하는 기능은 없습니다. 흐름은 다음과 같습니다.

1. `/admin/teams`에서 **새 팀**으로 팀을 만듭니다.
2. 동료가 `https://<your-host>/register`에서 셀프 가입합니다.
3. 입력칸에 넣을 UUID는 API에서 확인합니다. 팀은 `GET /v1/admin/teams`, 사용자는 `GET /v1/admin/users` 응답의 `id`입니다. 화면에는 나오지 않습니다.
4. 사용자 드로어를 열어 **팀 UUID**와 역할을 입력하고 **역할 변경**을 선택합니다. 드로어의 소속 목록은 읽기 전용입니다. 또는 팀 드로어에서 **사용자 UUID**를 입력하고 역할(`developer`가 안전한 기본값)을 고른 뒤 **멤버 추가**를 선택합니다.

결과: 동료는 다음 로그인부터 팀의 프로젝트를 볼 수 있습니다. 스크립트로 대량 온보딩할 때는 `POST /v1/admin/teams/{team_id}/members {user_id, role}`를 씁니다.

## 통합 인증 첫 로그인 {#auto-registration}

포털을 조직의 통합 인증에 연결한 경우, 한 번도 로그인한 적 없는 사람은
기본적으로 계정을 받지 못하고 거부됩니다. 회사 구성원은 모두 인증에 성공할 수
있지만 그중 일부만 포털 계정을 갖도록 정해져 있고, 명단은 관리자가 유지하는
것이기 때문입니다.

`AUTH_AUTO_REGISTER=true`로 두면 첫 로그인에 계정을 만듭니다. 이때 받는 것은
다음과 같습니다.

- 계정과 본인 개인 팀
- 그룹 매핑(`OIDC_GROUP_ROLE_MAP`)을 설정했다면 그 그룹에 대응하는 등급
- 매핑은 있는데 그 사람의 그룹이 하나도 맞지 않으면 최소 등급. 그룹을 매핑한
  배포는 "어느 그룹에도 속하지 않음"이 무엇을 뜻하는지 이미 말한 셈입니다
- 매핑 자체가 없으면 `DEFAULT_MEMBER_ROLE`. 일괄 가져오기가 따르는 설정과
  같습니다

:::caution 명단을 닫으려면 설정 두 개가 필요합니다
`AUTH_AUTO_REGISTER=false`는 통합 인증 쪽 문만 닫습니다. `/register` 가입
화면이 또 하나의 문이고 기본값은 열림입니다. 회사 주소로 직접 가입한 다음
통합 인증으로 로그인하면, 콜백이 방금 본인이 만든 계정에 인증 정보를 연결해
줍니다. 결국 앞의 설정이 막으려던 계정을 그대로 갖게 됩니다.

`AUTH_SELF_REGISTRATION=false`도 함께 지정하십시오. 둘 다 끄면 명단은
관리자가 유지하는 것이 됩니다.
:::

거부 메시지는 다른 로그인 실패와 구분되지 않습니다. 디렉터리에 있는 사람은
누구나 로그인 화면에 닿을 수 있으므로, "인증은 됐지만 계정이 없다"고 알려 주면
어떤 주소가 등록돼 있는지 확인하는 수단이 됩니다.

호스팅 제공자(GitHub, Google)는 이 설정의 영향을 받지 않고 첫 로그인에 계정을
만듭니다. 가입이란 원래 그런 것이기 때문입니다.

## 접근 권한 변경이 언제 반영되는지 {#permission-cache}

따로 설정하지 않았다면 즉시입니다. 인증된 요청마다 사용자와 팀 소속을 읽으므로
강등·비활성화·팀 제외는 바로 다음 요청부터 적용됩니다.

`PERMISSION_CACHE_TTL_SECONDS`는 그 즉시성을 일부 내주고 데이터베이스 조회를
줄입니다. 기본값은 꺼짐입니다. 여기 적은 값이 곧 권한 회수가 반영되지 않을 수
있는 최대 시간입니다. 그 시간 동안은 어떤 워커가 변경 전 등급으로 응답할 수
있습니다. 다만 프로젝트 생성과 보관, 스캔 시작, SBOM 업로드처럼 프로젝트가 속한
그룹에서 `developer` 역할이 필요한 작업은 매번 역할을 다시 읽으므로, `viewer`로
강등하거나 그룹에서 제외하면 바로 거부됩니다. 프로젝트의 웹훅 비밀값 발급도
`group_admin` 역할을 매번 다시 읽습니다. 반면 `super_admin`을 해제한 경우와,
`group_admin`에서 강등했을 때 그 역할이 필요한 나머지 작업은 이 시간만큼 늦게
반영될 수 있습니다.

포털에서 변경하면 캐시가 지워지기는 하지만, 그 요청을 처리한 워커에서만
지워집니다. 배포 기본값은 워커 4개(Docker Compose) 또는 파드 2개 × 워커
4개(Helm)이므로, 강등 직후의 요청 대부분은 여전히 예전 답을 가진 워커로
갑니다. 이 지움은 보조 수단일 뿐이고, 모든 워커를 설명하는 숫자는 수명
하나입니다.

300초를 넘는 값은 300으로 잘립니다. 먼저 손볼 것은 데이터베이스 커넥션
풀(`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`)이고, 이 설정은 권한 조회가 실제 비용임을
측정한 뒤에 켤 만합니다.

### 언제 켤 만한가 {#permission-cache-criteria}

셋이 함께 성립할 때만 켭니다. 하나라도 아니면 `0`으로 둡니다.

1. 인증된 읽기의 p95가 목표를 넘습니다.
2. 연결 풀을 이미 이 배포 규모에 맞게 조정했습니다(`DB_POOL_SIZE`,
   `DB_MAX_OVERFLOW`). 계산식은
   [`.env.example`](https://github.com/bomlens/bomlens-portal/blob/main/.env.example)의
   안내를 봅니다.
3. 조직이 위에서 말한 권한 회수 지연 상한을 규정으로 수용했습니다. 우연히
   그렇게 된 것이 아니라야 합니다.

셋이 다 성립해도 이 설정이 얻는 것은 크지 않습니다. 인증된 읽기 요청 하나가
실측한 SQL 문장 수는 5개이고, 그중 1개가 로그인한 사용자의 역할과 팀 소속을
다시 만드는 조회입니다(예전에는 같은 조회가 두 문장으로 나뉘어 총 6개였는데,
앞선 개선에서 중복 문장을 없애 5개가 됐습니다). 이 캐시가 없앨 수 있는 것은
남은 그 한 문장뿐이라, 요청 전체 SQL의 약 20%입니다. 그 20%와 위 권한 회수
지연 시간을 저울질한 뒤에 켜십시오.

:::caution 비활성화가 특히 중요합니다
강등된 사람은 여전히 조회할 수 있습니다. 비활성화된 사람은 접근이 끊겨야
하는데, 수명을 설정해 두면 만료 전까지는 모든 워커에서 끊기지 않습니다. 회수가
즉시 적용돼야 한다면 이 값을 `0`으로 두십시오. "비활성화됨"과 "아무 데도 닿을
수 없음"이 같은 순간이 되는 설정은 그것뿐입니다.
:::

## 기존 사용자를 팀에 추가

사용자는 여러 팀에 소속될 수 있습니다. 기존 사용자 추가:

1. 슈퍼 관리자로 **/admin/teams** → 팀 → **멤버**를 엽니다.
2. **멤버 추가** → **사용자 UUID** 입력([동료 온보딩](#onboarding-teammates) 참고) → 역할 선택.

사용자가 즉시 추가됩니다; 이메일 확인 단계 없음(이미 계정 보유).

## 사용자 역할 변경

**/admin/users → 사용자** 드로어에는 사용자의 소속 목록(읽기 전용)과 역할 입력란이 있습니다. 팀마다 다른 역할을 가질 수 있습니다. 한 팀의 역할을 정하려면 그 팀의 UUID를 입력하고 역할을 고른 뒤 **역할 변경**을 선택합니다. `super_admin`은 전역 역할이라 팀이 필요 없습니다.

감사 로그는 변경을 `users` 쓰기로 기록하며 역할 diff가 `diff` 컬럼에 담깁니다(감사 행의 `target_table`은 `users`).

## 팀에서 사용자 제거

1. 슈퍼 관리자로 **/admin/teams** → 팀 → **멤버** → 사용자 → **제거**를 클릭합니다.

사용자는 팀의 프로젝트 접근을 잃지만 계정은 남습니다. 계정 자체를 비활성화하려면 [비활성화](#사용자-비활성화) 참고.

## 마지막 슈퍼 관리자 보호 {#last-super-admin-protection}

포털은 조직의 마지막 활성 `super_admin` 강등·비활성화를 **거부**합니다. 사전 체크는 `SELECT … FOR UPDATE` 트랜잭션 안에서 실행되어 동시 강등 시도가 경합되지 않고 직렬화됩니다. 시도하면 API가 다음을 반환합니다.

```json
{
  "type": "about:blank",
  "title": "Last Super Admin Protected",
  "status": 422,
  "detail": "At least one active super_admin must remain in the organization.",
  "instance": "/v1/admin/users/01H…/role",
  "last_super_admin_protected": true
}
```

`last_super_admin_protected: true` 확장 필드는 클라이언트가 본 가드를 일반적인 422 검증 실패와 구분할 수 있게 합니다.

마지막 슈퍼 관리자 교체:

1. 다른 사용자를 `super_admin`으로 먼저 승격.
2. 그 다음 원래 사용자를 강등·비활성화.

가드는 두 계층으로 강제됩니다.

1. **API 계층** — `admin_user_service`의 `SELECT … FOR UPDATE` 행 락 카운트가 commit 전에 강등·비활성화 시도를 거부.
2. **DB 계층** — PostgreSQL 트리거(`trg_last_super_admin`, 마이그레이션 `0013`)가 활성 슈퍼 관리자 수를 0으로 만드는 모든 `UPDATE`/`DELETE`에 대해 `SQLSTATE 23514`를 발생. 직접 `psql` 쓰기로 API를 우회하더라도 동일하게 차단됩니다. 어느 계층이 잡았든 동일한 `last_super_admin_protected` Problem Details 확장 필드가 반환됩니다.

## 비활성화된 슈퍼 관리자 복구 {#recovering-a-deactivated-super-admin}

[마지막 슈퍼 관리자 보호](#last-super-admin-protection) 가드에도 불구하고 **마지막** 슈퍼 관리자 행의 `is_active`가 `false`로 뒤집힌 경우 — 예를 들어 배포 DB 대상 통합 테스트가 `deactivate_user`를 트립했거나, 다른 슈퍼 관리자가 교체자를 승격하기 전에 본인을 강등한 경우 — 설치 시 `scripts/install.sh`가 사용한 부트스트랩 스크립트를 같은 방식으로 다시 실행합니다. 스크립트는 기존 행을 감지해 저장된 비밀번호는 건드리지 않고 `is_active` 만 다시 `true`로 올립니다.

<!-- docs-uat: id=users-recover-superadmin kind=shell ctx=host tier=nightly waiver=production-compose-operator-recovery-with-placeholder-creds -->
```bash
docker-compose -f docker-compose.yml exec -T \
  -e ADMIN_EMAIL="admin@example.com" \
  -e ADMIN_PASSWORD="<기존 비밀번호 — 12자 이상>" \
  backend python -m scripts.create_super_admin
```

스크립트 동작 순서:

1. `ADMIN_EMAIL`로 행을 조회.
2. 행이 존재하고 `super_admin`이며 비활성 상태이면 `is_active`를 `true`로 되돌리고 커밋한 뒤 `super admin <email> reactivated`를 출력합니다. 저장된 비밀번호 해시는 **그대로 둡니다**(행이 비활성된 사실만 잊은 경우 재실행이 비파괴적으로 동작하도록).
3. 행이 존재하고 이미 활성이면 `super admin <email> already exists — noop`을 출력한 뒤 0으로 종료합니다.
4. 행이 존재하지만 `super_admin`이 **아니면** 에러를 출력한 뒤 비0으로 종료합니다. 재실행 전에 수동으로 승격·교체해야 합니다.
5. 일치하는 행이 없으면 전달된 비밀번호로 새 슈퍼 관리자를 생성합니다.

:::caution 재활성화 경로에서는 비밀번호가 유지됩니다
`ADMIN_PASSWORD` 값은 행이 생성될 때만 사용됩니다. 재활성화 경로에서는 비밀번호 해시가 그대로 유지되므로 **현재** 비밀번호를 그대로 전달하면 됩니다(새 비밀번호 아님). 비밀번호도 잊었다면 재활성화로 `is_active`가 회복된 뒤 [비밀번호 재설정](../user-guide/auth-and-profile.md#비밀번호-재설정) 절차를 따르거나, 0.31.1부터는 다른 슈퍼 관리자에게 [재설정 링크를 보내 달라고](#send-a-password-reset-link) 요청할 수도 있습니다.
:::

:::note 왜 UI 버튼이 아닌 재실행 방식인가요?
UI에서 *마지막* 관리자를 재활성화하면 부트스트랩 역설이 발생합니다 — 버튼을 누를 활성 관리자가 없으니까요. 스크립트는 백엔드 컨테이너 안에서 DB 자격증명으로 직접 실행되므로 어떤 슈퍼 관리자도 로그인할 수 없는 상황에서도 안전한 복구 해치 역할을 합니다. 동작은 멱등합니다 — 이미 활성인 행에는 영향이 없습니다(no-op).
:::

## 로그인하지 못하는 사용자 돕기 {#sign-in-recovery}

**/admin/users → 사용자** 드로어에 이를 위한 동작이 셋 있습니다. 서로 다른 문제에
대한 답이며, 모두 감사 로그에 남습니다.

### 비밀번호를 잊어버린 경우 {#send-a-password-reset-link}

0.31.1부터 **비밀번호 재설정**은 새 비밀번호를 정할 수 있는 링크를 사용자에게 메일로
보냅니다. 어느 릴리스에서나 사용자가 로그인 화면의 <strong>비밀번호를 잊으셨나요?</strong>에서 같은
링크를 직접 요청할 수 있습니다.

1. **/admin/users** → 사용자 → **비밀번호 재설정**.
2. 확인합니다. 새 메일의 발송 작업이 등록되면 사용자가 이미 받은 링크는 더 이상 쓸
   수 없습니다.

링크는 계정의 이메일 주소로만 갑니다. 로그인 화면에서 요청할 때 받는 링크와 같아서
한 시간 동안 한 번만 쓸 수 있습니다. 관리자에게는 링크가 보이지 않으며, 로그와 감사
로그에도 남지 않습니다.

화면의 완료 메시지는 발송 작업을 등록했다는 뜻이며, 메일이 도착했다는 뜻이 아닙니다.
사용자가 메일을 받지 못했다면 메일을 보내는 작업자의 로그를 확인합니다.

<!-- docs-uat: id=password-reset-mail-worker-logs kind=shell ctx=host tier=nightly waiver=production-compose-log-grep-diagnostic -->
```bash
docker-compose -f docker-compose.yml logs --tail=500 worker-default \
  | grep -E 'email_|notification_channel_'
```

`email_send_failed`는 메일 서버에 연결하지 못했거나 서버가 일시적으로 거절했다는
뜻이며, 작업자가 다시 시도합니다. `notification_channel_skipped`는 작업자에
`SMTP_HOST`가 없다는 뜻입니다.

메일을 보내지 않은 경우에는 화면이 이유를 알려 줍니다. 이때 사용자가 이미 받은
링크는 계속 쓸 수 있습니다.

| 이유 | 할 일 |
|---|---|
| 비활성화된 계정 | 먼저 활성화합니다. |
| 외부 계정으로 로그인하고 비밀번호가 없는 사용자 | 외부 계정으로 로그인할 수 있으면 할 일이 없습니다. 비밀번호가 필요하면 사용자가 로그인 화면의 **비밀번호를 잊으셨나요?** 링크로 직접 설정합니다. |
| 얼마 전에 발급한 링크를 아직 쓸 수 있음 | 사용자에게 메일함을 확인하도록 안내하거나 기다립니다. 간격은 `PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS`이고 기본값은 5분입니다. 사용자가 직접 요청한 링크도 포함합니다. |
| 메일 설정이 없음 | 백엔드와 작업자에 [SMTP 변수](../reference/env-variables.md)를 설정합니다. |
| 발송 작업을 등록하지 못함 | Redis가 실행 중인지 확인한 뒤 다시 시도합니다. 이 오류가 표시되기까지 최대 10초가 걸릴 수 있습니다. Redis가 늦게 응답한 경우에는 쓸 수 없는 링크가 담긴 메일이 사용자에게 갈 수 있습니다. 사용자가 이미 받은 링크와 다음에 보내는 링크는 쓸 수 있습니다. |

### 비밀번호를 확인하기도 전에 거절되는 경우

로그인 실패 횟수는 이메일 주소 단위로 셉니다. 그래서 본인이 하지 않은 추측 때문에
주소가 거절될 수 있습니다. **로그인 잠금 해제**가 그 횟수를 지웁니다.

1. **/admin/users** → 사용자 → **로그인 잠금 해제**.
2. 확인합니다.

비밀번호 재설정을 마쳐도 횟수는 지워집니다. 재설정은 비밀번호가 아니라 받은
편지함을 요구하므로, 이 동작은 편지함까지 쓸 수 없게 된 사용자를 위한 것입니다.
다른 것은 건드리지 않습니다. 비밀번호도, 열려 있는 세션도, 2단계 인증도 그대로
남습니다.

### 인증 앱을 잃어버린 경우

**2단계 인증 해제**는 2단계 인증을 쓰는 계정에만 나타납니다. 설정 여부와 저장된
비밀값, 아직 쓰지 않은 복구 코드를 모두 지우고 열려 있던 세션을 끊습니다.

1. **/admin/users** → 사용자 → **2단계 인증 해제**.
2. 확인합니다.

해제 사실은 포털 알림으로 사용자에게 전달됩니다. 이 알림이 이 동작을 사후에
확인할 수 있게 만드는 부분입니다. 해제를 요청한 적 없는 사용자가 해제되었다는
사실을 알게 됩니다.

요청이 정말 본인에게서 왔는지를 포털 계정이 아닌 다른 경로로 확인한 뒤에만
실행하세요. 이 동작은 비밀번호를 훔친 사람이 그래도 부딪히게 되는 통제를
없애는 것이고, 그 통제를 없애 달라는 요청이야말로 비밀번호를 훔친 사람이 보낼
내용입니다.

복구 코드가 아직 있는 사용자에게는 관리자가 필요하지 않습니다. 여섯 자리를 묻는
자리에 복구 코드를 입력하면 로그인되고, 그다음 `/profile`에서 새 묶음을 발급받을
수 있습니다.

## 오래 쓰지 않은 계정 찾기 {#unused-accounts}

<!-- docs-uat: id=users-unused-api kind=api auth=admin url=/v1/admin/users?activity=unused&unused_days=90 expect=status:200 tier=nightly -->
**/admin/users**의 **활동** 필터는 30일, 90일, 180일 이상 사용하지 않은 계정을 오래된 것부터 보여줍니다. API에서는 `GET /v1/admin/users?activity=unused&unused_days=90`입니다. `unused_days`는 1에서 3650까지 받고 기본값은 90입니다.

계정의 최근 활동은 다음 가운데 가장 늦은 시각입니다.

- 마지막 로그인
- 마지막 세션 갱신(로그인 상태로 둔 브라우저는 다시 로그인하지 않고 갱신합니다)
- 감사 로그에 남은 그 사람의 마지막 변경 작업
- 그 사람이 발급한 API 키의 마지막 사용

표의 **최근 활동** 열(**최근 로그인** 옆)과 계정 상세 창에 이 시각이 나옵니다. 계정 비활성화처럼 관리자가 그 계정에 한 작업은 그 계정의 활동으로 세지 않습니다. 거절된 갱신 요청과 2단계 인증에서 멈춘 로그인도 세지 않습니다.

<!-- docs-uat: id=users-never-api kind=api auth=admin url=/v1/admin/users?activity=never expect=status:200 tier=nightly -->
**활동 기록 없음**(`activity=never`)은 위 네 가지가 하나도 없는 계정입니다. 만든 지 얼마 안 된 계정도 포함되므로 목록에 생성 시각이 함께 나옵니다. 이 계정들은 미사용 목록에는 나오지 않습니다.

<!-- docs-uat: id=users-unused-days-needs-activity kind=api auth=admin url=/v1/admin/users?unused_days=30 expect=status:422 tier=nightly -->
`activity=unused` 없이 `unused_days`를 보내면 422로 거절합니다. 서비스 계정은 목록에 나오지 않으며 **/integrations**에서 관리합니다.

결과는 기록을 근거로 한 추정이므로 조치하기 전에 확인하세요.

- 세션 갱신은 0.31.1부터 감사 로그에 그 사람의 이름으로 남습니다. 그 전의 갱신은 토큰 기록이 남아 있는 약 일주일 동안만 보입니다. 업그레이드 직후에는 몇 달 동안 갱신만 해 온 사람이 미사용으로 보일 수 있습니다.
- 오래된 감사 로그를 지우면 그 이전의 활동은 알 수 없습니다. 감사 로그 보존 기간을 필터로 고르는 기간보다 길게 두세요.
- 사람을 비활성화하면 그 사람이 발급한 API 키도 동작을 멈춥니다. 비활성화하기 전에 **/integrations**의 **발급자** 열에서 그 사람의 주소를 찾아, 파이프라인에 아직 필요한 키는 교체하세요. 고른 기간보다 드물게 쓰는 키(예: 1년에 한 번 하는 릴리스용)는 발급자를 목록에서 빼 주지 않습니다.
- 비활성화된 사람의 키로 온 요청은 거절되지만 키의 마지막 사용 시각은 갱신되며, 그 사람의 최근 활동도 새로워집니다.

자동으로 비활성화되는 계정은 없습니다.

## 사용자 비활성화

비활성화는 모든 세션과 refresh 토큰을 회수합니다. 사용자는 로그인할 수 없습니다. 감사 로그 항목은 유지(행 추가 전용)됩니다.

1. **/admin/users** → 사용자 → **비활성화**.
2. 확인.

같은 화면에서 한 번의 클릭으로 재활성화 가능합니다.

비활성화가 오프보딩 동작입니다. 개인정보 삭제는 두 사람이 승인하는 별도의 [익명화](./user-anonymisation.md) 절차로 처리합니다.

## 팀 생성 {#creating-a-team}

`super_admin` 전용.

1. **/admin/teams**에서 페이지 머리글 오른쪽의 **새 팀**을 클릭합니다. 목록 위에 생성 양식이 열립니다.
2. 이름, slug, 설명(선택)을 입력합니다.
3. **팀 생성**을 클릭합니다.

팀의 첫 멤버는 다음 화면에서 배정합니다.

## 중첩 그룹 {#nested-groups}

한 팀은 그 아래에 다른 팀을 얼마든지 중첩할 수 있습니다. 한 단계가 더 있는 정도가 아니라 그룹 계층 구조입니다. 이 제품에서 "팀"과 "그룹"은 같은 대상을 가리킵니다. 이 문서는 멤버십과 역할을 이야기할 때는 **팀**이라고 쓰고, 계층 구조에서의 위치, 즉 부모·자식·그 아래 전체 가지를 이야기할 때는 **그룹**이라고 씁니다. 부모가 없는 그룹은 조직의 루트에 있으며, 중첩이 생기기 전 모든 팀이 있던 자리와 같습니다.

아래 두 동작 모두 `super_admin` 전용이며, **/admin/teams**의 그룹 상세 드로어에서 실행합니다.

### 그룹 이동 {#moving-a-group}

1. **/admin/teams** → 그룹 열기 → **이동**.
2. **새 상위 그룹** → 그룹을 선택하거나, 부모에서 떼어내려면 <strong>조직 최상위 (상위 그룹 없음)</strong>을 선택합니다.
3. **이동**.

<!-- docs-uat: id=groups-move-atomic-subtree kind=manual tier=manual -->
전체 하위 트리가 한 번의 작업으로 이동합니다. 이동한 그룹의 모든 하위 그룹은 그 자리를 그대로 유지하고, 이동 지점 위쪽의 조상 체인만 바뀝니다.

**새 상위 그룹** 목록은 아래 두 가드레일을 이미 만족하는 그룹만 보여 주므로, 화면 자체가 잘못된 이동을 구성하지 못하게 막습니다.

- **같은 조직만.** 그룹은 자신이 속한 조직 안의 그룹으로만 이동할 수 있습니다.
- **자기 하위 트리 밑으로는 이동 불가.** 그룹은 자기 자신이나 자신의 하위 그룹 밑으로 이동할 수 없습니다. 그렇게 하면 그 그룹이 자기 자신의 조상이 됩니다.

<!-- docs-uat: id=groups-move-cycle-409 kind=manual tier=manual -->
두 가드레일을 어떻게든 건너뛰고 요청이 API에 직접 도달해도 서버는 여전히 거부합니다. 그룹을 자기 자신이나 자신의 하위 그룹 밑으로 이동하면 `409`(`Group Cycle Detected`, 확장 필드 `cycle_detected: true`)가 반환됩니다.

<!-- docs-uat: id=groups-move-cross-org-422 kind=manual tier=manual -->
다른 조직에 속한 그룹 밑으로 이동하면 `422`(`Cross-Organization Move Not Allowed`, 확장 필드 `cross_organization_move: true`)가 반환됩니다. 일반적인 배포에는 조직이 정확히 하나뿐이므로 대상 그룹이 속할 다른 조직 자체가 없습니다. 이 검사는 일반적인 관리 작업으로는 걸릴 일이 없는 구조적 안전장치입니다.

이동은 하위 트리가 따르는 정책을 바꾸므로, 같은 조직에서 검사 정책 변경이나 변경 요청 결정이 기록되는 동안에는 기다립니다. 10초를 넘게 기다리면 `503`(`Group Hierarchy Busy`)을 반환하고 아무것도 옮기지 않습니다. 다시 시도하십시오.

이동하면 프로젝트가 새 경로를 따라 정책을 정하므로 빌드 게이트나 검사 정책이 약해질 수 있습니다. 이동은 승인을 기다리지 않지만, 감사 기록에 약해지는 프로젝트(보관한 프로젝트 포함) 수와 ID가 남습니다. 옮기기 전에 `GET /v1/admin/teams/{group_id}/reparent-preview?new_parent_id=...`로 같은 내용을 확인할 수 있습니다([자세히](../reference/check-policies-api.md#other-writes)).

이동은 서비스로 가는 연결을 그 서비스 소유 그룹의 트리 밖에 남겨 프로젝트의 서비스 등급을 낮출 수도 있습니다. 조직이 변경 승인을 요구하는 동안(`loosening_only`나 `all`)에는 이런 이동을 `409`(`group-move-lowers-service-tier`)로 거절하며, 응답에 서비스 이름과 프로젝트 수(보관한 프로젝트 포함)가 들어 있고 아무것도 옮기지 않습니다. 미리보기는 이를 `refused`로 알려 줍니다. 먼저 변경 요청을 거쳐 프로젝트의 연결을 해제하세요([서비스](../reference/services-api.md#link-approval)). `off`에서는 그대로 옮깁니다.

### 하위 그룹 만들기

1. **/admin/teams** → 부모 그룹 열기 → **하위 그룹 추가**.
2. 이름, `slug`, 설명(선택).
3. **하위 그룹 생성**.

<!-- docs-uat: id=groups-subgroup-inherits-org kind=manual tier=manual -->
새 그룹은 부모의 조직을 자동으로 물려받습니다. 루트 팀을 만들 때와 달리 여기에는 조직 선택 항목이 없습니다.

<!-- docs-uat: id=groups-subgroup-slug-conflict-409 kind=manual tier=manual -->
부모의 다른 직계 자식이 이미 쓰는 `slug`는 아무것도 쓰기 전에 `409`(`Group Slug Conflict`)로 거부됩니다.

### 권한 상속

그룹의 내용을 자신의 직접 멤버십 목록 밖에서도 볼 수 있는지는 `GROUP_CASCADE_ENABLED` 설정이 결정하며, 기본값은 켜짐입니다. 설정 자체와 끄는 방법은 [`.env.example`](https://github.com/bomlens/bomlens-portal/blob/main/.env.example)에 있습니다. 켜면 실무에서 바뀌는 점은 다음과 같습니다.

<!-- docs-uat: id=groups-cascade-nearest-wins kind=manual tier=manual -->
- **가장 가까운 멤버십이 우선합니다.** 어떤 그룹에서 사용자의 유효 역할은 그 그룹에서 루트 쪽으로 올라가며 만나는 가장 가까운 직접 멤버십의 역할입니다. 두 단계 위에서 `group_admin`을 겸하는 `developer`도 자신에게 더 가까운 그룹에서는 여전히 `developer`입니다. 자식 그룹의 강등은 항상 부모의 승격을 덮어쓰고, 그 반대는 성립하지 않습니다.
<!-- docs-uat: id=groups-cascade-sibling-isolation kind=manual tier=manual -->
- **형제 그룹은 서로 격리됩니다.** 한 그룹의 멤버십은 형제 그룹에 대해 아무리 깊어도 아무것도 말해 주지 않습니다. 접근은 하나의 조상 라인을 따라서만 아래로 흐르고, 옆으로는 전혀 흐르지 않습니다.
<!-- docs-uat: id=groups-cascade-subtree-widening kind=manual tier=manual -->
- **접근 가능 범위가 하위 트리 전체로 넓어집니다.** 어떤 그룹에 직접 멤버십이 있는 사람은 그 아래 전체에 접근할 수 있습니다. 대시보드, 검색, 인벤토리, 스캔 목록, 프로젝트 목록, 라이선스 정책 목록, 컴포넌트 승인 목록까지 모두 그 그룹 하나가 아니라 하위 트리 전체로 넓어집니다.
<!-- docs-uat: id=groups-cascade-existence-hiding kind=manual tier=manual -->
- **존재를 숨기는 처리는 그대로 적용됩니다.** 사용자의 접근 가능 범위 밖에 있는 그룹은 지금의 플랫 모델과 똑같이 403이 아니라 404를 반환합니다. 눈에 보이는 예외 하나는 그룹 상세 페이지의 조상 브레드크럼입니다. 뷰어가 열 수 없는 조상이라도 이름은 루트까지 전부 표시되는데, 이는 자신이 트리 어디에 있는지 알려 주기 위한 것일 뿐 그 조상을 열게 해 주거나 그 밖의 다른 정보를 알려 주지는 않습니다.
<!-- docs-uat: id=groups-cascade-superadmin-bypass kind=manual tier=manual -->
- **`super_admin`은 이 설정과 무관합니다.** 켜든 끄든 게이트 계층에서 플랫 검사와 캐스케이드 검사를 모두 건너뜁니다.

`GROUP_CASCADE_ENABLED`를 끄면 모든 검사가 중첩이 생기기 전 팀이 가졌던 플랫 동작으로 정확히 돌아갑니다. 사용자의 역할과 접근 가능 범위는 그룹이 어떤 부모에 속해 있든 상관없이 오직 직접 멤버십만으로 결정됩니다.

:::note 라이선스·게이트 정책은 별도 방식으로 해석됩니다
프로젝트의 유효 라이선스·게이트 정책은 이미 그룹의 조상을 거슬러 올라가 정책이 설정된 가장 가까운 조상까지 걸어가서 정해집니다. 위의 상속과 같은 최근접 우선 구조이지만, 이 해석은 무조건 실행되며 `GROUP_CASCADE_ENABLED`와 무관합니다. 이 설정을 끄면 그룹의 내용을 누가 볼 수 있는지가 바뀔 뿐, 프로젝트에 어떤 정책이 적용되는지는 바뀌지 않습니다. [정책 설계](../best-practices/policy-design.md) 참고.
:::

:::caution 게이트별 검사 정책은 이 설정을 따릅니다
게이트별 [검사 정책](../reference/check-policies-api.md)은 예외입니다. `GROUP_CASCADE_ENABLED`가 꺼져 있는 동안 그룹의 검사 정책 행은 그 그룹에만 적용되고, 행을 바꿀 때의 판정과 승인도 그 그룹만 보고 이루어집니다. 설정을 켜면 이런 행이 모두 하위 그룹에도 적용되며, 꺼져 있을 때 승인된 행도 새 승인 없이 하위 그룹으로 퍼집니다. 켜기 전에 하위 그룹의 적용 정책(`GET /v1/check-policies/groups/{group_id}` 또는 `GET /v1/check-policies/projects/{project_id}`)을 읽고, 퍼지게 될 그룹 행을 검토하십시오. 설정이 반대였을 때 계산된 변경 요청은 설정을 바꾼 뒤 적용되지 않습니다. 승인은 409 `apply_unavailable`로 응답하므로 요청자가 다시 요청해야 합니다.
:::

### /groups 화면의 위치

**/admin/teams**는 관리 화면입니다. `super_admin` 전용이며 그룹을 이동하거나 하위 그룹을 만들 수 있는 유일한 곳입니다. **/groups**는 별도의 읽기 전용 화면으로, 인증된 구성원이라면 누구나 메인 내비게이션에서 들어갈 수 있습니다. 이 화면은 그 사람의 멤버십(직접 또는 캐스케이드로 상속받은)이 허용하는 그룹만 보여 주며, 드릴다운 탐색과 전체 트리를 대상으로 한 평면 이름 검색을 제공합니다.

<!-- docs-uat: id=groups-list-api kind=api auth=user url=/v1/groups expect=status:200 tier=nightly -->
/groups의 그룹 상세 페이지는 조상 브레드크럼, 직접 멤버와 캐스케이드로 상속받은 멤버를 나눈 두 섹션, 하위 그룹, 프로젝트를 보여 줍니다. 여기에는 이동이나 생성 동작이 없습니다. 그런 동작은 `/admin/teams`에만 있습니다.

<!-- docs-uat: id=groups-detail-404-hidden kind=api auth=user url=/v1/groups/00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
존재하지 않는 그룹이든 호출자가 접근할 수 없는 그룹이든 똑같이 `404`를 반환합니다.

:::note 캐스케이드로만 닿는 그룹에서 새 프로젝트를 만들 때
상단 바의 활성 팀 선택기 하나가 새 프로젝트가 어느 팀 소속으로 만들어질지를 결정합니다. /groups의 그룹 상세 페이지에서 **새 프로젝트**를 클릭하면 이 선택기가 캐스케이드로는 보이지만 직접 멤버십은 없는 그룹을 가리키게 될 수 있습니다. 프로젝트 생성 폼은 직접 멤버가 아닌 그룹으로는 제출할 수 없으므로, 다른 팀을 조용히 대신 골라 주는 대신 **활성 팀 확인 필요**라는 명시적 안내를 보여 줍니다. 상단 바의 팀 전환기로 직접 소속된 팀을 고른 뒤 프로젝트를 만드십시오. 이는 예상된 동작이며 버그가 아닙니다.
:::

## 팀 이름 변경

팀 이름은 `super_admin`만 변경할 수 있고, 다른 사용자는 `404`를 받습니다. 팀의 `name`, `slug`, `description`은 `PATCH /v1/admin/teams/{team_id}`로 변경 가능합니다.

팀 보관(새 프로젝트 생성을 차단하면서 기존 프로젝트는 읽기 가능하게 유지하는 숨김 상태)는 로드맵 항목입니다. 이번 릴리스에서는 `super_admin`이 팀 이름을 변경하거나 팀을 삭제할 수 있습니다.

팀 삭제는 **가드**됩니다: `DELETE /v1/admin/teams/{team_id}`는 팀에 **보관되지 않은** 프로젝트가 남아 있으면 `409`(RFC 7807 본문에 `team_has_projects: true`와 `project_count`)로 거부되고, 어느 프로젝트든 queued/running 스캔이 있으면 `422`(`team_has_active_scans: true`)로 거부됩니다. 먼저 모든 프로젝트를 보관한 뒤(프로젝트 설정 → 보관) 팀을 삭제하세요. 하위 그룹이 있는 팀은 `409`(`Team Has Children`)로 거절되므로 하위 그룹을 먼저 삭제하거나 옮기세요. 다른 구성원이 남아 있는데 마지막 팀 관리자를 빼거나 내리면 `422`(`last_team_admin_protected`)이므로 다른 팀 관리자를 먼저 지정하세요. `GET /v1/admin/teams/{team_id}/delete-preview`는 삭제하면 정책이 느슨해지는 프로젝트를 보여 줍니다. 보관된 프로젝트는 삭제를 막지 않습니다. 라이브 프로젝트가 없으면 팀 삭제가 CASCADE로 그 프로젝트(및 스캔·finding)를 함께 제거합니다. 같은 조직에서 정책 변경, 변경 요청 결정, 그룹 이동이 기록되는 동안에는 삭제가 기다립니다. 10초를 넘으면 `503`(`Group Hierarchy Busy`)을 반환하고 아무것도 삭제하지 않습니다.

## 세션

| 토큰 | 수명 | 저장 |
|---|---|---|
| **Access 토큰 (JWT)** | 30분 | 메모리(인앱), `Authorization: Bearer …`. |
| **Refresh 토큰** | 7일, rotation + 재사용 탐지. | HttpOnly + Secure 쿠키, SameSite=Lax. |

재사용 탐지: refresh 토큰이 두 번 제시되면 토큰 패밀리 전체가 무효화되어 모든 디바이스에서 재인증을 강제합니다. 이는 refresh 토큰 탈취를 잡습니다.

## 정상 동작 확인

사용자 온보딩 후:

<!-- docs-uat: id=users-verify-signin kind=api auth=user url=/auth/me expect=status:200 fixture=seed_demo tier=nightly -->
1. 사용자가 가입 시 설정한 비밀번호로 `/login`에서 로그인 가능.
<!-- docs-uat: id=users-verify-active kind=sql ctx=postgres expect=rows:1 fixture=seed_demo tier=nightly -->
2. **/admin/users**가 사용자를 `is_active = true`로 표시.

   ```sql
   SELECT count(*) FROM users
    WHERE email = 'dev@demo.trustedoss.dev' AND is_active;
   ```

<!-- docs-uat: id=users-verify-membership-audit kind=manual tier=manual -->
3. 감사 로그에 팀-추가가 `memberships` insert로 기록.
<!-- docs-uat: id=users-verify-member-role kind=sql ctx=postgres expect=rows:>0 fixture=seed_demo tier=nightly -->
4. 사용자가 배정 역할로 팀 멤버 목록에 등장.

   ```sql
   SELECT count(*) FROM memberships m
     JOIN users u ON u.id = m.user_id
    WHERE u.email = 'dev@demo.trustedoss.dev'
      AND m.role = 'developer';
   ```

## 트러블슈팅

### 신규 사용자가 가입할 수 없음

셀프 가입은 기본적으로 열려 있습니다. 사용자가 정확한 URL(`/register`)로 접근하는지, 이메일이 기본 형식 검증을 통과하는지, 선택한 비밀번호가 정책(8자 이상, 흔한 비밀번호 제외)을 만족하는지 확인하세요.

### 자기 자신의 역할을 승격할 수 없음

자기 승격은 차단됩니다. 다른 `super_admin`에게 요청하세요. 본인이 유일한 슈퍼 관리자라면 다른 슈퍼 관리자가 변경해야 하므로 항상 둘 이상을 유지하세요.

### 팀에 추가 시 "User already exists"

이메일이 이미 포털 계정입니다(이미 다른 팀 소속일 수 있음). [동료 온보딩](#onboarding-teammates)을 그 사용자의 UUID로 진행하세요. 멤버십만 부착합니다.

## 로드맵

다음 기능들은 초기 문서에서 다른 곳에 기술되었으나 이번 릴리스에는 **반영되지 않았습니다**. 향후 마이너 릴리스를 위해 추적합니다.

- 24시간 일회성 활성화 링크와 `pending` 사용자 상태가 있는 이메일 기반 초대 흐름.
- 팀 보관 상태(읽기 접근은 보존하면서 숨김+비활성화).

## 함께 보기

- [API 키](./api-keys.md) — 서비스 계정 자격증명
- [감사 로그](./audit-log.md)
- [승인](../user-guide/approvals.md)
- [팀 구조](../best-practices/team-structure.md) — 팀을 나눌 때와 하위 그룹을 중첩할 때의 차이
