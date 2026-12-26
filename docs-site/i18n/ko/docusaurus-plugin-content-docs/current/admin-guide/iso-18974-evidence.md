---
id: iso-18974-evidence
title: 전사 현황과 ISO/IEC 18974 증적
description: 보안 검사 기록을 읽는 전사 DevSecOps 엔드포인트와 ISO/IEC 18974 증적 엔드포인트.
sidebar_label: ISO/IEC 18974 증적
---

# 전사 현황과 ISO/IEC 18974 증적 {#company-wide}

이 쪽은 프로젝트 전체의 보안 검사 기록을 읽는 엔드포인트와, 그 기록으로 만든 ISO/IEC 18974 증적을 설명합니다. 검사 결과를 올리고 저장하는 방법은 [보안 검사 결과 업로드](./security-check-uploads.md)에, 실행 한 건을 읽는 엔드포인트는 [결과 읽기](./security-check-uploads.md#reading-results)에 있습니다.

아래 엔드포인트도 로그인한 사용자의 액세스 토큰만 받습니다. `/v1/dashboard`
아래 두 엔드포인트는 호출한 사용자가 볼 수 있고 보관되지 않은 프로젝트를 모두
셉니다. 다른 대시보드 엔드포인트와 같은 범위입니다.

| 엔드포인트 | 역할 | 내용 |
|---|---|---|
| `GET /v1/dashboard/devsecops` | Viewer | 팀별로 묶은 프로젝트마다 여섯 점검의 상태, 성숙도 분포, 최근 실패, ISO/IEC 18974 요약 |
| `GET /v1/dashboard/evidence/iso-18974` | Viewer | 항목마다 기록이 있는 프로젝트 수와 대상 프로젝트 수 |
| `GET /v1/projects/{project_id}/evidence/iso-18974` | Viewer | 프로젝트 하나의 항목별 상태와 기록으로 가는 링크 |

성숙도 분포는 3단계를 두 가지로 나눕니다. 요구하는 점검을 모두 실행하는
프로젝트와 해당 없음으로 선언한 점검이 있는 채로 3단계가 된 프로젝트입니다.
최근 실패는 최근 `days`일(1~30, 기본 7) 동안의 실행 가운데 처리에 실패했거나,
도구가 끝까지 실행되지 않았다고 보고했거나, CI가 실패로 보고한 실행입니다. 목록에는
최신 20건을 담고 `recent_failure_count`는 전체 건수를 셉니다.

행렬은 팀 50개, 프로젝트 500개까지 보여 주며 성숙도가 낮은 프로젝트가 먼저
옵니다. 빠진 부분은 `truncated`, `team_count`, `shown_team_count`,
`project_count`, `shown_project_count`로 알려 줍니다. 합계, 분포, 실패 건수,
증적 요약은 항상 모든 프로젝트를 기준으로 합니다.

증적 항목의 상태는 `recorded`, `partial`, `none`, `out_of_scope` 넷 중 하나입니다.
포털은 자기가 가진 기록만 가리킬 수 있으며, 각 프로젝트의 현재 스캔(성공했고
대체되지 않은 스캔)에서 읽습니다.

| 항목 | 기록 |
|---|---|
| 4.1.5.1 | SCA나 컨테이너 점검이 `covered`. 절차 자체는 문서이므로 `partial`까지만 됨 |
| 4.3.1.1 | 스캔 예약이 동작하고, 성공한 스캔에 릴리스 라벨이 두 개 이상 있음 |
| 4.3.1.2 | 릴리스 라벨이 있는 성공한 스캔(`partial`: 라벨 없는 현재 성공 스캔) |
| 4.3.2.1 | SCA나 컨테이너 점검이 성공했고, 새 취약점 데이터로 다시 매칭한 스캔이 있음 |
| 4.3.2.2 | 상태를 지정한 취약점 결과(`partial`: VEX로 내보낼 현재 성공 스캔) |
| 4.1.4.2 | 프로그램 지표가 생기기 전까지 `none` |
| 4.1.1, 4.1.2, 4.1.3, 4.2.1, 4.2.2 | `out_of_scope`: 조직 문서로 준비하며 `organization_documents`에 적혀 있음 |

여러 프로젝트를 합칠 때는 모든 프로젝트에 기록이 있으면 `recorded`, 어느
프로젝트에도 기록이 전혀 없으면 `none`, 그 밖에는 `partial`입니다. SAST, IaC,
DAST 실행은 어느 항목에도 세지 않고, 시크릿 탐지는 Trusted OSS 대응표에 연결된
항목이 없습니다. 이 점검들은 `other_checks`에 따로 나옵니다. 모든 응답에는 인증
판정이 아니라는 고지가 영어와 한국어로 붙습니다.

<!-- docs-uat: id=devsecops-dashboard-401 kind=api url=/v1/dashboard/devsecops expect=status:401 tier=nightly -->
- 토큰이 없으면 대시보드는 401입니다.

<!-- docs-uat: id=devsecops-dashboard-200 kind=api auth=admin url=/v1/dashboard/devsecops expect=status:200 tier=nightly -->
- 토큰이 있으면 업로드가 없어도 대시보드는 200입니다.

<!-- docs-uat: id=devsecops-dashboard-days-422 kind=api auth=admin url=/v1/dashboard/devsecops?days=31 expect=status:422 tier=nightly -->
- `days`가 1~30을 벗어나면 422입니다.

<!-- docs-uat: id=iso18974-evidence-org-200 kind=api auth=admin url=/v1/dashboard/evidence/iso-18974 expect=status:200 tier=nightly -->
- 전사 증적은 200입니다.

<!-- docs-uat: id=iso18974-evidence-project-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/evidence/iso-18974 expect=status:200 tier=nightly -->
- 볼 수 있는 프로젝트는 200입니다.

<!-- docs-uat: id=iso18974-evidence-project-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/evidence/iso-18974 expect=status:404 tier=nightly -->
- 없거나 볼 수 없는 프로젝트는 404입니다.
