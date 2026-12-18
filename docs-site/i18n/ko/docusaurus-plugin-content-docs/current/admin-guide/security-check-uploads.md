---
id: security-check-uploads
title: 보안 검사 결과 업로드
description: SARIF 업로드를 처리하는 작업자, 저장소, 상한, 백업 동작을 설명합니다.
sidebar_label: 보안 검사 결과 업로드
---

# 보안 검사 결과 업로드

CI 작업은 SARIF 2.1.0 결과를
`POST /v1/projects/{project_id}/security-checks/sarif`로 보내고,
`GET /v1/security-check-runs/{run_id}`에서 처리 상태를 조회할 수 있습니다. 이
문서는 운영자가 알아야 할 구성을 설명합니다.

요청 필드, 상한, 오류 유형은 [SARIF 업로드 API](../reference/sarif-upload-api.md)
레퍼런스에 있습니다.

## 작업자

`worker-security-check`(Compose 서비스이자 Helm Deployment)만
`trustedoss.security_check` 큐를 소비합니다. 큰 문서 하나가 메모리 대부분을
쓰기 때문에 한 번에 작업 하나만 실행하며 메모리 상한은 3 GiB입니다. 백업,
복원, 10분마다 도는 업로드 파일 정리도 이 작업자가 실행합니다. 그래서 백업이나
복원이 오래 걸리면 업로드 처리가 늦어지고, 큰 업로드가 이어지면 백업과 복원이
늦어집니다.

상한은 `WORKER_SECURITY_CHECK_MEMORY_LIMIT`(Compose) 또는
`worker.securityCheck.resources`(Helm)로 바꿉니다.

## 저장소

업로드 파일은 `security-checks-data` 볼륨(Compose) 또는
`<release>-security-checks` 클레임(Helm)에 저장하며, backend와
`worker-security-check`가 마운트합니다.

| 볼륨 안의 경로 | 내용 | 백업 포함 |
|---|---|---|
| `incoming/` | 처리를 기다리는 업로드 원본입니다. 비밀 값이 들어 있을 수 있으며, 처리한 뒤 삭제합니다. | 제외 |
| `<프로젝트 id>/` | 증적으로 보관하는 정리본입니다. | 포함 |

정리본은 실행 기록이 보존 기간을 지나면 정리 작업이 삭제합니다([보존
기간](#retention) 참고). 다만 프로젝트, 도구, 스캔 대상, ref 수가 늘면 볼륨과 백업도
커지므로 여유 공간을 확인하십시오.

볼륨 전체를 스냅샷으로 뜨면 `incoming/`도 담깁니다. 이런 스냅샷은 비밀 값이
들어 있을 수 있는 자료로 다루십시오.

## 상한

| 상한 | 기본값 |
|---|---|
| 요청 본문 | 10 MiB(`SECURITY_CHECK_UPLOAD_MAX_BYTES`) |
| 역방향 프록시의 본문 상한 | 11 MiB(Compose는 `SECURITY_CHECK_PROXY_MAX_BODY_BYTES`, Helm은 `ingress.uploads.securityCheck.bodySize`) |
| 진행 중인 업로드 | API 키나 사용자당 6건, API 프로세스당 24건 |
| 프로젝트 하나에서 처리를 기다리는 실행 | 200건 |

프로세스의 업로드 자리와 대기 실행의 4분의 1은 해당 프로젝트의 기준 업로드
키만 쓸 수 있습니다. 그 밖의 업로드는 18건, 150건에서 503을 받습니다.

Helm의 ingress-nginx에서는 업로드 경로에 별도 Ingress가 있습니다. [업로드 크기
상한](../installation/helm.md#upload-limits)을 참고하십시오.

요청 상한을 올리면 프록시 상한도 함께 올리십시오. 프록시 상한을 넘는 요청은
API에 닿기 전에 프록시가 거절합니다.

## 응답 순서 {#response-order}

API는 다음 순서에서 처음 해당하는 응답을 돌려줍니다. 인증(401), 읽기 전용
키(403), 프로젝트 열람 권한(404), 역할(403), 호출 빈도(429)를 먼저 확인합니다.
그다음 본문의 크기(413), 형식(415), 내용(422)을 보고, 마지막으로 프로젝트나
실행의 상태(409)를 확인합니다. 서버 용량에 따른 응답(429, 503)은 본문을 읽기
전에 나가며, 본문이 너무 느리게 도착하면 408을 받습니다. 408, 429, 503은 다시
시도하십시오.

<!-- docs-uat: id=security-check-upload-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:401 tier=nightly -->
- 토큰이 없으면 프로젝트와 본문에 관계없이 401입니다.

<!-- docs-uat: id=security-check-upload-404 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:404 tier=nightly -->
- 볼 수 없는 프로젝트는 본문이 잘못됐더라도 404입니다.

<!-- docs-uat: id=security-check-upload-415 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sarif expect=status:415 tier=nightly -->
- 업로드할 수 있는 프로젝트에 `multipart/form-data`가 아닌 본문을 보내면 415입니다.

<!-- docs-uat: id=security-check-run-404 kind=api auth=admin url=/v1/security-check-runs/00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- 볼 수 없는 실행 id는 404입니다.

## 결과 조회 {#reading-results}

아래 엔드포인트는 로그인한 사용자의 액세스 토큰만 받습니다. API 키로 호출하면
401입니다. CI 작업이 가진 키로는 프로젝트 결과를 읽거나 그 키를 근거 키로
지정할 수 없습니다.

| `/v1/projects/{project_id}/security-checks` 아래 경로 | 역할 | 내용 |
|---|---|---|
| (이 경로 자체) | Viewer | 여섯 점검의 상태와 성숙도 단계 |
| `/runs` | Viewer | 최신순 실행 이력(`check_type`, `ref`, `trigger`, `baseline_eligible`, 최대 100인 `limit`, `cursor`) |
| `/runs/{run_id}/rules` | Viewer | 규칙별 결과 건수 |
| `/runs/{run_id}/document` | Developer | gzip으로 압축한 정제 SARIF 사본 |
| `/upload-keys` | Developer | 업로드에 쓸 수 있는 API 키, 지금 업로드할 수 있는지, 거절 내역 |
| `/{check_type}/baseline-keys` | 조회는 Developer, 변경은 Team Admin | 근거 업로드 키 |

`GET /v1/api-keys/{key_id}/upload-rejections`는 최근 24시간 동안 키 하나에서
거절된 업로드를 모두 보여 줍니다. 그 키를 볼 수 있는 사용자가 호출합니다.

이 실행들이 남긴 결과는 여러 실행에 걸쳐 문제 하나당 하나씩 모이며,
[보안 결과 API](../reference/security-findings-api.md)로 읽습니다. 기본값은
켜짐입니다. [결과 관리 기능 켜기](#findings-workflow-first-boot)를 참고하십시오.

내려받기 전에 저장된 SHA-256과 대조합니다. 일치하지 않는 사본은 보내지 않고
500으로 응답합니다.

<!-- docs-uat: id=security-check-summary-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks expect=status:401 tier=nightly -->
- 토큰이 없으면 요약 조회는 401입니다.

<!-- docs-uat: id=security-check-summary-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks expect=status:200 tier=nightly -->
- 볼 수 있는 프로젝트는 업로드가 없어도 요약 조회가 200입니다.

<!-- docs-uat: id=security-check-document-404 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/runs/00000000-0000-0000-0000-000000000000/document expect=status:404 tier=nightly -->
- 그 프로젝트의 실행이 아니면 404입니다.

## 점검 상태와 성숙도 {#check-states}

| 상태 | 뜻 |
|---|---|
| `covered` | 가장 최근 성공이 기간 안에 있음 |
| `stale` | 가장 최근 성공이 기간보다 오래됨 |
| `failed` | 가장 최근 시도가 실패했고 그 뒤 성공이 없음 |
| `never` | 성공 기록이 없음 |
| `not_applicable` | 사유와 함께 프로젝트에 해당 없음으로 선언함 |

기간은 `DEVSECOPS_APPLIED_WINDOW_DAYS`(30일)입니다. 스캔 예약이 있는 프로젝트의
포털 자체 스캔은 예약 주기의 두 배에 15분을 더한 값입니다. 작업이 취약점을
발견했다고 보고한 것은 실패가 아닙니다.

2단계는 `secret_detection`과 `sca`를 요구합니다. 3단계는 여기에 `sast`,
`container`, `iac`를 더합니다. `covered`와 `stale`은 적용한 것으로 셉니다. 다만
가장 최근 성공이 `DEVSECOPS_MATURITY_MAX_AGE_DAYS`(365일)보다 오래되면 세지
않습니다. 해당 없음인 점검은 요구하지 않습니다. `dast`는 표시만 하고 요구하지
않으며, 4단계는 아직 기준이 없습니다.

실행 기록은 두 설정 중 긴 쪽의 기간까지 읽습니다. 그 기간에 기록이 없는 점검은
더 오래된 기록을 읽으므로, 오래전에 성공한 점검은 여전히 `stale`이고 실행
기록이 전혀 없는 점검만 `never`입니다. 그 기간에 기록이 있으면 더 오래된 실패는
상태를 바꾸지 못하므로 읽지 않습니다. 이때 `last_failure_at`에는 그 기간 안의
실패만 나타납니다.

## 전사 현황과 ISO/IEC 18974 증적 {#company-wide}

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

## 근거 업로드 키 {#baseline-keys}

Team Admin은 점검마다 업로드를 근거로 인정할 API 키를 지정합니다. 키는 읽기와
쓰기가 가능하고, 프로젝트를 대상으로 하며, 그 프로젝트의 Team Admin이나 같은
역할을 가진 서비스 계정이 발급한 것이어야 합니다. 요청할 때는 이 키를 쓰는
작업이 기본 브랜치에서 실행되고, 전체를 스캔하며, SARIF를 걸러 내지 않는다는
점도 함께 선언합니다.

`replaces`를 넣어 `POST`하면 이전 지정을 같은 요청에서 해제합니다. 지정을
해제할 때는 `.../baseline-keys/{designation_id}/revoke`로 `POST`하고 JSON 본문에
`reason`을 넣습니다. 해제한 지정도 목록에 남습니다. 키를 읽기 전용으로 좁히면 그 키의 지정이
해제됩니다. 지정한 뒤 만료됐거나 발급자가 역할을 잃은 키는 `valid: false`로
남습니다.

보관한 프로젝트에 새로 지정하면 409입니다. 한 점검에 같은 키를 두 번 지정하거나
같은 지정을 두 번 해제해도 409입니다.

<!-- docs-uat: id=security-check-baseline-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys expect=status:422 tier=nightly -->
- 본문 없이 지정을 요청하면 422로 거절합니다.

<!-- docs-uat: id=security-check-baseline-revoke-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys/00000000-0000-0000-0000-000000000000/revoke expect=status:422 tier=nightly -->
- 사유 없이 해제를 요청하면 422로 거절합니다.

## 포털 자체 스캔의 기록 {#self-scan-records}

스캔이 성공하면 보안 검사 실행 기록도 하나 남습니다. 소스 스캔과 SBOM(Software
Bill of Materials) 스캔은 `sca` 검사에, 컨테이너 스캔은 `container` 검사에
남습니다. 이 기록의 출처 값은 `self_scan`이고, 스캔이 끝난 시점의 열린 취약점
건수를 담습니다. 근거 실행으로는 쓰지 않습니다. 실패하거나 취소한 스캔은 기록을
남기지 않습니다.

업그레이드 전에 실행한 스캔은 `scripts/upgrade.sh`가 프로젝트마다 마지막으로
성공한 스캔을 한 번 기록합니다. 그보다 앞선 이력은 채우지 않습니다. 다른
방법(Helm, 새 이미지로 `docker-compose up`)으로 업그레이드했다면 마이그레이션 뒤에
이 단계를 직접 실행하세요. 여러 번 실행해도 안전합니다.

<!-- docs-uat: id=security-check-self-scan-backfill kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.backfill_self_scan_runs
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.backfill_self_scan_runs
```

## 업그레이드 뒤 패키지 식별 {#package-identity-backfill}

`sca`와 `container` 결과는 패키지와 취약점으로 식별합니다. 이번 릴리스부터는
SARIF 업로드와 포털 자체 스캔이 패키지를 같은 방식으로 읽습니다. rpm의 `epoch`
한정자는 버전에 남기고(`pkg:rpm/rocky/openssl@1:3.0.7-24.el9`), 이름, 네임스페이스,
버전 안에 있는 `/`, `@`, `%`는 퍼센트 인코딩합니다. 그래서 서로 다른 두 패키지가
같은 식별을 갖는 일이 없습니다. 사용자 이름이나 토큰이 든 URL
(`git+https://user:token@host/...`)이 들어 있는 purl은 그 부분을 빼고 읽습니다.
이때 경로를 디코딩한 뒤 사용자 이름과 토큰을 빼고 다시 읽으므로, 인코딩 방식만 다른
두 purl이 같은 식별을 가질 수 있습니다. 자격 정보를 결과에 남기지 않으려고 이 점을
감수합니다.
업그레이드 전에 저장한 결과도 새 방식으로 옮기므로,
업로드와 스캔이 함께 보고한 패키지는 결과 하나로 남고, 이 변경 때문에 결과가 새로
생기거나 해결된 것으로 보이지 않습니다. 바뀌는 결과는 epoch가 있는 rpm 패키지와,
이름에 그런 문자가 든 드문 패키지의 결과뿐입니다.

이 일은 `worker-security-check`에서 15분마다 실행하는 작업
`trustedoss.sca_identity_backfill`이 맡으므로 따로 할 일은 없습니다. 이 작업은 스캔
당시 연결하지 못한 스캔 결과도 연결합니다(같은 프로젝트와 검사의 업로드가 판정
잠금을 오래 잡고 있었던 경우). 남은 일이 없으면 한 번 실행할 때 데이터베이스를 짧게
두 번 읽을 뿐입니다. 프로젝트와 검사마다 [판정 잠금](#findings-workflow-lock)을
잡은 트랜잭션 하나로 옮깁니다. 작업이 아직 옮기지 않은 검사에 업로드가 들어오면
업로드 처리가 먼저 옮깁니다. 아직 없는 결과에 연결해야 하는 스캔은 그 트랜잭션이
끝난 뒤 연결 작업이 다시 연결합니다. 그래서 업로드가 잠금을 잡은 채 스캔 전체를 다시
연결하는 일은 없습니다.

업로드한 결과는 마지막 업로드가 보낸 purl로 옮기며, 포털은 이 purl을 결과와 함께
보관합니다. 그 purl이 너무 커서 보관하지 못했다면 결과는 예전 식별을 그대로
유지합니다(작업 로그의 `no_raw_input`). 그 결과가 epoch가 있는 rpm 패키지라면 다음
업로드가 새 결과를 만들고, 예전 결과는 더 이상 보이지 않아 해결된 것으로 처리됩니다.
새 결과에 연결해야 하는 스캔 결과는 연결 작업이 연결할 때까지(그 작업이 실행되지
않으면 이 작업의 다음 실행 때까지) 연결을 풀어 둡니다.

업로드의 결과와 스캔의 결과가 같은 패키지로 밝혀지면 결과 하나로 합칩니다.
업로드의 결과가 id, 상태, 담당자, 예외, 승인, 감사 이력을 그대로 지니고, 스캔
결과는 그 결과에 연결하며, 다른 행은 지웁니다. 바뀌거나 합친 결과는 모두 감사
로그에 사유 `fingerprint_recompute`로 남습니다(프로젝트와 검사마다 500행까지 남기고,
넘는 수는 요약 행에 건수로 남깁니다). 두 결과가 모두 상태나 결정을 이미 갖고 있으면(예를 들어 두 업로드가 같은 rpm
패키지를 `bash@5.1?epoch=1`과 `bash@1:5.1`로 적은 경우) 어느 쪽도 지우지 않습니다.
두 결과는 각자의 식별을 유지하고, 그 프로젝트와 검사의 나머지는 옮기며, 충돌은 감사
로그와 로그(`sca_identity_backfill.merge_conflict`)에 한 번만 남습니다. 그 패키지의
다음 업로드는 이미 새 방식으로 저장된 결과와 만나고, 업로드가 이전에 판정한 예전 결과는
더 이상 보이지 않아 자동으로 해결 처리됩니다. 예전 결과의 상태와 이력은 그대로
남습니다. 아래 점검 명령은 두 결과가 모두 남아 있는 동안 충돌을 열린 것으로 셉니다. 이런
경우가 생기면 BomLens Portal 프로젝트에 이슈로 알려 주십시오.

지금 바로 실행하거나 남은 일이 있는지 보려면 아래 명령을 씁니다. 옮기지 않은
프로젝트와 검사, 연결하지 않은 스캔 결과, 열린 충돌 중 하나라도 남아 있으면 종료
코드 1로 끝납니다.

<!-- docs-uat: id=sca-identity-backfill-script kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_identity_backfill
docker-compose exec backend python -m scripts.sca_identity_backfill --check
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_identity_backfill --check
```

## 취약점 판정 옮기기 {#sca-verdict-cutover}

프로젝트의 `sca` 또는 `container` 검사를 옮기기 전에는 취약점의 상태, 분석, 담당자,
티켓, 처음 탐지 시각을 스캔마다 그 스캔의 결과에 둡니다. 옮긴 뒤에는 각 스캔의 결과가
연결된 결과 하나에 둡니다.

`SCA_VERDICT_CUTOVER_ENABLED`가 `true`이면(Helm은 `env.scaVerdictCutover`)
`worker-security-check`에서 작업 `trustedoss.sca_verdict_cutover`가 15분마다(매시
7분, 22분, 37분, 52분) 옮길 수 있는 프로젝트와 검사를 모두 옮깁니다. 0.30.0부터
기본값은 켜짐이지만, 운영자가 미리 보기로 beat를 켜기(아래) 전에는 아무것도 옮기지
않습니다. 꺼져 있는 동안에는 실행할 때마다 아무 일도 하지 않고 건너뛴 실행으로
기록합니다(`bomlens_portal_task_runs_24h{task="trustedoss.sca_verdict_cutover",outcome="skipped"}`).
프로젝트와 검사마다 [판정 잠금](#findings-workflow-lock)을 잡은 트랜잭션 하나로
옮깁니다. 잠금을 얻지 못한 프로젝트와 검사는 다음 실행을 기다립니다. 기본 브랜치
스캔이 없는 프로젝트와 검사는 그대로 두고, `SECURITY_FINDING_STATES_ENABLED`가
꺼져 있으면 어느 프로젝트도 옮기지 않습니다. 상태별 수는
`bomlens_portal_sca_verdict_pairs`에서 볼 수 있습니다. 스크립트
`python -m scripts.sca_verdict_cutover`는 이 설정과 상관없이 같은 일을 바로 합니다.

운영자가 이 설치에서 beat를 켜기 전에는 beat가 아무것도 옮기지 않습니다. 켜는 일은
두 단계입니다. 먼저 모든 프로젝트를 대상으로 미리 보기를 실행하고 건수를 확인합니다.
미리 보기는 판정을 바꾸지 않고, 쓰는 것은 찾은 거부 사유(아래의 `no_unit_target`,
`units_held`)뿐입니다. 끝에 `armed: no (preview only; rerun with --arm to arm)`이
나옵니다.

<!-- docs-uat: id=sca-verdict-cutover-preview kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
```

미리 보기는 프로젝트와 검사마다 옮기기가 쓸 내용을 출력합니다. `fixed_reopened`는
현재 기본 브랜치 스캔에 아직 남아 있어 옮기면서 다시 여는 `fixed` 판정의 수입니다.
`gate_read_changes`는 풀 리퀘스트 스캔처럼 기본 브랜치 스캔이 아닌 스캔에서 빌드
게이트 결과가 달라지는 결과의 수이고, `gate_fixed_read_new`는 그중 그 스캔에서
열린 것으로 읽히는 `fixed` 판정의 수입니다.

그다음 같은 미리 보기를 `--arm`과 함께 실행합니다. 실행 시각, 실행한 사람
(`--operator`, 지정하지 않으면 스크립트를 실행한 계정), 센 건수를 기록하고, 감사
로그에 시스템 항목(`cutover_armed`, 이전 미리 보기의 시각과 실행자 포함)을 남기며,
`armed: yes`로 끝납니다. 옮기기는 beat의 다음 실행, 곧 15분 안에 시작됩니다.

<!-- docs-uat: id=sca-verdict-cutover-arm kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run --arm --operator <your-name>
```

그 전까지는 실행할 때마다 `skipped_reason` `not_armed`로 건너뛴 실행으로 기록하고,
관리자 상태에는 `"armed": false`로 나옵니다. `--arm`은 모든 프로젝트를 대상으로 한
`--dry-run`에만 쓸 수 있고, `--project`와 함께 쓰거나 `--dry-run` 없이 쓰면 사용법
오류(종료 코드 2)로 멈춥니다. 프로젝트와 검사 중 실패했거나, 잠금을 얻지 못했거나,
시간 예산을 넘긴 것이 있으면 켜지지 않습니다(종료 코드 1. 다시 실행하거나
`--pair-seconds 0`을 주어 실행하세요). `SECURITY_FINDING_STATES_ENABLED`가 꺼져 있을
때도 켜지지 않습니다. 표식에는 이 설정값도 기록하며, 다른 값으로 기록된 표식은
beat가 없는 것으로 봅니다. 켜기 전이든 뒤든 beat를 멈추려면
`SCA_VERDICT_CUTOVER_ENABLED=false`로 설정하고 컨테이너를 다시 만듭니다.

켜는 일은 설치마다 한 번입니다. 나중에 옮길 수 있게 된 프로젝트와 검사(새 프로젝트,
나중에 정한 기본 브랜치, 새 기본 브랜치 스캔)는 판정 이력이 짧으므로 따로 미리 보지
않고 옮깁니다. 새로 미리 본 뒤 다시 켜려면 `--dry-run --arm`을 다시 실행하면 되고,
그때 표식을 새로 기록합니다.

옮기지 않고 남은 프로젝트와 검사의 이유는 `bomlens_portal_sca_verdict_pairs`,
관리자 상태, `--check`에서 볼 수 있습니다.

| 상태 | 남는 이유 | 풀리는 조건 |
|------|-----------|-------------|
| `no_baseline_scan` | 기본 브랜치 스캔이 없습니다. | 프로젝트의 기본 브랜치를 스캔이 가리키는 브랜치로 정합니다. |
| `stale_baseline_scan` | 가장 최근 스캔이 기본 브랜치 스캔이 아니고, 마지막 기본 브랜치 스캔이 끝난 지 `SECURITY_CHECK_TARGET_RETIRE_DAYS`(기본 90일)가 넘었습니다. | 기본 브랜치를 확인하고 다시 스캔합니다. |
| `upload_only` | 업로드한 소스 압축 파일의 스캔만 있습니다. 이런 스캔은 기본 브랜치 스캔으로 치지 않습니다. | git 저장소를 스캔합니다. 그 전까지 판정은 스캔에 그대로 둡니다. |
| `no_unit_target` | 무엇을 스캔했는지 알 수 있는 기본 브랜치 스캔이 없습니다. 주제가 없는 SBOM이나 이미지 참조를 읽을 수 없는 이미지 스캔이 그렇습니다. | 주제나 이미지 참조가 있는 다음 업로드나 스캔입니다. 이전 SBOM 스캔은 채우지 않습니다. |
| `units_held` | 검사의 모든 이미지나 SBOM 주제에서 가장 최근 기본 브랜치 스캔이 `SECURITY_CHECK_TARGET_RETIRE_DAYS` 안의 앞선 기본 브랜치 스캔들이 보고한 결과와 비교해 결과를 한꺼번에 너무 많이 잃었습니다. | 그렇게 많이 잃지 않은 다음 기본 브랜치 스캔입니다. |

관리자 상태(`default_branch_needed`, 쌍마다 `state` 포함)와 프로젝트 화면은
`no_baseline_scan`과 `stale_baseline_scan`을 기본 브랜치를 확인할 대상으로
보여 줍니다. `upload_only`는 기본 브랜치를 정해도 풀리지 않으므로 여기에 나오지
않습니다. `no_unit_target`과 `units_held`는 옮기기를 시도해야 알 수 있습니다.
시도한 결과를 기록해 두고, beat는 그 프로젝트와 검사의 스캔이 새로 끝나거나
프로젝트가 바뀌기 전까지 다시 시도하지 않습니다. 스크립트는 매번 다시 시도합니다.

검사를 옮긴 뒤에는 프로젝트 현재 스캔의 취약점 목록이 그 스캔이 기본 브랜치 스캔일
때만 기본 브랜치의 자동 해결을 보여 줍니다. 가장 최근 스캔이 풀 리퀘스트 스캔이나
업로드한 압축 파일이면 지난 스캔처럼 사람의 판정을 보여 줍니다.

프로젝트와 검사마다 60초가 주어지고, 그보다 오래 걸리면 되돌린 뒤 다음 실행에서 다시
시도합니다(실행 결과의 `pairs_time_budget`). 같은 프로젝트와 검사를 네 번 연속
되돌리면 그 실행은 `sca_verdict_cutover.time_budget_repeated`를 ERROR로 남기고 실패로
기록되며, 관리자 상태의 `time_budget_pairs`에 나옵니다
(`bomlens_portal_sca_verdict_time_budget_pairs{repeated="true"}`). 이런 프로젝트와
검사는 beat로 옮기기에 너무 크므로 시간 제한 없이 스크립트로 옮기십시오. 그 스캔들은
옮기기가 끝날 때까지 기다렸다가 저장합니다.

<!-- docs-uat: id=sca-verdict-cutover-one-pair kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --project <project-id> --pair-seconds 0
```

프로젝트와 검사를 옮긴 뒤에는 그 스캔 결과의 해당 열을 쓰는 일을 데이터베이스가
거부합니다(트리거 `trg_vulnerability_findings_cutover_verdict_write`). 이제 그 값은
결과가 가지고 있기 때문입니다. 옮기는 동안 결과를 저장하는 스캔은 기다리거나 다시
저장하며, 실패하지 않습니다.

작업 `trustedoss.sca_verdict_consistency`는 매일 03:25 UTC에 판정이 저마다 한
곳에만 있는지 점검합니다. 결함의 종류는 [지표 수집](./disk-and-health.md#metrics)의
`bomlens_portal_sca_verdict_consistency_defects` 지표 설명에 있습니다. 결함을 찾은
날에는 날마다 모든 Super Admin에게 결함 수와 프로젝트·검사 수를 담은 알림을
보냅니다. 프로젝트별 목록은 관리자 상태에서 볼 수 있습니다.

<!-- docs-uat: id=sca-verdict-cutover-status kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
```
GET /v1/admin/sca-verdict-cutover
```

0.30.0으로 올리는 절차와 그다음 릴리스의 조건은
[0.30.0으로 올릴 때](../installation/upgrade.md#sca-verdict-cutover)를 보십시오.

### 옮기지 못한 검사 마감하기 {#sca-verdict-finalize}

0.30.0 다음 릴리스는 스캔 결과의 판정 열을 없애므로, 그 전에 모든 프로젝트와 검사를
옮기거나 마감해야 합니다. 마감은 옮기기가 계속 남겨 두는 프로젝트와 검사를 위한
것입니다. 대상 상태는 `upload_only`, `no_baseline_scan`, `stale_baseline_scan`,
`no_unit_target`, `units_held`, `states_disabled`, `unit_already_judged`이고, 보관한
프로젝트도 포함합니다. 마감은 옮기기와 같은 방식으로 스캔 결과를 연결하고 판정,
담당자, 티켓, 처음 탐지 시각, 두 사람 승인 요청을 옮긴 뒤, 프로젝트와 검사를 옮긴
상태로 표시하면서 마감할 때의 상태를 함께 기록합니다. 그 뒤로는 `--check`와
`bomlens_portal_sca_verdict_pairs`에서 옮긴 것으로 세고, 관리자 상태는 `finalized`
아래에 그 상태별로 셉니다.

마감이 하지 않는 일은 다음과 같습니다.

- **첫 해결을 하지 않습니다.** 기본 브랜치 스캔을 근거로 결과를 열거나 해결하지
  않으므로, 상태가 없던 결과는 계속 상태가 없습니다. 풀 리퀘스트 스캔만 보고한
  결과와 같습니다. 취약점 목록, 결과 드로어, CSV 내보내기, 빌드 게이트는 사람의
  판정을 보여 주고, 아무도 판정하지 않은 결과는 `new`로 보여 줍니다. 옮긴
  뒤와 마찬가지로, 풀 리퀘스트 스캔처럼 기본 브랜치 스캔이 아닌 스캔에서는 사람의
  `fixed` 판정을 열린 것으로 읽습니다. 미리 보기가 그 수를 셉니다
  (`gate_read_changes`, `gate_fixed_read_new`).
- **기한을 시작하지 않습니다.** 조치 기한이 시작되지 않으므로 이 결과들은 기한 초과
  집계와 기한 알림에 들어가지 않고, 드로어에도 기한이 나오지 않습니다. 기본 브랜치
  스캔이 아닌 스캔의 취약점 목록은 지난 스캔에 보여 주는 기한을 그대로 보여 줍니다.

마감한 검사의 다음 기본 브랜치 스캔은 옮긴 검사와 똑같이 판정합니다. 그 스캔이
보고한 결과를 열고(사람의 판정이 있으면 그 판정으로) 기한을 시작하며, 그 뒤의
스캔은 더 이상 보고하지 않는 결과를 해결합니다. 그 스캔이 보고하지 않은 결과는
상태가 없는 채로 남습니다. 남는 이유를 아직 없앨 수 있다면(기본 브랜치를 정하거나
git에서 스캔하기) 그쪽을 먼저 하십시오. 그러면 첫 해결까지 하는 옮기기가 됩니다.
이유가 없어지지 않을 때 마감합니다. 미리 보고, 실행하고, 확인합니다.

<!-- docs-uat: id=sca-verdict-finalize kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize --dry-run
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

미리 보기는 마감할 대상을 `finalized_<상태>`로 출력하고 아무것도 바꾸지 않습니다.
`--project`로 둘 다 좁힐 수 있습니다. 아직 `pending`이나 `unlinked_rows`인 프로젝트와
검사는 옮기기에 맡기고 마감하지 않습니다. `--finalize`를 `--check`나 `--arm`과 함께
쓰면 사용법 오류(종료 코드 2)입니다.

켜진 beat도 기다린 뒤에 마감합니다. 대상 상태 중 하나에 바뀌지 않고
`SCA_VERDICT_FINALIZE_AFTER_DAYS`일(기본 30일) 동안 머문 프로젝트와 검사는 다음
실행에서 마감합니다. 기다리는 기간은 그 상태를 처음 본 실행부터 세고, 상태가 바뀌면
처음부터 다시 셉니다. 그래서 그사이에 기본 브랜치를 정하면 첫 해결까지 하는 옮기기가
됩니다. `0`이면 beat는 마감하지 않습니다. `SECURITY_FINDING_STATES_ENABLED`가 꺼진
설치에서는 beat를 켤 수 없으므로 `--finalize`를 직접 실행하십시오.

어느 실행이 모든 프로젝트와 검사가 옮겨졌거나 마감된 것을 확인하면, 설치가 전환을
마쳤다고 기록합니다. 그 뒤로는 `SCA_VERDICT_CUTOVER_ENABLED`가 켜져 있고 지금의
`SECURITY_FINDING_STATES_ENABLED` 값으로 beat를 켜 둔 동안, 스캔 결과에 아직 아무것도
없는 프로젝트와 검사(새 프로젝트의 첫 스캔 등)가 처음부터 마감된 상태(`new_pair`)로
시작하고, 첫 기본 브랜치 스캔을 바로 판정합니다. 어느 프로젝트와 검사든 되돌리기를
하면 이 기록은 지워집니다.

일반 실행, `--finalize`, beat는 아직 스캔 결과를 가리키는 결정된 두 사람 승인 요청도
그 스캔 결과가 연결된 결과로 옮기며, 결정 내용은 바꾸지 않습니다
(`approvals_decided_moved`). 전에는 스캔의 보존 기간이 지나 스캔을 지울 때 이 요청도
함께 지워졌습니다. `--check`는 옮기지도 마감하지도 않은 프로젝트와 검사가 있거나,
아직 스캔 결과를 가리키는 요청(`approvals_left_finding_id`)이 있으면 1로 끝납니다.

### 검사 되돌리기 {#sca-verdict-reverse-sync}

0.30.0 다음 릴리스가 스캔 결과의 판정 열을 없애기 전까지는
`python -m scripts.sca_verdict_reverse_sync`로 옮긴 프로젝트와 검사를 스캔 결과로
되돌릴 수 있습니다. 결과마다 판정, 담당자, 티켓, 약속한 기한을 그 결과의 모든 스캔
결과에 다시 쓰고, 기다리는 두 사람 승인 요청을 가장 최근 스캔 결과로 옮기며, 기본
브랜치 판정과 첫 해결을 되돌리고, 프로젝트와 검사를 옮기지 않은 상태로 표시합니다(마감한
것도 같습니다).
평소에 쓰는 단계가 아니라 되돌리기이므로 프로젝트를 지정하거나(`--project`, 여러 번
지정 가능) `--all`을 주어야 합니다. `--check-type sca`나 `--check-type container`로
검사 하나로 좁힐 수 있습니다.

먼저 beat를 끄십시오. `SCA_VERDICT_CUTOVER_ENABLED`가 켜져 있고 beat가 켜질 수 있는
상태로 표시되어 있으면 다음 실행에서 검사를 다시 옮깁니다. `.env`에
`SCA_VERDICT_CUTOVER_ENABLED=false`를 설정하고(Helm은
`env.scaVerdictCutover=false`) 컨테이너를 다시 만듭니다(`docker-compose stop`,
`docker-compose rm -f`, `docker-compose up -d`. docker-compose 1.29는 컨테이너를
제자리에서 다시 만들지 못합니다). 그다음 미리 보고, 실행하고, 확인합니다.

<!-- docs-uat: id=sca-verdict-reverse-sync kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project <project-id> --dry-run
docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project <project-id> --operator <your-name>
docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project <project-id> --check
```

`--operator`는 실행한 사람을 감사 로그의 요약 항목에 기록합니다. 컨테이너 안에서
기본값인 스크립트 실행 계정은 사람인 경우가 드물므로 꼭 지정하십시오. 실행은 남은
프로젝트와 검사(잠금을 얻지 못함, 실패, 거부)가 있으면 종료 코드 1을 돌려주고,
`--check`는 지정한 프로젝트와 검사가 아직 옮긴 상태이거나 지정한 프로젝트의
[정합 점검 수](#sca-verdict-cutover)가 0이 아니면 1을 돌려줍니다.

되돌리기로 되살릴 수 없는 것은 다음과 같습니다.

- **두 사람 승인 요청이 가리키는 보류.** 승인 요청이 가리키는 보류된 해결이 있는
  프로젝트와 검사는 옮긴 상태로 남습니다(`hold_approval_recorded`). 누가 동의했는지의
  기록을 없앨 수 없고, 보류는 그 기록 없이 없앨 수 없기 때문입니다. 이 경우는
  옮기기 전에 만든 백업을 복원해야만 되돌릴 수 있습니다.
- **스캔 결과가 남지 않은 요청.** 결과에 스캔 결과가 하나도 남지 않은 요청은 고아로
  보고하고, 기다리던 요청이면 거절합니다.
- **옮긴 뒤의 변경.** 옮기면서 다시 연 `fixed` 판정은 옮기기가 쓴 감사 로그 항목에서
  되살리고, 그 뒤 아무도 바꾸지 않은 결과의 지난 스캔은 그대로 둡니다. 옮긴 뒤에
  누군가 바꾼 결과는 그 변경을 유지합니다. 감사 로그는 자동으로 지우지 않습니다.
  [직접 지우는 경우](./audit-log.md) 역동기화가 필요할 수 있는 동안에는 옮긴 뒤에
  쓰인 항목을 남겨 두십시오.
- **SARIF 업로드도 보고한 결과.** SARIF 업로드도 보고한 결과는 포털 스캔이 준 상태가
  아니라 남은 업로드가 정하는 상태를 받습니다.

검사를 다시 옮기려면 beat를 다시 켜거나 그 프로젝트에 옮기기 스크립트를 실행합니다.
다음 옮기기는 처음부터 다시 시작하고 검사에 새 첫 해결을 줍니다.

## SCA와 컨테이너의 기준 출처 {#baseline-source}

`sca`와 `container` 검사는 출처가 둘일 수 있습니다. 포털 자체 스캔과 SARIF
업로드입니다. 같은 CVE가 두 번 보이지 않도록 둘 중 하나를 기준 출처로, 다른
하나를 보조 출처로 둡니다. 결과 목록에 결과를 더하는 쪽은 SARIF 업로드뿐이라
이 설정은 SARIF 결과를 어떻게 다룰지를 정합니다. 포털 자체 스캔이 기준 출처인
동안 SARIF 결과에는 상태가 붙지 않고, 목록은 요청하지 않으면 이 결과를 보여
주지 않습니다([보안 결과 API](../reference/security-findings-api.md#baseline-source)
참고).

기본값으로는 프로젝트에 그 검사의 포털 자체 스캔(성공한 스캔이나 스캔이 남긴
기록)이 하나라도 있으면 오래된 것이라도 포털 자체 스캔이 기준 출처입니다. 그
전에는 SARIF 업로드가 기준 출처입니다. 시간이 지났다는 이유만으로 바뀌지는
않습니다.

기본값은 검사 결과를 처음 판정하기 전까지만 따릅니다. 새 검사의 첫 업로드나,
업로드가 이미 있던 검사의 첫 상태 계산이 그 시점입니다. 그때 적용 중인 출처를
기록하고, 그 뒤로는 팀 관리자만 바꿀 수 있습니다. 나중에 스캔을 실행하거나
SBOM을 올리거나 스캔을 지우거나 보존 기간 정리가 돌아도 그대로이므로, 스캔만
실행할 수 있는 사람이 검사의 업로드를 보조 출처로 만들 수 없습니다.

이렇게 기록한 출처는 `origin`이 `automatic`이고, `changed_at`은 첫 판정 시각이며,
바꾼 사람과 사유는 비어 있습니다. 검사를 판정하기 전에 `null`과 함께 보낸
사유가 있었다면 이때 지워지고, 그 사유는 감사 로그에 남습니다. 기록한 출처가
포털 자체 스캔이면 누구도 고르지 않았는데 업로드가 보조 출처가 된 것이므로,
프로젝트의 팀 관리자에게 그 사실을 앱 내 알림으로 알립니다.

팀 관리자는 검사의 기준 출처를 고정하거나 기본값으로 되돌릴 수 있습니다.

```
GET /v1/projects/{project_id}/security-checks/{check_type}/baseline-source
PUT /v1/projects/{project_id}/security-checks/{check_type}/baseline-source
{"baseline_source": "sarif_upload", "reason": "the team triages grype results in CI"}
```

`baseline_source`는 `sarif_upload`, `self_scan`, 기본값을 뜻하는 `null` 중
하나입니다. 사유는 필수입니다. 조회에는 Viewer 역할이, 변경에는 Team Admin
역할이 필요합니다. 변경은 누가 왜 바꿨는지와 함께 감사 로그에 남습니다.
`self_scan`은 포털이 그 검사를 스캔한 적이 있어야 합니다. 스캔한 적이 없으면
그 검사에 보이는 결과가 하나도 없게 되므로 문제 유형
`security-check-baseline-source-no-self-scan`과 함께 422로 응답합니다. 이미 판정 중인 검사에 `null`을 보내면 그 순간 기본값이 정하는
출처를 기록하고, 다음 변경 전까지 유지합니다. 조회 결과의 `origin`은 그룹
관리자가 고른 출처면 `pinned`, 기록된 기본값이면 `automatic`, 아직 기본값이
정하는 중이면 `null`입니다. 같은 출처를 다른 사유로 보내면 사유만 바뀝니다.

적용 중인 출처가 바뀌면 프로젝트의 팀 관리자에게 앱 내 알림이 갑니다. 변경은
사람마다 `SECURITY_FINDING_MUTATION_RATE_LIMIT`(기본값 분당 30회)까지
허용합니다. 이 한도는 모든 프로젝트와 검사에 걸쳐 결과의 상태·담당자 변경, 그
승인과 함께 쓰며, 넘으면 `Retry-After`와 함께 429로 응답합니다.

SARIF 업로드를 기준 출처로 바꾸면 그 결과가 바로 워크플로에 들어옵니다. 검사
대상이 아직 보여 주는 결과는 `new`가 되고 `source_switched_at`이 표시되며,
SLA는 처음 탐지한 때가 아니라 전환한 때부터 셉니다. 같은 패키지의 새 버전에서
나온 결과이고 같은 취약점의 이전 버전 결과가 이번 전환으로 해결되면, 실행할 때와
마찬가지로 이전 결과의 SLA 시작 시각을 이어받고 이전 결과는 대체됨으로
표시합니다. 예전에 기준 출처였던
기간의 상태가 남아 있는 결과는 그 상태를 유지하고, 그사이 실행이 본 내용에
맞춰 갱신됩니다. 모든 검사 대상에서 사라졌으면 해결로, 해결된 결과가 다시
나타났으면 재발로 기록합니다.
포털 자체 스캔을 기준 출처로 바꾸면 아무것도 다시 쓰지 않습니다. SARIF 결과는
상태를 그대로 유지하고, 그 뒤로는 실행이 상태를 바꾸지 않으며 보류 경고에서도
빠집니다. 포털 자체 스캔의 취약점 결과는 어느 방향으로 바꿔도 달라지지 않습니다.
`SECURITY_FINDING_STATES_ENABLED`가 꺼져 있으면 설정만 저장합니다.

같은 검사의 업로드를 처리하는 중이면 변경은 처리가 끝나기를 기다립니다. 10초가
넘으면 `Retry-After`와 함께 503으로 응답합니다. 보관 처리된 프로젝트는 409로
거절합니다. 이 설정은 `sca`와 `container`에만 있고 다른 검사는 문제 유형
`security-check-baseline-source-not-applicable`과 함께 422로 응답합니다.

<!-- docs-uat: id=security-check-baseline-source-422 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-source expect=status:422 tier=nightly -->
- `sast`처럼 출처가 하나인 검사의 설정을 조회하면 422로 응답합니다.

<!-- docs-uat: id=security-check-baseline-source-body-422 kind=api method=PUT auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sca/baseline-source expect=status:422 tier=nightly -->
- 본문 없이 변경을 요청하면 422로 거절합니다.

## 보존 기간 {#retention}

정리 작업은 `worker-security-check`에서 6시간마다 실행합니다.

| 대상 | 보존 기간 |
|---|---|
| 업로드의 결과 행과 정리본 | 같은 도구, 검사 대상, ref에서 완료한 실행 중 최신 `SECURITY_CHECK_RESULT_KEEP_RUNS`(5)개에 들거나 `SECURITY_CHECK_RESULT_RETENTION_DAYS`(90일)가 지나지 않은 동안 |
| 실행 기록과 그 결과 행 | `SECURITY_CHECK_RUN_RETENTION_DAYS`(400일). 위의 최신 실행 결과도 이때 지웁니다. 프로젝트와 검사마다 가장 최근에 성공한 업로드, 가장 최근에 성공한 자체 스캔 기록, 가장 최근에 끝난 실행은 남깁니다 |
| 근거 실행에서 한 번도 보이지 않은 결과 | 마지막으로 보인 뒤 `SECURITY_CHECK_RESULT_RETENTION_DAYS`. 시크릿 결과는 남깁니다 |
| 근거 실행에서 보인 결과 | 마지막으로 보인 뒤 `SECURITY_CHECK_RUN_RETENTION_DAYS` |
| 업로드 거절 건수 | 48시간 |

저장된 결과 행이 가리키는 동안에는 결과를 지우지 않습니다. 근거 판정에 쓰는
실행은 검사 대상이 활성인 동안 지우지 않습니다. 활성이란 그 대상에
`SECURITY_CHECK_TARGET_RETIRE_DAYS`(90일) 안에 근거 실행이 들어왔다는
뜻입니다. 결과 행을 지운 실행은 기록과 심각도별 건수는 남지만 규칙별 집계가
비고 내려받을 정리본이 없습니다.

정리 작업은 위 규칙으로 지울 것이 있는 프로젝트와 검사만 살펴봅니다. 포털 자체
스캔 때문에 대부분의 프로젝트에는 스캔이 아직 가리키는 결과만 담은 `sca`와
`container` 검사가 생기는데, 정리 작업은 이런 검사를 건너뜁니다.

실행 보존 기간이 결과 보존 기간보다 짧으면 실행 기록과 결과 행 모두 실행 보존
기간에 지웁니다. 설정값이 0이거나 최솟값보다 작아도 무기한 보존이 되지
않습니다. 기본값을 사용하고 경고 로그를 남깁니다.

## 팀 관리자에게 보내는 경고 {#warnings}

하루에 한 번 실행하는 작업이 프로젝트의 Team Admin에게 인앱 알림을 보냅니다.

- 근거 업로드 키가 14일 안에 만료되거나 근거 키의 조건을 더 이상 충족하지 않을
  때(지정마다 한 번)
- 근거 키의 서비스 계정에 관리자가 없어 키를 교체할 수 없을 때(지정마다 한 번)
- 한 검사의 활성 검사 대상이 `SECURITY_CHECK_TARGETS_WARN`(20)개를 넘거나 7일
  안에 새 대상이 세 개 이상 생겼을 때(상태가 이어지면 7일마다 다시)

검사 대상 경고는 프로젝트의 CI 연동 화면에도 표시합니다. 대개 `scan_target`에
실행마다 달라지는 값이 들어 있다는 뜻입니다.

## 결과 관리 기능 켜기 {#findings-workflow-first-boot}

`SECURITY_FINDING_STATES_ENABLED`는 결과 상태, 해결 보류, 예외를 켭니다. 기본값은
켜짐이므로, 이 값을 정하지 않고 업그레이드하면 첫 시작 때 기능이 켜집니다. 업로드와
적용 범위만 쓰려면 업그레이드 전에 `false`로 두십시오. Docker Compose는 `.env`에
적고(빈 값도 꺼짐으로 봅니다), Helm은 `env.securityFindingStates=false`로 정합니다.

기능을 켜고 처음 시작한 뒤에는 다음 일이 일어납니다.

- **첫 상태 계산.** 15분마다 도는 작업이 이미 저장된 결과에 첫 상태를 줍니다.
  프로젝트와 검사 하나씩 처리합니다. 현재 근거 실행이 아직 보여 주는 결과는 열리고,
  현재 실행 어디에도 없는 결과는 없어졌다고 증명할 수 있을 때만 수정됨이 됩니다.
  증명할 수 없으면 결과는 열린 채로 사유 `initial_calc`의 보류에 들어가 그룹
  관리자의 판단을 기다립니다.
- **쓰지 않는 검사 대상.** 매일 도는 폐기 작업(UTC 02:50)이 첫날에
  `SECURITY_CHECK_TARGET_RETIRE_DAYS`(90일) 동안 근거 실행이 없던 검사 대상을 모두
  폐기하고, 그 대상만 보여 주던 결과를 보류할 수 있습니다.
- **알림.** 매일 보안 검사 알림(UTC 03:10)이 열린 보류를 프로젝트와 검사별로 하나씩
  팀 관리자에게 알립니다. 포털 자체 스캔이 `sca`나 `container`의 기준 출처가 되면,
  그 검사의 업로드가 보조 출처가 되었다는 알림도 팀 관리자에게 갑니다.
- **처리 지연.** 결과가 아주 많은 프로젝트와 검사의 첫 계산은 그동안 그 검사의 판정
  잠금을 잡으므로, 같은 검사의 업로드는 계산이 끝날 때까지 기다립니다.

첫 계산을 여러 번에 나누지 않고 한 번에 끝내려면 점검 시간에 실행하십시오.

<!-- docs-uat: id=findings-initial-calc kind=shell ctx=host tier=manual waiver=needs-populated-database -->
```bash
docker-compose exec backend python -m scripts.security_finding_initial_calc
```

기능을 켜 둘지는 처음 시작하기 전에 정하십시오. 나중에 껐다가 다시 켜는 것은
온전히 지원하지 않습니다([기능 끄기](#findings-workflow-off) 참고).

## 결과 예외 {#finding-exceptions}

:::note 설정으로 켜고 끄는 기능
예외는 결과 관리 기능의 일부이며 `SECURITY_FINDING_STATES_ENABLED`가 켜져 있을 때
동작합니다. 기본값은 켜짐입니다. 화면은
[DevSecOps 결과](../user-guide/devsecops-findings.md#exceptions)에서 설명합니다.
:::

예외는 보안 검사 결과의 위험을 정해진 날까지 받아들이는 기록입니다. 범위는 결과
하나, 프로젝트의 규칙 하나, 프로젝트의 경로 패턴, 그룹의 규칙 하나입니다.
모든 예외에는 두 번째 사람이 필요합니다. 요청자가 아닌 그룹의 Team Admin이 승인
대기 목록에서 결정합니다. 결과 하나보다 넓은 범위는 Team Admin이 요청하므로 Group
Admin 두 사람이 합의하게 됩니다. 필드와 응답은
[보안 결과 API](../reference/security-findings-api.md#exceptions)를 봅니다.

`SECURITY_FINDING_EXCEPTION_MAX_DAYS`(기본값 180, 최대 1095)는 모든 범위의 예외가
요청한 날부터 유지될 수 있는 최대 일수입니다. 이 값을 줄여도 이미 승인된 예외는
짧아지지 않지만, 아직 기다리는 요청 가운데 새 상한을 넘는 요청은 승인할 수 없습니다.

보안 검사 작업자에서 매일 02:55 UTC에 도는 작업이 마지막 날이 지난 승인된 예외를
끝내고, 결과에서 그 예외를 지우며, 그룹의 Team Admin에게, 그리고 아직 그 프로젝트나
그룹을 볼 수 있는 요청자와 승인자에게 앱 알림을 보냅니다. 다른 예외가 적용되지 않으면
결과는 원래 상태로 다시 보입니다. 작업이 늦게 돌더라도 조회는 마지막 날이 끝난 예외를
적용 중으로 보지 않습니다. 그룹 규칙은 `GROUP_CASCADE_ENABLED`가 켜져 있을 때만 하위
그룹에 적용되고, 보관된 프로젝트에는 예외를 기록하지 않습니다.
`SECURITY_FINDING_STATES_ENABLED`가 꺼져 있으면 작업은 아무것도 하지 않습니다.
처리에 실패한 예외는 다음 날 다시 처리하며, 실패는 작업자 로그에
`security_finding.exception_expiry.failed`로 남습니다.

보존 정책은 예외를 지우지 않습니다. 예외가 가리키는 결과도 남기므로, 받아들인 위험의
기록을 계속 읽을 수 있습니다.

## 결과의 조치 기한 {#finding-sla}

:::note 설정으로 켜고 끄는 기능
조치 기한은 결과 관리 기능의 일부이며 `SECURITY_FINDING_STATES_ENABLED`가 켜져 있을 때
동작합니다. 기본값은 켜짐입니다.
:::

상태가 있는 결과는 검사와 심각도에 따라 조치 기한(`due_on`)을 받습니다. 검사 하나에
따로 기간을 주려면 `SECURITY_FINDING_SLA_DAYS_SAST_HIGH=14`처럼
`SECURITY_FINDING_SLA_DAYS_<CHECK>_<SEVERITY>`를 설정합니다. 설정하지 않으면 시크릿
탐지는 critical·high·medium·low 순서로 7·7·14·30일을, 나머지 검사는 취약점 목록의
기간인 `VULN_SLA_DAYS_<SEVERITY>`를 씁니다. 1에서 3650 사이의 정수가 아닌 값은 설정하지
않은 것으로 봅니다. `info`와 `unknown` 결과에는 기한이 없습니다. 키 목록은
[환경 변수 참조](../reference/env-variables.md)에 있습니다.

`pauses_sla`가 켜진 승인된 예외는 끝날 때까지 결과의 기한 계산을 멈추고, 끝나면 멈춘
일수만큼 기한을 뒤로 옮깁니다. 기한을 세는 방법은
[보안 결과 API](../reference/security-findings-api.md#sla)를 봅니다.

보안 검사 작업자에서 두 작업이 기한을 유지하고 알립니다.

- 매시 5분에, 어떤 변경도 알려 주지 않는 경우(환경 변수로 바꾼 기간, 마지막 날이 지난
  예외 등)를 위해 기한을 다시 계산합니다. 기간을 바꾸면 한 시간 안에 새 기한이 보입니다.
  업로드가 잡은 잠금을 너무 오래 기다리면 그 검사는 다음 실행에 맡깁니다. 실패한 검사는
  작업자 로그에 `security_finding.sla_refresh.failed`로 남습니다.
- 매일 03:05 UTC에, 예외 만료 작업 다음에, 직전에 성공한 실행 이후 기한을 넘긴 열린
  결과가 있으면 그 프로젝트 그룹에(`GROUP_CASCADE_ENABLED`가 켜져 있으면 상위 그룹 포함)
  역할이 있는 모든 사람에게 프로젝트마다 앱 알림 하나를 보냅니다. 실행을 놓친 날은 다음
  실행이 최대 7일 전까지 채웁니다. 보관된 프로젝트, 보조 출처, 기한 계산이 멈춘 결과는
  알리지 않습니다. 오래 지나 다시 나타난 결과처럼 기한이 정해질 때 이미 지난 경우도
  알리지 않으므로, 목록을 `sla=overdue`로 걸러 확인합니다.

`SECURITY_FINDING_STATES_ENABLED`가 꺼져 있으면 두 작업 모두 아무것도 하지 않습니다.

## 결과 관리 기능 운영 {#findings-workflow-operations}

이 기능이 무엇을 막고 무엇을 사람에게 맡기는지는
[결과 관리 기능의 위협 모델](./findings-workflow-threat-model.md)에 있습니다. 이 절은
기능을 운영하는 데 드는 비용을 다룹니다.

### 판정 잠금 {#findings-workflow-lock}

프로젝트와 검사마다 판정 잠금이 하나 있습니다. 업로드를 처리하는 작업은 실행을
판정하는 동안 이 잠금을 잡고, 결과의 상태를 바꿀 수 있는 변경도 모두 이 잠금을
잡습니다. 상태와 담당자 변경, 보류 결정, 검사 대상 폐기, 예외, 기준 출처 변경이
그렇습니다. 사람이 한 변경은 잠금을 최대 10초 기다린 뒤 `Retry-After`와 함께 503으로
응답합니다. `worker-security-check` 작업자는 업로드를 한 번에 하나씩 처리하므로,
잠금을 오래 잡으면 뒤에 있는 업로드가 그만큼 늦어집니다.

잠금을 가장 오래 잡는 경우는 다음과 같습니다.

- 결과가 아주 많은 프로젝트와 검사의 첫 상태 계산
  ([결과 관리 기능 켜기](#findings-workflow-first-boot) 참고).
- 해제 요청 하나는 한 검사의 보류를 50개까지 해결하며, 끝날 때까지 그 검사의 잠금을
  잡습니다. 그동안 그 검사의 업로드는 기다립니다. 보류 결정에서 503이 자주 나오거나
  업로드가 밀리면 보류를 더 작게 나눠 해제하십시오.
- 상태가 한꺼번에 많이 바뀌는 업로드.
- 업그레이드 뒤 한 번, 패키지 결과가 많은 프로젝트와 검사에서
  [패키지 식별 작업](#package-identity-backfill)이 처음 실행될 때.

### 그룹 규칙 예외와 PostgreSQL 잠금 {#findings-workflow-group-locks}

그룹의 규칙 예외를 승인하거나 철회하거나 만료할 때는 그 규칙이 닿는 모든 프로젝트의
판정 잠금을 한 트랜잭션 안에서, 10초 예산 하나로 잡습니다. 프로젝트마다 하나씩이고
보관된 프로젝트도 포함합니다. PostgreSQL은 이 잠금을 공유 테이블에 두는데, 그 크기는
`max_locks_per_transaction`에 `max_connections`를 곱한 값(기본값 64와 100)이며 모든
세션이 함께 씁니다. 아래에 프로젝트가 수천 개 있는 그룹의 규칙은
`max_locks_per_transaction`을 늘리라는 안내와 함께 `out of shared memory`로 실패할 수
있고, 바쁜 트리에서는 시간이 모자라 503으로 응답할 수 있습니다. 이번 릴리스는 트리
크기에 상한을 두지 않습니다.

- 그룹 규칙은 루트가 아니라 그 규칙이 필요한 가장 낮은 그룹에 요청하십시오.
- 그룹 규칙 하나가 프로젝트 수천 개에 걸쳐야 한다면 승인하기 전에 PostgreSQL의
  `max_locks_per_transaction`을 늘리십시오(재시작이 필요합니다).
- 만료에 실패하면 다음 날 다시 시도하고 `security_finding.exception_expiry.failed`로
  로그를 남깁니다. 넓은 규칙을 승인한 뒤에는 이 로그를 지켜보십시오.

### 감사 로그 증가 {#findings-workflow-audit-growth}

이 기능은 결과의 상태, 담당자, 티켓, 기록된 예외가 바뀔 때마다 감사 로그 항목을
하나씩 씁니다. 실행이 바꾸든 작업이나 사람이 바꾸든 같습니다. 보류가 열리거나
해제·기각되거나 비워질 때, 검사 대상이 폐기되거나 다시 활성화될 때, 보류와 함께
승인 요청이 닫힐 때도 하나씩 씁니다. 결과 200개를 한꺼번에 바꾸면 항목 200개가
생기고, 많은 결과를 해결하거나 여는 근거 실행은 결과마다 항목 하나를 씁니다. 기한,
검사 대상 상태, 시크릿의 "더 이상 탐지되지 않음"처럼 다른 값에서 계산하는 값은
항목을 쓰지 않습니다.

증가량의 상한은 업로드 제한이 정합니다. API 키나 사용자마다 분당 업로드 60건(설정
없이 고정), 프로젝트마다 대기 중인 실행 200개, 보안 검사 작업자에서 한 번에 업로드
하나입니다. 실제로는 실행마다 바뀌는 결과 수에 따라 늘어납니다. 감사 로그는 자동으로
지우지 않으므로 [감사 로그 보존](./audit-log.md#retention)을 보고 크기를
계획하십시오.

### 기능 끄기 {#findings-workflow-off}

`SECURITY_FINDING_STATES_ENABLED=false`로 두고(Helm은 `env.securityFindingStates=false`)
백엔드와 작업자를 다시 시작합니다. **결과** 보기가 사라지고, 결과 API는 404로
응답하며, 이 기능의 예약 작업은 아무것도 하지 않습니다. 저장된 상태, 보류, 예외는
데이터베이스에 남고, 업로드는 계속 받아 현황 보기에 보여 줍니다.

기능을 껐다가 나중에 다시 켜는 것은 온전히 지원하지 않습니다. 꺼져 있는 동안 받은
업로드는 판정하지 않으며, 다시 켠 뒤 첫 근거 실행은 꺼지기 전의 현재 실행과
비교하므로 많은 결과를 한꺼번에 해결하거나, 결과가 한꺼번에 많이 사라졌다는 사유로
보류를 열 수 있습니다.

## 모니터링

`QUEUE_BACKLOG_METRICS_ENABLED`를 켜면 `/metrics`가 이 큐를
`bomlens_portal_broker_queue_backlog{queue="trustedoss.security_check"}`로 보고하고,
적체 알림은 `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD`를 기준으로
삼습니다. 이 볼륨을 포함해 감시하는 디스크가 `DISK_HARD_LIMIT_PCT`를 넘으면 새
업로드를 503으로 거절합니다.

## 복원 직후

백업 시점에 처리를 기다리던 업로드의 원본은 백업에 없습니다. 해당 실행은
실패로 끝나므로 CI 작업이 다시 업로드해야 합니다.
[백업과 복원](./backup-and-restore.md)을 참고하십시오.
