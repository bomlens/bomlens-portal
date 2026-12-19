---
id: gate-result-checks
title: 빌드 게이트의 게이트별 결과
description: GET gate-result에서 커밋 하나에 대한 게이트별 결과를 읽는 방법과 overall을 정하는 규칙입니다.
sidebar_label: 게이트별 결과
---

# 빌드 게이트의 게이트별 결과

:::note 설정으로 켭니다
게이트별 결과는 기본적으로 꺼져 있습니다. `GATE_CHECKS_ENABLED=true`
(Helm은 `env.gateChecks=true`)로 켭니다. 설정이 꺼져 있으면
`GET /v1/projects/{project_id}/gate-result`는 이전과 똑같이 응답합니다.
`commit_sha`는 모르는 매개변수처럼 무시되고, `scan_id`나 `release`로 프로젝트의
성공한 스캔 아무것이나 지정할 수 있으며, OpenAPI 문서(`/openapi.json`)에도 새
매개변수와 필드가 나오지 않습니다.
:::

`GET /v1/projects/{project_id}/gate-result`는 빌드 게이트의 판정을 돌려줍니다.
설정을 켜면 게이트마다 결과 하나(`checks`), 그 결과로 정한 빌드의 답(`overall`),
예외로 풀린 결과 수(`excepted_count`)를 함께 돌려줍니다. 기존 필드의 뜻은 그대로입니다.
0.31 patch 릴리스 동안 `gate`, `critical_cve_count` 등은 예외를 반영하지 않으므로,
`gate`로 판정하는 빌드는 이전과 같이 동작합니다.

## 요청 {#request}

이전처럼 API 키나 사용자의 액세스 토큰을 받고, 쿼리 매개변수는 다음과 같습니다.

- `commit_sha`(새 매개변수): 빌드 대상 커밋의 전체 id입니다. 16진수 40자나 64자이며,
  대문자와 앞뒤 공백도 받습니다. 이 값을 주면 SCA 게이트는 정확히 이 커밋을
  체크아웃한 스캔으로, 업로드 게이트는 이 커밋으로 보고된 SARIF 실행으로 판정합니다.
  주지 않으면 SCA 게이트는 현재 결과(`ref`를 주면 그 ref의 현재 결과)를 읽고, 업로드
  게이트는 그 스캔이 기록한 커밋을 읽습니다.
- `ref`, `scan_id`, `release`: 이전과 같습니다. 다만 뒤의 둘에는 제한이 하나
  있습니다([스캔 지정](#pinning) 참고).

<!-- docs-uat: id=gate-checks-request kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS --get \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result" \
    --data-urlencode "ref=main" --data-urlencode "commit_sha=${CI_COMMIT_SHA}"
```

## 응답 {#response}

새 필드는 기존 필드 뒤에 붙습니다.

```json
{
  "gate": "fail",
  "critical_cve_count": 1,
  "scan_id": "6f1c…",
  "checks": [
    {
      "check_type": "sca",
      "state": "pass",
      "verdict": "pass",
      "decides_overall": true,
      "counts": {"critical": 0, "high": 3, "medium": 5, "low": 2, "info": 0, "unknown": 0},
      "excepted_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0},
      "excepted_count": 1,
      "blocking_count": 0,
      "policy": {
        "block_severity": "critical",
        "enforcement_mode": "block",
        "missing_run_mode": "failed",
        "commit_status_enforcement_mode": "block",
        "commit_status_observe_reason": null,
        "sources": {"enforcement_mode": {"origin": "default", "group_id": null, "floored_group_id": null}}
      },
      "scan_id": "6f1c…",
      "run_ids": [],
      "commit_sha": "4f2c9a1b7d3e5081ac6420f9e8b1d7c3a5920e64",
      "sha_source": "ref_head",
      "reason_codes": []
    }
  ],
  "overall": "pass",
  "excepted_count": 1
}
```

`checks`에는 게이트마다 항목이 하나씩 `secret_detection`, `sast`, `sca`,
`container`, `iac`, `dast` 순서로 들어 있습니다. 각 항목의 필드는 다음과 같습니다.

- `state`: `pass`, `violation`, `no_run`, `processing`, `not_applicable`,
  `baseline_sha_mismatch` 중 하나입니다. `baseline_sha_mismatch`는 지정한 스캔이
  `commit_sha`와 다른 커밋을 체크아웃했다는 뜻입니다.
- `verdict`: 차단하는 게이트에서 그 상태가 갖는 뜻으로, `pass`, `fail`, `pending` 중
  하나입니다. `no_run`은 정책의 `missing_run_mode`를 따릅니다.
- `decides_overall`: 게이트의 `enforcement_mode`가 `block`이면 `true`입니다.
- `counts`는 닫힌 결과와 예외로 풀린 결과를 뺀 열린 결과 수를 심각도별로 셉니다.
  `excepted_counts`와 `excepted_count`는 예외로 풀린 결과 수, `blocking_count`는
  `counts` 중 `block_severity` 이상인 수입니다.
- `policy`: 게이트에 적용되는 정책입니다. `sources`는 값마다 어디서 왔는지(`group`,
  `organization`, `default`)를 알려 줍니다.
- `scan_id`(SCA)나 `run_ids`(업로드 게이트): 판정에 쓴 근거입니다. `commit_sha`와
  `sha_source`는 어느 커밋인지, 그 커밋을 어떻게 확인했는지 알려 줍니다(업로드
  게이트는 CI가 보고한 커밋이라 `caller`입니다).
- `reason_codes`: `commit_unknown`, `runs_failed`, `evidence_truncated`가 있고,
  SCA에는 기존 게이트의 다른 차단 사유(`forbidden_license`, `epss`, `kev`, `eol`,
  `incomplete_scan`, `malicious`)도 들어갑니다. 모르는 코드는 무시합니다.

<!-- docs-uat: id=gate-checks-fields kind=manual tier=manual -->
- 설정을 켜면 응답에 항목 여섯 개짜리 `checks`, `overall`, `excepted_count`가
  들어 있고, `gate`는 설정을 껐을 때와 같습니다.

## overall을 정하는 규칙 {#overall}

`enforcement_mode`가 `block`인 게이트만 `overall`을 정합니다.

1. 그중 판정이 `fail`인 게이트가 하나라도 있으면 `overall`은 `fail`입니다.
2. 없고, 판정이 `pending`인 게이트가 있으면 `overall`은 `pending`입니다.
3. 둘 다 아니면 `overall`은 `pass`입니다.

`warn`이나 `observe` 게이트는 판정과 상관없이 `overall`을 바꾸지 않습니다. 차단하는
게이트가 하나도 없는 프로젝트는 `pass`입니다. `overall`에는 커밋 상태 제한
(`commit_status_observe_reason`)을 적용하지 않습니다. 그 제한은 포털이 커밋에
게시하는 상태에 대한 것이고, 이 응답과는 관계가 없습니다.

예외는 `checks`에서 결과를 풀기 때문에, `gate`가 `fail`인 채로 `overall`이 `pass`가
될 수 있습니다. 다음 minor 릴리스부터는 `gate`도 예외를 반영합니다.

## 스캔 지정 {#pinning}

설정을 켜면 `scan_id`(또는 `release` 레이블이 가리키는 스캔)는 다음 중 하나일 때만
받습니다.

- 프로젝트의 현재 결과
- 같은 요청에 준 `ref`의 현재 결과
- 체크아웃한 커밋이 같은 요청에 준 `commit_sha`인 스캔

그 밖의 성공한 스캔은 지난 결과입니다. 이를 판정에 쓰면 호출자가 오늘 빌드에 지난
통과 결과를 골라 쓸 수 있습니다. 그래서 이런 요청은 422와 문제 유형
`https://docs.trustedoss.io/errors/gate-scan-not-selectable`로 거절합니다. 현재
결과를 다른 커밋과 함께 지정하면 응답은 하되, SCA 게이트의 상태가
`baseline_sha_mismatch`가 됩니다.

<!-- docs-uat: id=gate-checks-older-scan-422 kind=manual tier=manual -->
- 설정을 켜고 `?scan_id=<지난 스캔>`만 주면 유형이 `gate-scan-not-selectable`인
  422를 받고, 같은 스캔에 `&commit_sha=<그 스캔이 스캔한 커밋>`을 더하면 200을 받습니다.

## 오류 {#errors}

오류는 `application/problem+json`이며 다음 순서로 판정합니다.

| 경우 | 상태 | `type` |
|---|---|---|
| 토큰이 없거나 잘못됨 | `401` | `about:blank` |
| 없는 프로젝트, 호출자가 읽을 수 없는 프로젝트, 다른 프로젝트의 API 키 | `404`(`Project Not Found`) | `about:blank` |
| 전체 16진수 커밋 id가 아닌 `commit_sha` | `422` | `https://docs.trustedoss.io/errors/invalid-commit-sha` |
| 프로젝트의 성공한 스캔이 아닌 `scan_id` | `404`(`Scan Snapshot Not Found`) | `about:blank` |
| 지정할 수 없는 `scan_id`나 `release` | `422` | `https://docs.trustedoss.io/errors/gate-scan-not-selectable` |

프로젝트의 404가 항상 먼저 나오므로, 프로젝트 밖의 호출자는 잘못된 커밋이나 지정한
스캔으로 아무것도 알아낼 수 없습니다.

<!-- docs-uat: id=gate-checks-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz expect=status:401 tier=nightly -->
- 토큰 없이 요청하면 매개변수와 상관없이 401을 받습니다.

<!-- docs-uat: id=gate-checks-404-first kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz&scan_id=00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- 없는 프로젝트는 잘못된 커밋과 지정한 스캔을 보기 전에 404를 받습니다.
