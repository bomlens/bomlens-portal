---
id: gate-result-checks
title: 빌드 게이트의 게이트별 결과
description: GET gate-result에서 커밋 하나에 대한 게이트별 결과를 읽는 방법과 overall을 정하는 규칙입니다.
sidebar_label: 게이트별 결과
---

# 빌드 게이트의 게이트별 결과

:::note 설정으로 켜고 끕니다
게이트별 결과는 0.32.0부터 기본으로 켜져 있습니다
([업그레이드할 때 달라지는 점](../installation/upgrade.md#gate-checks-default)).
`GATE_CHECKS_ENABLED=false`(Helm은 `env.gateChecks=false`)로 끕니다. 설정이 꺼져 있으면
`GET /v1/projects/{project_id}/gate-result`의 응답에 이 설정이 더하는 필드가 없습니다.
`commit_sha`는 모르는 매개변수처럼 무시되고, `scan_id`나 `release`로 프로젝트의
성공한 스캔 아무것이나 지정할 수 있으며, OpenAPI 문서(`/openapi.json`)에도 이
매개변수와 필드가 나오지 않습니다.
:::

`GET /v1/projects/{project_id}/gate-result`는 빌드 게이트의 판정을 돌려줍니다.
설정을 켜면 게이트마다 결과 하나(`checks`), 그 결과로 정한 빌드의 답(`overall`),
예외로 풀린 결과 수(`excepted_count`)를 함께 돌려줍니다. 기존 필드의 뜻은 그대로입니다.
이 설정은 `gate`, `critical_cve_count` 등을 바꾸지 않으므로,
`gate`로 판정하는 빌드는 이전과 같이 동작합니다.

## 필드 {#fields}

다음 필드는 `GATE_CHECKS_ENABLED` 설정과 상관없이 나옵니다.

| 필드 | 뜻 |
|---|---|
| `gate` | `pass` 또는 `fail` |
| `reason` | 실패한 이유. 통과하면 `null` |
| `critical_cve_count` | 미해결 Critical 취약점 수(상태가 `not_affected`, `false_positive`, `fixed`가 아닌 것) |
| `forbidden_license_count` | 금지 라이선스가 있는 컴포넌트 버전 수 |
| `epss_gate_count`, `epss_threshold` | EPSS 임계값 이상인 취약점 수와 그 임계값. 조건이 꺼져 있으면 임계값은 `null` |
| `kev_gate_count`, `eol_gate_count` | CISA KEV에 등재된 미해결 취약점 수, 지원이 끝난 컴포넌트 수 |
| `kev_gate_enabled`, `eol_gate_enabled`, `malicious_gate_enforced` | `false`는 그 조건이 꺼져 있다는 뜻이라 0건에 의미가 없음 |
| `epss_outcome`, `kev_outcome`, `eol_outcome` | `not_configured`, `evaluated`, `partial`, `no_data`. `evaluated`일 때만 0건을 빠짐없는 결과로 볼 수 있음 |
| `epss_on_missing_data`, `kev_on_missing_data`, `eol_on_missing_data` | `allow` 또는 `block`. 결과가 `no_data`일 때 게이트의 동작 |
| `incomplete_scan_outcome`, `incomplete_scan_basis` | `not_configured`, `complete`, `incomplete`, `unknown`과 그 이유 |
| `malicious_component_count` | 알려진 악성 패키지 수 |
| `malicious_scan_assessed` | `false`는 찾은 것이 없다는 뜻이 아니라 확인하지 않았다는 뜻 |
| `component_outcome` | `components_found`, `empty_no_manifests`, `empty_with_manifests`. 스캔에 기록이 없으면 `null` |

## 요청 {#request}

이전처럼 API 키나 사용자의 액세스 토큰을 받고, 쿼리 매개변수는 다음과 같습니다.

- `commit_sha`(새 매개변수): 빌드 대상 커밋의 전체 id입니다. 16진수 40자나 64자이며,
  대문자와 앞뒤 공백도 받습니다. 이 값을 주면 SCA 게이트는 정확히 이 커밋을
  체크아웃한 스캔으로, 업로드 게이트는 이 커밋으로 보고된 SARIF 실행으로 판정합니다.
  주지 않으면 SCA 게이트는 현재 결과(`ref`를 주면 그 ref의 현재 결과)를 읽고, 업로드
  게이트는 그 스캔이 기록한 커밋을 읽습니다.
- `ref`, `scan_id`, `release`: 이전과 같습니다. 다만 뒤의 둘에는 제한이 하나
  있습니다([스캔 지정](#pinning) 참고). `ref`에는 전체 이름(`refs/heads/main`,
  `refs/tags/v1.2.0`)을 적습니다. 이름만으로는 브랜치와 태그가 같을 수 있습니다.

<!-- docs-uat: id=gate-checks-request kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS --get \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result" \
    --data-urlencode "ref=refs/heads/main" --data-urlencode "commit_sha=${CI_COMMIT_SHA}"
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
  `commit_sha`와 다른 커밋을 체크아웃했거나 커밋이 기록되어 있지 않다는 뜻입니다.
- `verdict`: 차단하는 게이트에서 그 상태가 갖는 뜻으로, `pass`, `fail`, `pending` 중
  하나입니다. `no_run`은 정책의 `missing_run_mode`를 따릅니다.
- `decides_overall`: 게이트의 `enforcement_mode`가 `block`이면 `true`입니다.
- `counts`는 닫힌 결과와 예외로 풀린 결과를 뺀 열린 결과 수를 심각도별로 셉니다.
  `excepted_counts`와 `excepted_count`는 예외로 풀린 결과 수, `blocking_count`는
  `counts` 중 `block_severity` 이상인 수입니다. `BLOCK_PRIORITY_ENABLED`가 켜져
  있으면 `blocking_count`에 `priority_blocking_count`도 더합니다. 심각도는
  `block_severity`보다 낮지만 저장된 우선순위가 정책의
  [`block_priority`](check-policies-api.md#block-priority) 이상인 결과 수입니다.
  이때 `policy`에도 `block_priority`가 실립니다. `priority_unjudged_count`는
  심각도가 `block_severity`보다 낮은데 우선순위를 읽을 수 없었던 결과 수입니다. 설정이
  꺼져 있으면 세 필드 모두 응답에 없습니다.
- `policy`: 게이트에 적용되는 정책입니다. `sources`는 값마다 어디서 왔는지(`group`,
  `organization`, `default`)를 알려 줍니다.
- `scan_id`(SCA)나 `run_ids`(업로드 게이트): 판정에 쓴 근거입니다. `commit_sha`와
  `sha_source`는 어느 커밋인지, 그 커밋을 어떻게 확인했는지 알려 줍니다(업로드
  게이트는 CI가 보고한 커밋이라 `caller`입니다).
- `reason_codes`: `commit_unknown`, `runs_failed`, `evidence_truncated`가 있고,
  SCA에는 기존 게이트의 다른 차단 사유(`forbidden_license`, `epss`, `kev`, `eol`,
  `incomplete_scan`, `malicious`)도 들어갑니다. `scope_excluded`(SCA)는
  `excluded_component_count`와 함께 옵니다. 원래 셌을 취약점이나 금지 라이선스가
  있지만 [제외 컴포넌트](../user-guide/components-and-licenses.md#excluded-scope)라서
  뺀 컴포넌트 수입니다. 위반 상태인 게이트에도 들어갑니다. 뺀 것이 없으면 두 값 모두 없습니다.
  `block_priority`가 있고 `priority_unjudged_count`가 0보다 크면, 달리 차단할 것이 없는
  게이트도 통과하지 않습니다. `priority_pending`은 `processing`과 함께 오며 우선순위를 아직
  계산하지 않았거나 [변경 뒤 다시 계산해야](check-policies-api.md#priority-wait) 한다는
  뜻이고, `priority_unavailable`은 `no_run`과 함께 오며 우선순위 저장이
  꺼져 있다는 뜻입니다. 모르는 코드는 무시합니다.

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

:::warning SCA 게이트를 observe로 둔 경우
그룹이나 조직이 SCA 게이트의 `enforcement_mode`를 `observe`(또는 `warn`)로 두면,
스캔에 열린 critical 결과가 있어도 `overall`은 `pass`입니다. 이때도 `gate`는
실패합니다. `overall`로 판정한다면 `sca` 항목의 `checks[].decides_overall`을
확인하십시오.
:::

## CI에서 overall 쓰기 {#ci}

`overall`이 정확히 `pass`일 때만 빌드를 통과시킵니다. `pending`은 아직 정해지지
않았다는 뜻이므로 잠시 뒤 다시 묻고, 제한 시간이 다 될 때까지 `pending`이면 빌드를
실패로 끝냅니다. 그 밖의 값, 필드가 없는 경우(설정이 꺼져 있음), 오류 응답은 모두
빌드를 실패로 끝냅니다.

<!-- docs-uat: id=gate-checks-ci-poll kind=manual tier=manual -->
```bash
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  OVERALL=$(printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
    curl -q -K - -fsS --get \
      "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result" \
      --data-urlencode "commit_sha=${CI_COMMIT_SHA}" | jq -r '.overall')
  [ "${OVERALL}" = "pending" ] || break
  sleep 30
done
test "${OVERALL}" = "pass"
```

판정은 마지막 줄 하나입니다. `pass`만 빌드를 통과시키고, `pending`, `fail`, 필드
없음(`null`)은 빌드를 멈춥니다.

<!-- docs-uat: id=gate-checks-ci-decision kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
passes() { test "$1" = "pass"; }
passes pass && ! passes pending && ! passes fail && ! passes null
```

## gate와 overall이 다를 때 {#disagree}

이 설정은 `gate`의 뜻을 바꾸지 않으므로 두 값이 다를 수 있습니다. 경우는
다음과 같습니다.

- 예외가 결과를 풀었습니다. `checks`는 그 결과를 빼고 `gate`는 여전히 셉니다
  (조직의 `gate`가 예외를 반영하지 않을 때, [아래](#exceptions-in-gate) 참고).
  `gate`는 `fail`이고 `overall`은 `pass`일 수 있습니다.
- SCA 게이트를 `warn`이나 `observe`로 두었습니다. 열린 critical이 있으면 `gate`는
  실패하고 `overall`은 `pass`입니다.
- SCA 게이트가 더 낮은 심각도에서 차단합니다(예: `block_severity`가 `high`). 열린
  high 결과 때문에 `overall`은 `fail`이고 `gate`는 `pass`입니다.
- `block`으로 둔 업로드 게이트(비밀 값 탐지, SAST, 컨테이너, IaC, DAST)가 실패했거나,
  그 커밋의 실행이 없거나, 아직 처리 중입니다. `gate`는 업로드를 보지 않으므로
  `pass`이고 `overall`은 `fail`이나 `pending`일 수 있습니다.
- 그 커밋의 스캔이 없습니다. `gate`는 신호 없음 `pass`를 주고, SCA 항목은 `no_run`이라
  `fail`(또는 `missing_run_mode`에 따라 `pending`)입니다.
- `commit_sha`가 ref의 현재 스캔과 다른 커밋입니다. `gate`는 `ref`(또는 프로젝트)의
  현재 스캔을 읽고, `checks`는 그 커밋의 스캔을 읽습니다. `scan_id`와 `sca` 항목의
  `checks[].scan_id`를 비교하십시오.

기존 게이트의 다른 차단 사유(금지 라이선스, EPSS, KEV, 지원 종료, 불완전한 스캔,
악성 패키지)는 둘 다 실패시키며, 예외로 풀리지 않습니다. `gate`도 예외를 반영할지는
조직의 설정으로 정합니다(아래 참고).

## gate의 예외 반영 {#exceptions-in-gate}

:::note 0.32.0부터 새 조직에서는 켜져 있습니다
조직마다 `gate_reflects_exceptions` 설정이 있습니다. 0.32.0부터 만든 조직은 켜져 있습니다.
그 전에 만든 조직은 슈퍼 관리자가 [변경 설정](check-policies-api.md#settings)에서 켤 때까지
꺼져 있습니다. `GATE_FIELD_REFLECTS_EXCEPTIONS`(Helm은 `env.gateFieldReflectsExceptions`)를
`true`나 `false`로 지정하면 배포의 모든 조직에 그 값을 적용합니다. 이 설정에 따라 `gate`가 세는
대상이 바뀌고 `released_by_exception` 필드가 추가됩니다.
:::

설정을 켜면 `gate`의 critical 조건이 SCA 항목과 같은 대상을 셉니다. 유효한 승인 예외가
푼 열린 critical 결과는 세지 않습니다. 다른 필드도 이를 따릅니다.

- `critical_cve_count`는 풀린 critical 결과 수만큼, `reachable_critical_cve_count`는
  그중 도달 가능으로 확인된 결과 수만큼 줄어듭니다.
- `released_by_exception`은 풀린 critical 결과의 수이며, 없으면 `0`입니다. 설정이 꺼져
  있으면 이 필드는 없습니다.
- `gate`는 남은 critical 결과가 있거나 다른 차단 사유(금지 라이선스, EPSS, KEV, 지원 종료,
  불완전한 스캔, 악성 패키지)가 있을 때만 `fail`입니다. 이 사유들은 예외로 풀리지 않습니다.
- `reason`은 critical 조건을 빼거나 새 건수로 바꾸고, 끝에
  `N critical CVE(s) released by an exception`을 붙입니다. 예외 때문에 통과한 경우에도
  그 사실이 남습니다.
- 예외가 있어도 EPSS나 KEV 규칙이 여전히 막는 critical 결과는 풀리지 않습니다.
  각 규칙은 켜 두었을 때만 막습니다(EPSS는 임계값, KEV는 `GATE_KEV_ENABLED`).
  `critical_cve_count`에 그대로 남고, `reason` 끝에
  `1 critical CVE has an exception but EPSS or KEV still blocks it`(여럿이면
  `N critical CVEs have an exception but EPSS or KEV still blocks them`)이 붙습니다.

예외 규칙은 SCA 항목과 같습니다. 철회되었거나 마지막 날이 지난 예외는 아무것도 풀지
않고, `path_pattern` 예외는 프로젝트의 현재 스캔에서만 결과를 풉니다. 그룹의 예외는
프로젝트가 그 그룹에 있거나, 중첩 그룹을 켠 경우 그 아래에 있는 동안에만 결과를 풉니다.
예외는 그사이 결과의 심각도가 올라가도 마지막 날까지 유효합니다. 마지막 날을 정할 때 이
점을 고려하고, 결과를 다시 세어야 하면 예외를 철회하십시오.
`GATE_CHECKS_ENABLED`도 켜져 있으면 `critical_cve_count`를 SCA 항목의 `counts.critical`과
비교해 보십시오. 기본 정책에서는 두 값이 같습니다. 다만 예외가 있는데 EPSS나 KEV 규칙이
여전히 막는 결과는 SCA 항목의 건수에서 빠지고, 그 규칙이 `reason_codes`에 적힙니다.

CI 템플릿과 스캔 Action은 `gate`를 읽으므로, 종료 코드 모드에서는 풀린 결과만 막던 잡이
통과합니다. 커밋 상태 모드는 바뀌지 않습니다. 커밋 상태는 이미 `overall`을 따릅니다.

[PR 코멘트](../ci-integration/gate-mode.md#exceptions)와
[SARIF 문서](../ci-integration/github-actions.md#sarif-exceptions)(`GET /v1/projects/{id}/gate-result/sarif`)도
`gate`와 같은 판정을 알립니다. 예외 때문에 `gate`가 세지 않은 critical 결과를 둘 다 빼고,
그 건수를 적습니다. EPSS나 KEV 규칙이 여전히 막는 결과는 둘 다에 남습니다.
설정이 꺼져 있으면 둘 다 이전과 같습니다.

### 판정이 나오는 곳 {#same-verdict}

설정을 켜면 다음 자리가 같은 판정과, 예외로 풀린 critical 결과의 수를 알립니다.

| 자리 | 판정 | 풀린 수 |
|---|---|---|
| `GET /v1/projects/{id}/gate-result` | `gate` | `released_by_exception` |
| 프로젝트 헤더, `GET .../governance` | `gate.status` | `gate.released_by_exception` |
| 릴리스 탭, `GET .../releases` | `gate_status` | `gate_released_by_exception` |
| 릴리스 비교, `GET .../diff` | `summary.gate.base`, `.target` | `summary.gate.base_released_by_exception`, `.target_released_by_exception` |
| SARIF 문서 | `properties.gate` | `properties.releasedByException` |
| PR 코멘트 | **Gate** 줄 | 별도의 한 줄 |

대시보드의 차단된 빌드 목록과 `gate=blocked`로 거른 프로젝트 목록에는 스캔이나 브랜치를
지정하지 않은 게이트 결과가 `fail`인 프로젝트가 나옵니다. 같은 스캔, 게이트 정책, 라이선스
정책, 설정으로 판정하므로 유일한 차단 사유가 예외로 풀린 프로젝트는 목록에 나오지 않습니다.
`GET /v1/dashboard/action-queue`는 목록의 프로젝트마다 게이트 결과와 같은 건수와 `reason`을
주고, `blocked_by`에 막는 원인을 적습니다. 예외로 통과한 프로젝트의 수는
`gate_released_count`에 나옵니다. 설정이 꺼져 있으면 풀린 수를 담는 필드가 없고, 모든 자리가 예외가 있는 결과도 셉니다.

이 표의 판정은 저장하지 않습니다([`POST gate-verdicts`](gate-verdicts-api.md)로 기록한
커밋의 판정은 저장합니다). 지난 릴리스의 판정은 릴리스 당시가 아니라 화면을 여는 시점의
정책, 분류, 예외로 계산합니다. 그래서 새 스캔이 없어도 바뀔 수 있습니다. 예외 때문에
통과로 나오던 릴리스는 예외가 끝나면 다시 차단으로 나옵니다.

## 스캔 지정 {#pinning}

설정을 켜면 `scan_id`(또는 `release` 레이블이 가리키는 스캔)는 다음 중 하나일 때만
받습니다.

- 프로젝트의 현재 결과
- 같은 요청에 준 `ref`의 현재 결과
- 같은 요청에 준 `commit_sha`의 가장 새 성공 스캔. SCA 게이트가 그 커밋을 판정하는
  스캔입니다.

같은 커밋의 더 오래된 스캔을 포함해 그 밖의 성공한 스캔은 지난 결과입니다. 이런
요청은 422와 문제 유형
`https://docs.trustedoss.io/errors/gate-scan-not-selectable`로 거절합니다. 현재
결과를 다른 커밋과 함께 지정하면 응답은 하되, SCA 게이트의 상태가
`baseline_sha_mismatch`가 됩니다. 스캔 지정 확인, 기존 필드, `checks`는 한 시점의
같은 데이터를 읽으므로, 요청 도중에 끝난 스캔이 그중 하나만 바꾸는 일은 없습니다.

이 제한은 실수를 막기 위한 것입니다. 예를 들어 몇 주 전에 지정해 둔 스캔으로 오늘
빌드를 판정하는 일을 막습니다. 보안 경계는 아닙니다. 프로젝트를 읽을 수 있는
호출자는 다른 엔드포인트로 그 프로젝트의 모든 스캔을 읽을 수 있습니다.

<!-- docs-uat: id=gate-checks-older-scan-422 kind=manual tier=manual -->
- 설정을 켜고 `?scan_id=<지난 스캔>`만 주면 유형이 `gate-scan-not-selectable`인
  422를 받고, 커밋의 가장 새 스캔에 `&commit_sha=<그 커밋>`을 더하면 200을 받습니다.

### 지난 스캔 보기 {#view-snapshot}

`view=snapshot`을 주면 지난 릴리스를 보는 사람에게 이 제한을 적용하지 않습니다.
프로젝트의 **개요** 탭이 지난 릴리스를 열 때 이 값을 씁니다. 프로젝트의 성공한 스캔이면
무엇이든 `scan_id`나 `release`로 줄 수 있고, 응답에 두 필드가 더 들어갑니다.

- `view`는 `snapshot`입니다. 이런 응답은 읽기용입니다. `view`가 있는 응답으로
  빌드를 판정하지 마세요.
- `current`는 그 스캔이 프로젝트의 현재 결과이거나 요청에 준 `ref`의 현재 결과이면
  `true`, 아니면 `false`입니다.

CI에는 API 키를 쓰세요. API 키로 보낸 요청에는 키의 범위와 상관없이 이 값의 효과가 없습니다.
지난 스캔은 그대로 422이고 두 필드도 없으므로, 빌드가 이 값을 보내 지난 스캔으로 통과할 수
없습니다. 아래 표처럼 프로젝트의 404가 모든 422보다 먼저 나옵니다. `snapshot`이 아닌
값은 422입니다. `GATE_CHECKS_ENABLED`가 꺼져 있으면 이 매개변수를 무시합니다.

지난 스캔의 [SARIF 문서](../ci-integration/github-actions.md#sarif-exceptions)는 `view`가
있든 없든 200으로 답합니다. 문서를 올리는 일은 빌드 판정이 아니기 때문입니다.
조직의 설정이 켜져 있으면 문서에 어느 스캔인지와 현재 결과인지가
적힙니다. 문서의 `properties.gate`로 빌드를 판정하지 마세요.

## 오류 {#errors}

오류는 `application/problem+json`이며 다음 순서로 판정합니다.

| 경우 | 상태 | `type` |
|---|---|---|
| 토큰이 없거나 잘못됨 | `401` | `about:blank` |
| 없는 프로젝트, 호출자가 읽을 수 없는 프로젝트, 다른 프로젝트의 API 키 | `404`(`Project Not Found`) | `about:blank` |
| 프로젝트를 읽을 수 있는 호출자의 잘못된 `scan_id`, 255자를 넘는 `ref`, 100자를 넘는 `release` | `422`(`Validation Error`) | `about:blank` |
| `snapshot`이 아닌 `view` | `422`(`Invalid View`) | `about:blank` |
| 전체 16진수 커밋 id가 아닌 `commit_sha` | `422` | `https://docs.trustedoss.io/errors/invalid-commit-sha` |
| 프로젝트의 성공한 스캔이 아닌 `scan_id` | `404`(`Scan Snapshot Not Found`) | `about:blank` |
| 지정할 수 없는 `scan_id`나 `release` | `422` | `https://docs.trustedoss.io/errors/gate-scan-not-selectable` |

프로젝트의 404가 항상 먼저 나오므로, 프로젝트 밖의 호출자는 잘못된 커밋, 잘못되거나
지정한 스캔, 너무 긴 `ref`나 `release`로 아무것도 알아낼 수 없습니다. 설정이 꺼져
있으면 이전 릴리스처럼 잘못된 `scan_id`와 너무 긴 `ref`나 `release`는 프로젝트 확인
전에 422로 거절됩니다.

<!-- docs-uat: id=gate-checks-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz expect=status:401 tier=nightly -->
- 토큰 없이 요청하면 매개변수와 상관없이 401을 받습니다.

<!-- docs-uat: id=gate-checks-404-first kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz&scan_id=00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- 없는 프로젝트는 잘못된 커밋과 지정한 스캔을 보기 전에 404를 받습니다.

## 관찰 건수 {#observation-counts}

게이트를 `block`으로 바꾸기 전에, 관찰하거나 경고만 하던 동안 그 게이트가
막았을 커밋 수를 읽을 수 있습니다. **정책** 화면은 차단하지 않는 게이트의 적용 방식
옆에 30일 건수를 보여 주며, 같은 수를 API로도 읽을 수 있습니다.

```
GET /v1/gate-verdicts/observation-counts?days=30&group_id={group_id}
```

이 경로는 `GATE_CHECKS_ENABLED`가 켜져 있을 때만 있습니다. 설정이 꺼져 있으면 없는
경로처럼 404로 응답하고 OpenAPI 문서에도 나오지 않습니다. 저장된 커밋 판정을 읽을 뿐
다시 평가하지 않으므로, 판정이 저장되기 전에는 모든 건수가 0입니다.

| 매개변수 | 뜻 |
|---|---|
| `days` | 조회 기간(일)이며 1에서 90까지입니다. 기본값은 30입니다. |
| `group_id` | 이 그룹의 정책이 적용되는 프로젝트만 봅니다. 그 그룹의 프로젝트와, `GROUP_CASCADE_ENABLED=false`가 아니면 하위 그룹의 프로젝트입니다. 읽을 수 없는 그룹은 404입니다. |
| `organization_id` | 이 조직의 프로젝트만 봅니다. |

`totals`는 게이트 여섯 개를 모두 담습니다. `groups`는 같은 수를 각 프로젝트가 지금 속한
그룹별로 나눈 것이며, 관찰된 것이 없는 그룹은 빠집니다. 읽을 수 있는 프로젝트만 보이고,
프로젝트 하나로 범위를 정한 API 키는 그 프로젝트만 봅니다.

| 필드 | 뜻 |
|---|---|
| `observed_commits` | 최신 판정에서 게이트가 `observe`나 `warn`이었던 커밋 수입니다. |
| `would_block_commits` | 그중 게이트 판정이 `fail`이어서 `block`이었다면 막혔을 커밋 수입니다. `pending`은 세지 않습니다. |
| `observed_projects`, `would_block_projects` | 그 커밋이 속한 프로젝트 수입니다. |

커밋 하나는 최신 판정으로 한 번만 셉니다. 이미 막고 있는 게이트의 판정과 보관한
프로젝트는 세지 않습니다. 건수는 정책의 모드를 기준으로 합니다. 정책과 관계없이 커밋
상태가 `observe`로 고정되는 게이트(`commit_status_observe_reason`, [응답](#response)
참고)도 같은 방식으로 세지만, 그 게이트를 `block`으로 바꿔도 커밋 상태는 달라지지
않습니다.

<!-- docs-uat: id=gate-observation-auth kind=manual tier=manual -->
- 설정이 켜져 있을 때 토큰 없이 요청하면 401입니다.
