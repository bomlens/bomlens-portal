---
id: posture-snapshots
title: 일별 보안 상태 스냅샷
description: 프로젝트마다 성숙도, 게이트 상태, 결과 건수를 하루에 한 번 기록해 나중의 지표가 읽을 이력을 남깁니다. 스위치, 행의 내용, 보존 기간, 보관과 그룹 삭제 때의 동작을 설명합니다.
sidebar_label: 일별 보안 상태 스냅샷
---

# 일별 보안 상태 스냅샷

DevSecOps 대시보드는 프로젝트의 지금 상태를 보여 줍니다. 그 근거가 되는 자료는
오래 남지 않습니다. 실행 기록, 스캔, 결과 발생 행은 보존 기간이 지나면 지워지고,
결과에 대한 사람의 판정은 앞의 판정을 덮어씁니다. 나중에 이 자료로 추이를 계산하면
자료가 지워지는 만큼 값이 달라집니다.

`POSTURE_SNAPSHOTS_ENABLED`를 켜면 보관되지 않은 모든 프로젝트의 상태를 UTC 날짜마다
한 번 `posture_daily_snapshots` 테이블에 기록합니다. 이력은 처음 켜진 날(0.31.1로 올린
날, 또는 다시 켠 날)부터 쌓이며, 그 전 날짜는 채울 수 없습니다. 아직 이 기록을 읽는
화면은 없습니다.

:::note 대상 독자
`.env`(또는 Helm 값)와 데이터베이스에 접근할 수 있는, 포털을 운영하는 `super_admin`.
:::

## 설정 {#enable}

0.31.1부터 기본값은 켜짐입니다. 끄려면 값을 정한 뒤 백엔드, 작업자, beat를 다시 만듭니다(`docker-compose restart`는 `.env`를 다시 읽지 않습니다. [`.env` 변경 적용](../installation/docker-compose.md#apply-env-changes) 참고).

```bash
POSTURE_SNAPSHOTS_ENABLED=false
```

Helm에서는 `env.postureSnapshots: false`로 정합니다. `true`, `1`, `yes`, `on`만 켜진 값으로
보며, 그 밖의 값은 끕니다.

beat 작업 `trustedoss.posture_snapshot`은 매시 :48(UTC)에 돌며 기본 일정에 들어
있습니다. 설정이 꺼져 있으면 이 작업은 아무것도 읽지 않고 끝나며 행을 쓰지 않습니다.
나중에 끄면 새 행만 생기지 않고 이미 쌓인 행은 남습니다.

### 꺼져 있어도 도는 것 {#while-off}

켜 두었던 동안 쌓인 행이 끈 뒤에도 맞도록, 두 가지 쓰기는 설정과 상관없이 돕니다.

- 그룹을 삭제하면 그 그룹 프로젝트의 행에 `project_deleted_at`을 기록합니다.
- 보존 작업이 보존 기간이 지난 행을 지웁니다.

한 번도 켠 적이 없는 포털에서는 테이블이 비어 있으므로 둘 다 눈에 띄는 일을 하지
않습니다. 그룹 삭제는 이 테이블의 기본 키로 `UPDATE`를 한 번 더 실행하지만 바뀌는 행이
없고, 보존 작업은 아무것도 지우지 않습니다. 둘 다 감사 기록을 남기지 않으며, 응답과 API
설명도 바뀌지 않습니다.

## 행에 들어가는 값 {#row}

프로젝트와 UTC 날짜마다 한 행입니다(`day`, `project_id`).

| 열 | 내용 |
|---|---|
| `day` | `measured_at`의 UTC 날짜. |
| `group_id` | 측정할 때 프로젝트가 속한 그룹. |
| `measured_at` | 값을 읽은 시각. |
| `state` | `measured`, 또는 측정 중 오류가 나면 `failed`. |
| `maturity_level` | 대시보드에 보이는 수준. |
| `check_states` | 대시보드 표와 같은 게이트별 상태(`covered`, `stale`, `failed`, `never`, `not_applicable`). |
| `open_counts` | 게이트와 심각도별 열린 결과 건수. 예: `{"sast": {"high": 2}}`. |
| `overdue_counts` | 결과 목록에서 `sla=overdue`로 보이는 결과. |
| `held_counts` | 결과 목록에서 `held=true`로 보이는 결과. |
| `exception_counts` | 결과 목록에서 `excepted=true`로 보이는 결과. |
| `catalog_version`, `schema_version` | 성숙도 카탈로그 버전과 JSON 열의 형식 버전. |
| `project_deleted_at` | 프로젝트가 그룹과 함께 삭제되면 기록하는 시각. |

값은 대시보드(`GET /v1/dashboard/devsecops`)와 결과 목록
(`GET /v1/projects/{id}/findings`)이 쓰는 함수에서 그대로 가져옵니다. 그래서 한 행은
`measured_at` 시점에 두 화면이 보여 준 값과 같습니다. 건수는 결과 목록이 기본으로
보여 주는 결과만 셉니다. 목록과 마찬가지로 포털이 아직 판정하지 않은 자체 스캔 행과
보조 출처 행은 빠집니다. 결과가 없는 게이트와 심각도는 객체에서 빠지므로,
`measured` 행의 `{}`는 0건이라는 뜻입니다. `failed` 행에는 값이 하나도 없습니다(값 열이
모두 NULL).

이 테이블에는 이름, 경로, 사람에 관한 정보가 없습니다.

## 하루에 한 번 {#once-a-day}

- 그날 처음 `measured`가 된 행이 남습니다. 그날의 다음 실행은 그 프로젝트를 다시
  읽지 않습니다.
- 프로젝트를 읽다가 실패하면 그 행은 `failed`가 되고, 다음 매시 실행이 다시 읽습니다.
  그날 처음 성공하면 `failed` 행을 대신합니다. 이 실행이 읽는 동안 다른 실행이 그 행을 썼어도
  마찬가지입니다. 실패가 성공을 대신하는 일은 없습니다.
- 날짜는 그날에만 씁니다. beat가 돌지 않았거나 설정이 꺼진 채로 돈 날은 행이 없는
  채로 남고, `failed`로 끝난 날은 `failed`로 남습니다.
- 한 번의 실행은 30분이 지나면 멈추고, 남은 프로젝트는 다음 시각의 실행이 읽습니다.

## 보관과 삭제 {#archive-delete}

- 보관한 프로젝트는 보관한 뒤의 실행부터 행을 받지 않습니다. 그 전의 행은 남습니다.
  복원하면 다음 실행부터 다시 행을 받고, 그 사이의 날짜는 비어 있습니다.
- 그룹을 삭제하면 그 그룹의 보관된 프로젝트가 지워집니다. 그 프로젝트의 스냅샷 행은
  지우지 않고, 삭제와 같은 트랜잭션에서 `project_deleted_at`을 기록합니다. 그래서 조직의
  지난 수치가 바뀌지 않습니다.
- 실행이 프로젝트를 읽는 도중에 그 프로젝트를 보관하면, 실행은 행을 쓸 때까지 프로젝트
  행을 잠가 둡니다. 보관은 그 행이 쓰일 때까지 기다리고, 뒤이은 그룹 삭제가 그 행에
  삭제 시각을 기록합니다. 보관이 커밋된 뒤에는 그 프로젝트의 행을 쓰지 않습니다.
- 한 행의 건수는 `measured_at`의 UTC 날짜를 기준으로 셉니다. 23:59:59에 시작한 실행도
  기한과 예외 만료를 다음 날이 아니라 그날과 비교합니다. 성숙도, 게이트 상태, 건수는 한
  시점에서 함께 읽으므로, 측정 중에 들어온 스캔은 셋 모두에 반영되거나 모두에 빠집니다.

## 보존 기간 {#retention}

`POSTURE_SNAPSHOT_RETENTION_DAYS`(기본 `1095`, 3년)는 행을 남기는 기간입니다. 매일
04:30 UTC에 도는 작업 `trustedoss.posture_snapshot_retention`이 `day`가 이보다 오래된
행을 지웁니다. 최솟값은 400일이라 해마다 비교할 때 앞 해의 기록이 늘 남습니다. 더
작은 값(`0` 포함)은 기본값을 쓰고, 3650보다 큰 값은 3650으로 줄입니다. 보존 작업은
`POSTURE_SNAPSHOTS_ENABLED`와 상관없이 돌기 때문에, 켜 두었던 동안 쌓인 행도 제때
지워집니다.

Helm에서는 `env.postureSnapshotRetentionDays`로 정합니다.

## 동작 확인 {#check}

:48의 첫 실행이 끝나면 보관되지 않은 모든 프로젝트에 오늘 날짜의 행이 있습니다.

```bash
docker-compose exec postgres psql -U trustedoss -d trustedoss -c \
  "SELECT state, count(*) FROM posture_daily_snapshots WHERE day = (now() AT TIME ZONE 'UTC')::date GROUP BY state;"
```

`worker-default` 로그의 `posture_snapshot.sweep_done` 줄(`docker-compose logs worker-default | grep posture_snapshot.sweep_done`)에 실행마다의 건수가 있습니다. `measured`와
`failed`(이 실행으로 그 상태가 된 행), `skipped`(실행이 목록을 읽은 뒤 보관되거나 삭제된
프로젝트), `kept`(다른 실행이 이미 그날을 `measured`로 써서 바뀐 것이 없는 경우),
`unchanged`(읽기에 실패했는데 그날 행이 이미 `failed`여서 그대로 둔 경우), `remaining`(다음 실행으로 넘긴 프로젝트), `unrecorded`(실패했는데 `failed` 행도 쓰지 못한
프로젝트)입니다.
실패한 프로젝트는 `posture_snapshot.measure_failed`와 함께 id가 로그에 남습니다.

## 크기 {#size}

한 행은 약 1.1 KB입니다. 프로젝트가 1만 개면 테이블은 하루에 1만 행(약 11 MB)씩 늘고,
기본 보존 기간에서 약 1,100만 행(약 12 GB)이 됩니다.

노트북의 데이터베이스(PostgreSQL 17, shared buffers 128 MB)에서
`tests/load/posture_snapshot_load.py`로 잰 값입니다.

| 작업 | 시간 |
|---|---|
| 프로젝트 하나 읽기(결과 60건) | 평균 12 ms |
| 1만 행 쓰기(행마다 트랜잭션 하나) | 29초 |
| 프로젝트 하나의 90일 | 2 ms(기본 키) |
| 프로젝트 500개의 90일, 게이트와 심각도별 열린 결과 합계 | 0.7초(기본 키) |
| 프로젝트 1만 개의 90일(90만 행), 같은 합계 | 4.8초(`day` 인덱스) |
| 프로젝트 1만 개의 하루 | 0.15초(`day` 인덱스) |
| 하루치 보존 삭제(1만 행) | 1.4초 |

따라서 프로젝트 1만 개를 한 번 도는 데 약 3분이 걸리며, 30분 한도 안에 넉넉히 들어갑니다.
