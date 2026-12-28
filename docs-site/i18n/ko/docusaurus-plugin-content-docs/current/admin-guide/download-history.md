---
id: download-history
title: 내려받기 기록
description: 누가 어느 SBOM이나 보고서를 내려받았는지 모든 프로젝트에서 찾습니다.
sidebar_label: 내려받기 기록
---

# 내려받기 기록

**관리 > 내려받기 기록**(`/admin/downloads`)은 누가 어느 프로젝트의 SBOM이나
보고서를 내려받았는지 설치 전체에서 보여 줍니다. 슈퍼 관리자만 열 수 있고 조회만
합니다. 프로젝트 하나의 기록은 그 프로젝트의 **보고서** 탭에도 나옵니다.

사용자, 프로젝트, 팀, 종류, 기간(UTC)으로 거를 수 있습니다. 사용자와 프로젝트,
팀은 이름으로 찾아 고릅니다. 거르기 조건은 주소에 남으므로 다른 슈퍼 관리자에게
그 화면을 그대로 전달할 수 있습니다. **관리 > 사용자**의 사용자 상세에서 그
사용자의 기록을 바로 열 수 있습니다.

사용자나 프로젝트 없이 종류로만 거를 때는 31일 이내의 기간이 필요합니다. 드문
종류를 찾으려고 전체 기록을 읽지 않기 위해서입니다.

## 기록 대상 {#recorded}

| 내려받기 | 기록 |
| --- | --- |
| SBOM 내보내기(CycloneDX, SPDX) | 함 |
| NOTICE 파일(화면에서 보기 포함) | 함 |
| 취약점 보고서(PDF, Excel) | 함 |
| VEX 내보내기 | 함 |
| SBOM 서명, 인증서, 증명(attestation), 공개 키, 서명 묶음 | 안 함. 묶음에는 SBOM이 들어 있습니다 |
| 프로젝트, 컴포넌트, 취약점, 라이선스, 인벤토리 CSV 내보내기 | 안 함 |
| 소스 파일, 스캔 로그, 보안 점검 문서 | 안 함 |
| 백업, 감사 로그 CSV, 사용자 정보 내보내기 | 안 함 |

읽기 전용 공개 데모는 아무것도 기록하지 않습니다.

## 행이 없을 때의 해석 {#gaps}

행이 없다고 해서 내려받지 않았다는 증거가 되지는 않습니다.

- 기록 저장은 내려받기를 막지 않습니다. 저장에 실패해도 파일은 전달되고 백엔드에
  `report_downloads.emit_failed` 로그가 남습니다.
- `REPORT_DOWNLOAD_RETENTION_DAYS`(기본 365일)보다 오래된 기록은 매일 지웁니다.
  [데이터 보존](./data-retention.md)을 참고하세요.
- 팀을 삭제하면 그 팀 프로젝트의 기록도 사라집니다. [감사 로그](./audit-log.md)에는
  팀 삭제만 남고 지워진 기록은 남지 않습니다. 프로젝트를 보관하면 기록은 그대로
  남습니다.

제품에는 사용자 계정을 삭제하는 기능이 없습니다.
[익명화한 사용자](./user-anonymisation.md)의 기록은 익명화된 이메일 주소로 남고, 함께
저장된 접속 주소와 브라우저 정보는 지워집니다.
데이터베이스에서 계정을 직접 지운 경우에는 기록이 **삭제된 사용자**로 표시됩니다.
스캔을 삭제해도 기록은 남고 스캔 id만 비워집니다.

## API

<!-- docs-uat: id=download-history-api kind=api auth=admin url=/v1/admin/report-downloads expect=status:200 tier=nightly -->
같은 자료를 `GET /v1/admin/report-downloads`로 받을 수 있습니다.

<!-- docs-uat: id=download-history-unknown-type kind=api auth=admin url=/v1/admin/report-downloads?type=bogus expect=status:422 tier=nightly -->
매개변수는 `user_id`, `project_id`, `team_id`, `type`(`sbom`, `notice`,
`vuln_pdf`, `vuln_xlsx`, `vex_export`), `from`, `to`, `cursor`, `limit`(기본 50,
최대 100)입니다. 모르는 값에는 422로 답합니다. 다음 쪽은 `next_cursor`를
`cursor`로 넘겨 받습니다. 전체 건수는 세지 않습니다. 응답에는 내려받은 접속
주소와 브라우저 정보가 없습니다.
