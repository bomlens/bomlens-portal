// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The findings filter a verdict page links to (unit 4-17): the gate and the
 * severities at or above its block severity, open findings no exception
 * covers. Read once when the view opens; changing a filter drops the address.
 */
import { DEFAULT_FILTERS, type FindingFilters } from "./findingsApi";
import { FINDING_SEVERITIES, type FindingSeverity } from "./findingsVocabulary";
import { CHECK_TYPES, type CheckType } from "./vocabulary";

export const GATE_CHECK_PARAM = "gate_check";
export const GATE_SEVERITY_PARAM = "gate_severity";

export function filtersFromAddress(params: URLSearchParams): FindingFilters {
  const check = params.get(GATE_CHECK_PARAM);
  if (!CHECK_TYPES.includes(check as CheckType)) return DEFAULT_FILTERS;
  const severity = (params.get(GATE_SEVERITY_PARAM) ?? "")
    .split(",")
    .filter((s): s is FindingSeverity =>
      FINDING_SEVERITIES.includes(s as FindingSeverity),
    );
  return {
    ...DEFAULT_FILTERS,
    check_type: [check as CheckType],
    severity,
    status: ["new", "analyzing", "exploitable", "none"],
    excepted: false,
  };
}
