// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** The words of a per-gate policy value. */
import type { TFunction } from "i18next";

import type { CheckPolicyField } from "@/lib/checkPoliciesApi";

export function valueLabel(field: CheckPolicyField, value: string, t: TFunction): string {
  if (field === "enforcement_mode") return t(`policies:checks.enforcement.${value}`);
  if (field === "missing_run_mode") return t(`policies:checks.missing.${value}`);
  return t(`common:risk.${value}`);
}
