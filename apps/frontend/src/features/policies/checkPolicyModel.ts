// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The order of the per-gate policy values, loosest first, as
 * `services.policy_strictness` compares them. Only for the marker the editor
 * shows while typing: the server decides what a write is (`classification`).
 */
import {
  CHECK_POLICY_FIELDS,
  type CheckPolicyField,
  type CheckPolicyValues,
  type EffectiveCheckPolicy,
} from "@/lib/checkPoliciesApi";

export const FIELD_VALUES: Record<CheckPolicyField, readonly string[]> = {
  enforcement_mode: ["observe", "warn", "block"],
  block_severity: ["critical", "high", "medium", "low", "info"],
  missing_run_mode: ["pending", "failed"],
};

export function isLooser(field: CheckPolicyField, after: string, before: string): boolean {
  const order = FIELD_VALUES[field];
  return order.indexOf(after) < order.indexOf(before);
}

/**
 * The fields an edit loosens. `before` is the scope's own value, else what
 * applies; `after` is the new value, else what the organization's floor gives
 * a scope that says nothing. A group's own value loosening under the floor
 * counts too, as the server counts it.
 */
export function loosenedFields(input: {
  own: CheckPolicyValues | null;
  next: CheckPolicyValues;
  effective: EffectiveCheckPolicy;
  floor: EffectiveCheckPolicy;
}): CheckPolicyField[] {
  return CHECK_POLICY_FIELDS.filter((field) => {
    const before = input.own?.[field] ?? input.effective[field];
    const after = input.next[field] ?? input.floor[field];
    if (input.next[field] === (input.own?.[field] ?? null)) return false;
    return isLooser(field, after, before);
  });
}
