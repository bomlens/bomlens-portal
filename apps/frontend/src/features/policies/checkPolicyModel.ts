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
  type CheckPolicyScope,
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

/** `BUILT_IN_DEFAULTS` of `services.security_check_policy`. */
function builtInDefaults(checkType: string): Record<CheckPolicyField, string> {
  return {
    enforcement_mode: checkType === "sca" ? "block" : "observe",
    block_severity: "critical",
    missing_run_mode: "failed",
  };
}

export interface LooseningInput {
  scope: CheckPolicyScope;
  checkType: string;
  /** The scope's own row, null when it has none. */
  own: CheckPolicyValues | null;
  /** For a group, the nearest ancestor group value of each field, or null. */
  inherited: CheckPolicyValues;
  /** What the organization gives a group that says nothing. */
  floor: EffectiveCheckPolicy;
}

/** A group's effective value: its value chain, never looser than the floor. */
function floored(field: CheckPolicyField, value: string | null, floor: string): string {
  return value !== null && isLooser(field, floor, value) ? value : floor;
}

/** What applies once the scope leaves `field` unset. */
export function inheritedValue(input: LooseningInput, field: CheckPolicyField): string {
  if (input.scope === "organizations") return builtInDefaults(input.checkType)[field];
  return floored(field, input.inherited[field], input.floor[field]);
}

/**
 * The fields an edit loosens, as `check_policy_service.judge` sees the scope.
 * The organization's row is compared with the built-in default. A group is
 * compared on its effective value and on its group value without the floor,
 * where "no group sets it" is the loosest (`_own_value_loosens`).
 */
export function loosenedFields(
  input: LooseningInput & { next: CheckPolicyValues },
): CheckPolicyField[] {
  return CHECK_POLICY_FIELDS.filter((field) => {
    const own = input.own?.[field] ?? null;
    const next = input.next[field];
    if (next === own) return false;
    if (input.scope === "organizations") {
      const fallback = builtInDefaults(input.checkType)[field];
      return isLooser(field, next ?? fallback, own ?? fallback);
    }
    const before = own ?? input.inherited[field];
    const after = next ?? input.inherited[field];
    const floor = input.floor[field];
    if (isLooser(field, floored(field, after, floor), floored(field, before, floor))) {
      return true;
    }
    return before !== null && (after === null || isLooser(field, after, before));
  });
}

/**
 * The nearest ancestor value of each field. `ancestors` is nearest first, each
 * the ancestor's own row for the gate, null when it has none and undefined
 * when its rows cannot be read. An unreadable ancestor is taken from what
 * applies here, when that names it as the source.
 */
export function inheritedFrom(input: {
  ancestors: ReadonlyArray<{ groupId: string; row: CheckPolicyValues | null | undefined }>;
  effective: EffectiveCheckPolicy;
}): CheckPolicyValues {
  const out: CheckPolicyValues = {
    enforcement_mode: null,
    block_severity: null,
    missing_run_mode: null,
  };
  for (const field of CHECK_POLICY_FIELDS) {
    for (const { groupId, row } of input.ancestors) {
      const value =
        row === undefined
          ? input.effective.sources[field]?.group_id === groupId
            ? input.effective[field]
            : null
          : (row?.[field] ?? null);
      if (value !== null) {
        out[field] = value;
        break;
      }
    }
  }
  return out;
}
