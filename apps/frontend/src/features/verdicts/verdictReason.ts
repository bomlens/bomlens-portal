// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Why a stored verdict blocks, waits or passes, in one plain line (unit
 * 4-22a). The status text keeps what the code host was sent; this line reads
 * the same gates for a person: which deciding gates fail and why (findings
 * still counted at the block severity or by their priority, other blockers
 * such as a forbidden license, results an exception released). When the
 * stored answer is a failure no gate explains, the evidence was removed; when
 * it is pending and no gate explains it, there was none. The line says so.
 */
import type { TFunction } from "i18next";

import type { VerdictCheck, VerdictDetail } from "./verdictsApi";

/** The state of a gate row: a violation with no finding left at the block
 * severity blocks for its other reasons only. */
export function gateStateKey(check: VerdictCheck): string {
  if (check.state === "violation" && check.blocking_count === 0) return "other_reason";
  return check.state;
}

/** Why a gate with a priority threshold neither blocks nor passes. */
const UNJUDGED_REASONS = ["priority_pending", "priority_unavailable"];

function why(check: VerdictCheck, t: TFunction): string {
  const unjudged = check.reason_codes.find((code) => UNJUDGED_REASONS.includes(code));
  if (unjudged) {
    return t(`devsecops:verdicts.plain.${unjudged}`, {
      count: check.priority_unjudged_count ?? 0,
    });
  }
  if (check.state !== "violation") return t(`devsecops:verdicts.gate_state.${check.state}`);
  const parts: string[] = [];
  const byPriority = check.priority_blocking_count ?? 0;
  const bySeverity = check.blocking_count - byPriority;
  if (bySeverity > 0) {
    parts.push(
      t("devsecops:verdicts.plain.findings", {
        count: bySeverity,
        severity: t(`common:risk.${check.policy.block_severity}`),
      }),
    );
  }
  if (byPriority > 0) {
    parts.push(
      t("devsecops:verdicts.plain.priority_findings", {
        count: byPriority,
        priority: t(`priority:tier.${check.policy.block_priority}`),
      }),
    );
  }
  for (const code of check.reason_codes) {
    // Says what was left out of the count, not why the gate fails.
    if (code === "scope_excluded") continue;
    parts.push(t(`devsecops:verdicts.reason.${code}`, { defaultValue: code }));
  }
  if (check.excepted_count > 0) {
    parts.push(t("devsecops:verdicts.plain.released", { count: check.excepted_count }));
  }
  return parts.join(", ");
}

export function plainReason(verdict: VerdictDetail, t: TFunction): string {
  const deciding = verdict.checks.filter(
    (c) => c.policy.commit_status_enforcement_mode === "block",
  );
  const named = (check: VerdictCheck) =>
    t("devsecops:verdicts.plain.gate", { gate: t(`devsecops:check.${check.check_type}`), why: why(check, t) });
  const failing = deciding.filter((c) => c.verdict === "fail");
  if (failing.length > 0) {
    return t("devsecops:verdicts.plain.blocked", { gates: failing.map(named).join("; ") });
  }
  // Failed while no deciding gate does: the scan or runs were removed, and the
  // verdict keeps the results it had (services.gate_verdict_posting,
  // _evidence_removed). Those results no longer say how it stands.
  if (verdict.overall === "fail") return t("devsecops:verdicts.plain.evidence_removed");
  const waiting = deciding.filter((c) => c.verdict === "pending");
  if (waiting.length > 0) {
    return t("devsecops:verdicts.plain.waiting", { gates: waiting.map(named).join("; ") });
  }
  // Pending while no deciding gate is: there was no scan or upload to judge.
  if (verdict.overall === "pending") return t("devsecops:verdicts.plain.no_evidence");
  return verdict.excepted_count > 0
    ? t("devsecops:verdicts.plain.passed_released", { count: verdict.excepted_count })
    : t("devsecops:verdicts.plain.passed");
}
