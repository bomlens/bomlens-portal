// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** The words of the codes the source match review answers with. */
import type { TFunction } from "i18next";

import type { StatusPillTone } from "@/components/primer/status-pill";
import { sourceMatchErrorMessage } from "@/features/source-match/sourceMatchError";
import "@/features/source-match/sourceMatchLocale";
import { ProblemError } from "@/lib/problem";

import type { BundleState, Candidate, EffectEntry, ItemState } from "./api";

export function refusalOf(err: unknown): string | null {
  if (!(err instanceof ProblemError)) return null;
  if (err.status === 412) return "stale";
  if (err.status === 403) return "forbidden";
  const problem = err.problem as Record<string, unknown> | null;
  const known = problem?.reason ?? problem?.field;
  return typeof known === "string" ? known : null;
}

export function reviewErrorMessage(err: unknown, t: TFunction): string {
  const known = refusalOf(err);
  const said = known
    ? t(`source_match:review.errors.${known}`, { defaultValue: "" })
    : "";
  return said || sourceMatchErrorMessage(err, t);
}

/** Why a scan does not have the confirmed decisions, and what to do about it. */
export function outcomeText(reason: string, t: TFunction): string {
  // Some reasons are those of a preview too, which is asked for again and not scanned.
  const ofScan = "source_match:review.scan_failure";
  return (
    t(`${ofScan}.${reason}`, { defaultValue: "" }) ||
    t(`source_match:review.failure.${reason}`, { defaultValue: "" }) ||
    t(`${ofScan}.internal_error`)
  );
}

/** Matching was switched off: what it left is kept and not shown. */
export function isOff(err: unknown): boolean {
  return refusalOf(err) === "matching_off";
}

/** Why a decision of an earlier scan is not used. The engine has words of its own. */
export function recheckText(reason: string, t: TFunction): string {
  return t(`source_match:review.recheck.${reason}`, {
    defaultValue: t("source_match:review.recheck.other"),
  });
}

export function decisionText(
  decided: {
    decision: string;
    declared_as: string | null;
    version: string | null;
    choice: string | null;
  },
  t: TFunction,
  candidates: Candidate[] = [],
): string {
  const said = t(`source_match:review.decision.${decided.decision}`, {
    defaultValue: t("source_match:review.unknown.decision"),
  });
  const names =
    decided.declared_as ?? decided.version ?? chosenText(decided.choice, candidates);
  return names ? `${said}: ${names}` : said;
}

/** A library as `choice` names it: by package URL, else by a key that is not shown. */
function chosenText(choice: string | null, candidates: Candidate[]): string | null {
  if (choice === null || choice.startsWith("pkg:")) return choice;
  return candidates.find((candidate) => candidate.library === choice)?.name ?? null;
}

/** One entry of what is, or is no longer, held against the project. */
export function effectText(entry: EffectEntry, t: TFunction): string {
  const value = Array.isArray(entry.value) ? entry.value.join(", ") : (entry.value ?? "");
  const rule = entry.decided === true ? `${entry.rule}_decided` : entry.rule;
  const said = t(`source_match:review.rule.${rule}`, {
    value,
    defaultValue: [t("source_match:review.unknown.rule"), value].filter(Boolean).join(": "),
  });
  return `${entry.purl ?? t("source_match:review.whole_scan")}: ${said}`;
}

export const ITEM_TONE: Record<ItemState, StatusPillTone> = {
  decide: "warning",
  recheck: "warning",
  decided: "neutral",
  auto: "neutral",
  reference: "neutral",
};

/** Only what somebody confirmed looks done. */
export const BUNDLE_TONE: Record<BundleState, StatusPillTone> = {
  queued: "neutral",
  computing: "neutral",
  ready: "neutral",
  pending_approval: "warning",
  effective: "success",
  superseded: "neutral",
  rejected: "neutral",
  cancelled: "neutral",
  expired: "neutral",
  failed: "danger",
};
