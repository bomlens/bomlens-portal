// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Priority values for the static demo (stage 3, unit 3-11). The capture runs
 * with PRIORITY_STORAGE_ENABLED off, so the adapter gives the captured
 * findings a tier and reason codes worked out from the fields each row has,
 * following model p1 without a service (exposure and environment unknown).
 * A row that already carries stored values keeps them.
 */
import type { Row, SortKey } from "@/lib/demoStatic/lists/core";
import { byInstant, byNumber, byText } from "@/lib/demoStatic/lists/core";
import {
  PRIORITY_TIERS,
  type PriorityReasonCode,
  type PriorityTier,
} from "@/features/priority/priorityVocabulary";

/** `PRIORITY_EPSS_PERCENTILE_THRESHOLD`. */
const EPSS_THRESHOLD = 0.95;

/** `PRIORITY_SEVERITY_ORDER`, most urgent first. */
const SEVERITY_ORDER = ["critical", "high", "unknown", "medium", "low", "info"];

const BASE_TIER: Record<string, PriorityTier> = {
  critical: "high",
  high: "medium",
  unknown: "medium",
};

/** Findings of these checks, and every SCA list row, name a vulnerability. */
function namesVulnerability(row: Row): boolean {
  return (
    row.check_type === undefined ||
    row.check_type === "sca" ||
    row.check_type === "container"
  );
}

export function demoPriority(row: Row): {
  tier: PriorityTier;
  reasons: PriorityReasonCode[];
} {
  const severity = String(row.severity);
  const vulnerability = namesVulnerability(row);
  const percentile =
    typeof row.epss_percentile === "number" ? row.epss_percentile : null;
  const kev = row.kev === true;
  const secret = row.secret === true || row.check_type === "secret_detection";
  const reachable = typeof row.reachable === "boolean" ? row.reachable : null;

  const reasons: PriorityReasonCode[] = [];
  if (kev) reasons.push("kev");
  if (secret) reasons.push("secret");
  if (percentile !== null && percentile >= EPSS_THRESHOLD) reasons.push("epss_high");
  if (reachable === true) reasons.push("reachable");
  reasons.push("exposure_unknown", "environment_unknown");
  if (reachable === false) reasons.push("unreachable");
  if (severity === "unknown") reasons.push("severity_unknown");
  if (vulnerability) {
    if (typeof row.kev !== "boolean") reasons.push("kev_unknown");
    if (percentile === null) reasons.push("epss_unknown");
    if (reachable === null) reasons.push("reachability_unknown");
    reasons.push("fix_unknown");
  }

  const lowest = PRIORITY_TIERS.length - 1;
  let position = PRIORITY_TIERS.indexOf(BASE_TIER[severity] ?? "low");
  // One step up for the context group (always, both unknown) and one for
  // exploitability evidence; a proof of unreachability takes one away.
  position -= 1;
  if (reasons.includes("epss_high") || reasons.includes("reachable")) position -= 1;
  if (reasons.includes("unreachable")) position += 1;
  position = Math.min(Math.max(position, 0), lowest);
  if (kev) position = 0;
  else if (secret) position = Math.min(position, PRIORITY_TIERS.indexOf("high"));
  return { tier: PRIORITY_TIERS[position], reasons };
}

/** `row` with the priority fields filled where the capture has none. */
export function withPriority(row: Row): Row {
  if (row.priority_tier) return row;
  const { tier, reasons } = demoPriority(row);
  return {
    ...row,
    priority_tier: tier,
    priority_reasons: reasons,
    priority_model: "p1",
    priority_computed_at:
      row.last_seen_at ?? row.updated_at ?? row.discovered_at ?? null,
  };
}

/** `_epss_group`: at or above the threshold, no record, below it. */
function epssGroup(row: Row): number {
  if (typeof row.epss_percentile !== "number") return 1;
  return row.epss_percentile >= EPSS_THRESHOLD ? 0 : 2;
}

/**
 * The server's `sort=priority` order, the fields of `priority_key` and its
 * tie-breaks: tier, KEV, severity, EPSS group, EPSS score (highest first),
 * then oldest and id. The raise groups act through the tier.
 */
export function priorityKeys(): SortKey[] {
  return [
    {
      value: (r) => PRIORITY_TIERS.indexOf(r.priority_tier as PriorityTier),
      compare: byNumber,
      desc: false,
    },
    { value: (r) => (r.kev === true ? 0 : 1), compare: byNumber, desc: false },
    {
      value: (r) => SEVERITY_ORDER.indexOf(String(r.severity)),
      compare: byNumber,
      desc: false,
    },
    { value: epssGroup, compare: byNumber, desc: false },
    {
      value: (r) => (typeof r.epss_score === "number" ? r.epss_score : 0),
      compare: byNumber,
      desc: true,
    },
    { value: (r) => r.first_seen_at, compare: byInstant, desc: false },
    { value: (r) => r.id, compare: byText, desc: false },
  ];
}

const FINDINGS_PATH = /^\/v1\/projects\/[^/]+\/findings(\/[^/]+)?$/;
const VULNERABILITIES_PATH = /^\/v1\/projects\/[^/]+\/vulnerabilities$/;

/**
 * A findings list sorted or filtered by priority. The capture runs with the
 * switch off, so no such answer is ever stored: asking for the file would
 * only put a 404 in the browser console before the list engine answers.
 */
export function asksPriority(pathAndQuery: string): boolean {
  const [path, query = ""] = pathAndQuery.split("?");
  if (!FINDINGS_PATH.test(path)) return false;
  const params = new URLSearchParams(query);
  return (
    params.get("sort") === "priority" ||
    params.has("priority_tier") ||
    params.has("priority_reason")
  );
}

/**
 * The stored body for `path` with the demo's priority values: the feature
 * switch on `/v1/about`, and the fields on findings and vulnerability rows.
 */
export function decorateWithPriority(path: string, body: unknown): unknown {
  if (typeof body !== "object" || body === null) return body;
  const record = body as Row;
  if (path === "/v1/about") {
    return {
      ...record,
      features: { ...(record.features as Row | undefined), finding_priority: true },
    };
  }
  const findings = FINDINGS_PATH.exec(path);
  if (!findings && !VULNERABILITIES_PATH.test(path)) return body;
  if (Array.isArray(record.items)) {
    return { ...record, items: (record.items as Row[]).map(withPriority) };
  }
  // One finding's detail.
  return findings?.[1] && typeof record.severity === "string"
    ? withPriority(record)
    : body;
}
