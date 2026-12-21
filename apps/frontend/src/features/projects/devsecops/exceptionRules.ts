// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The rules of a finding exception the screen checks before it asks
 * (apps/backend/services/finding_exception_rules.py and
 * apps/backend/schemas/finding_exception.py, unit 2a-11). The server applies
 * them again; this only spares a round trip and says why in the reader's
 * language. `tests/unit/contracts/securityFindingVocabulary.test.ts` holds
 * the values to the backend's.
 */

/** `ExceptionScope`. */
export const EXCEPTION_SCOPES = [
  "finding",
  "project_rule",
  "path_pattern",
  "group_rule",
] as const;
export type ExceptionScope = (typeof EXCEPTION_SCOPES)[number];

/** Scopes asked for on a project. */
export const PROJECT_EXCEPTION_SCOPES = [
  "finding",
  "project_rule",
  "path_pattern",
] as const;
export type ProjectExceptionScope = (typeof PROJECT_EXCEPTION_SCOPES)[number];

/** Scopes wider than one finding: a Group Admin asks for these (D2-5). */
export const EXCEPTION_WIDE_SCOPES = [
  "project_rule",
  "path_pattern",
  "group_rule",
] as const;

/** `ExceptionStatus`. */
export const EXCEPTION_STATUSES = [
  "requested",
  "approved",
  "rejected",
  "expired",
  "revoked",
] as const;
export type ExceptionStatus = (typeof EXCEPTION_STATUSES)[number];

/** `ExceptionDecisionKind`. */
export const EXCEPTION_DECISION_KINDS = [
  "accept",
  "compensating_control",
] as const;
export type ExceptionDecisionKind = (typeof EXCEPTION_DECISION_KINDS)[number];

export const JUSTIFICATION_MIN = 10;
export const JUSTIFICATION_MAX = 4000;
export const REVOKE_REASON_MAX = 2000;
export const PATH_PATTERN_MAX = 1024;
export const RULE_ID_MAX = 255;
/** Most wildcard characters one path pattern may hold. */
export const WILDCARD_MAX = 16;

/** Why a path pattern is refused (`reason` of the 422 the server answers). */
export const PATH_PATTERN_REASONS = [
  "path_pattern_empty",
  "path_pattern_too_long",
  "path_pattern_invalid",
  "path_pattern_too_wide",
  "path_pattern_too_complex",
] as const;
export type PathPatternReason = (typeof PATH_PATTERN_REASONS)[number];

const WILDCARDS = new Set(["*", "?"]);

/**
 * Why the server would refuse this path pattern, or null. Mirrors
 * `normalize_path_pattern`: surrounding white space is dropped, the first
 * path segment is a name without wildcards, and at most 16 wildcards.
 */
export function pathPatternProblem(raw: string): PathPatternReason | null {
  const pattern = raw.trim();
  if (pattern.length === 0) return "path_pattern_empty";
  if (pattern.length > PATH_PATTERN_MAX) return "path_pattern_too_long";
  for (const ch of pattern) {
    const code = ch.charCodeAt(0);
    if (code < 0x20 || code === 0x7f) return "path_pattern_invalid";
  }
  const first = pattern.split("/", 1)[0];
  if (first.length === 0 || [...first].some((ch) => WILDCARDS.has(ch))) {
    return "path_pattern_too_wide";
  }
  const wildcards = [...pattern].filter((ch) => WILDCARDS.has(ch)).length;
  if (wildcards > WILDCARD_MAX) return "path_pattern_too_complex";
  return null;
}

const REGEX_SPECIAL = new Set([..."\\.^$+(){}[]|"]);

/**
 * The regular expression body of a glob, as `glob_to_regex` builds it: `*`
 * and `?` stay in one directory, `**` crosses directories, and `**` followed
 * by a slash also matches no directory at all.
 */
export function globToRegex(pattern: string): string {
  const out: string[] = [];
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        if (pattern[i + 2] === "/") {
          out.push("(?:.*/)?");
          i += 3;
          continue;
        }
        out.push(".*");
        i += 2;
        continue;
      }
      out.push("[^/]*");
    } else if (ch === "?") {
      out.push("[^/]");
    } else if (REGEX_SPECIAL.has(ch)) {
      out.push(`\\${ch}`);
    } else {
      out.push(ch);
    }
    i += 1;
  }
  return out.join("");
}

/** Whether a pattern covers a location; a finding without one never matches. */
export function pathMatches(pattern: string, location: string | null): boolean {
  if (location === null) return false;
  // `s`: PostgreSQL's `~` lets `.` match a newline, so the server does too.
  return new RegExp(`^(?:${globToRegex(pattern.trim())})$`, "s").test(location);
}

/** Today in UTC as `YYYY-MM-DD`: expiry dates are UTC days. */
export function utcToday(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

/**
 * `day` is a real calendar day written as `YYYY-MM-DD`. A date that only has
 * the form (2027-02-31, 2026-13-01) reads back as another day, so the check
 * is a round trip.
 */
export function isCalendarDay(day: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  const date = new Date(`${day}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

/** `YYYY-MM-DD` `days` after `day`. */
export function addDays(day: string, days: number): string {
  const date = new Date(`${day}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

/** Expiry offered first: 90 days, under the default cap of 180. */
export const DEFAULT_EXPIRY_DAYS = 90;

/**
 * Whether an exception applies today: approved and its last day not past.
 * The read paths of the API answer the same way before the daily sweep
 * marks it expired.
 */
export function inForce(
  exception: { status: ExceptionStatus; expires_on: string },
  today: string = utcToday(),
): boolean {
  return exception.status === "approved" && exception.expires_on >= today;
}

/** The directory of a location, as a pattern that covers everything below it. */
export function suggestedPattern(location: string | null): string {
  if (!location) return "";
  const cut = location.lastIndexOf("/");
  return cut > 0 ? `${location.slice(0, cut)}/**` : location;
}
