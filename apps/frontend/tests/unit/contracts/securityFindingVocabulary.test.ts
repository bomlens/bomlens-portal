/**
 * The findings view's vocabulary against the backend's
 * (`apps/backend/schemas/security_finding_read.py`,
 * `apps/backend/models/security_finding_vocab.py`,
 * `apps/backend/services/security_finding_transition.py`) and against both
 * locales (hardening rule 2).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  FINDING_ERROR_TOKENS,
  RETRY_AFTER_TOKENS,
} from "@/features/projects/devsecops/findingErrors";
import {
  allowedTargets,
  bulkTargets,
  DUE_SOURCES,
  FINDING_SEVERITIES,
  FINDING_SORTS,
  FINDING_SORT_VALUES,
  FINGERPRINT_BASES,
  GATE_FORBIDDEN_TARGETS,
  HOLD_REASONS,
  OBSERVED_BY_VALUES,
  RESOLUTION_CONTEXTS,
  STATUS_FILTER_VALUES,
  STATUS_REQUIRES_JUSTIFICATION,
  TARGET_STATES,
  transitionNeeds,
} from "@/features/projects/devsecops/findingsVocabulary";
import { EXCEPTION_ERROR_TOKENS } from "@/features/projects/devsecops/exceptionErrors";
import {
  EXCEPTION_DECISION_KINDS,
  EXCEPTION_SCOPES,
  EXCEPTION_STATUSES,
  EXCEPTION_WIDE_SCOPES,
  JUSTIFICATION_MAX,
  JUSTIFICATION_MIN,
  PATH_PATTERN_MAX,
  PATH_PATTERN_REASONS,
  PROJECT_EXCEPTION_SCOPES,
  REVOKE_REASON_MAX,
  RULE_ID_MAX,
  WILDCARD_MAX,
} from "@/features/projects/devsecops/exceptionRules";
import { HOLD_ERROR_TOKENS } from "@/features/projects/devsecops/holdErrors";
import {
  HOLD_BATCH_MAX,
  HOLD_OUTCOME_ERRORS,
  HOLD_REASON_MAX,
  HOLD_REASON_MIN,
  HOLD_STATUSES,
  RETIRE_REASON_MAX,
} from "@/features/projects/devsecops/holdsApi";
import { CHECK_TYPES } from "@/features/projects/devsecops/vocabulary";
import { APPROVAL_FAILURE_REASONS } from "@/lib/transitionApprovalsApi";
import en from "@/locales/en/devsecops.json";
import ko from "@/locales/ko/devsecops.json";

const backendRoot = resolve(__dirname, "../../../../backend");
const read = (path: string) => readFileSync(resolve(backendRoot, path), "utf-8");
const SCHEMA = read("schemas/security_finding_read.py");
const VOCAB = read("models/security_finding_vocab.py");
const SERVICE = read("services/vulnerability_service.py");
const TRANSITION = read("services/security_finding_transition.py");
const HOLD_SCHEMA = read("schemas/security_finding_hold.py");
const HOLD_SERVICE = read("services/security_finding_hold_service.py");
const EXC_SCHEMA = read("schemas/finding_exception.py");
const EXC_RULES = read("services/finding_exception_rules.py");
const EXC_SERVICE = read("services/finding_exception_service.py");
const EXC_ERRORS = read("services/finding_exception_errors.py");

const sorted = (values: Iterable<string>) => [...values].sort();
const literals = (body: string) =>
  [...body.replace(/#.*$/gm, "").matchAll(/"([a-z_]+)"/g)].map((m) => m[1]).sort();

/** The values of a `Name = Literal[...]` alias. */
function literal(name: string): string[] {
  const match = new RegExp(`^${name} = Literal\\[([\\s\\S]*?)\\]`, "m").exec(SCHEMA);
  expect(match, `${name} not found`).not.toBeNull();
  return literals(match![1]);
}

/** The values of a tuple or frozenset assignment. */
function tuple(source: string, name: string): string[] {
  const match = new RegExp(
    `^${name}\\b[^=]*=\\s*(?:frozenset\\(\\s*)?[({]([\\s\\S]*?)[)}]`,
    "m",
  ).exec(source);
  expect(match, `${name} not found`).not.toBeNull();
  return literals(match![1]);
}

describe("security finding vocabulary", () => {
  it("mirrors the query parameter literals", () => {
    expect(sorted(FINDING_SEVERITIES)).toEqual(literal("Severity"));
    expect(sorted(FINGERPRINT_BASES)).toEqual(literal("FingerprintBasis"));
    expect(sorted(HOLD_REASONS)).toEqual(literal("HoldReason"));
    expect(sorted(FINDING_SORT_VALUES)).toEqual(literal("FindingSort"));
    expect(sorted(STATUS_FILTER_VALUES)).toEqual(literal("FindingStatusFilter"));
    expect(sorted(OBSERVED_BY_VALUES)).toEqual(literal("ObservedBy"));
    expect(sorted(DUE_SOURCES)).toEqual(literal("DueSource"));
  });

  it("mirrors the stored vocabularies", () => {
    expect(sorted(RESOLUTION_CONTEXTS)).toEqual(tuple(VOCAB, "RESOLUTION_CONTEXT_VALUES"));
    expect(sorted(TARGET_STATES)).toEqual(tuple(VOCAB, "TARGET_STATE_VALUES"));
    expect(sorted(OBSERVED_BY_VALUES)).toEqual(tuple(VOCAB, "OBSERVED_BY_VALUES"));
    expect(sorted(HOLD_REASONS)).toEqual(tuple(VOCAB, "HOLD_REASON_VALUES"));
    expect(sorted(STATUS_REQUIRES_JUSTIFICATION)).toEqual(
      tuple(SERVICE, "STATUS_REQUIRES_JUSTIFICATION"),
    );
  });

  it("bans the target the backend bans, on every check", () => {
    const match = /GATE_FORBIDDEN_TARGETS[^=]*=\s*\{([\s\S]*?)\n\}/.exec(TRANSITION);
    expect(match).not.toBeNull();
    const banned = /frozenset\(\{([^}]*)\}\)/.exec(match![1]);
    expect(banned).not.toBeNull();
    expect(match![1]).toContain("for check_type in CHECK_TYPE_VALUES");
    for (const check of CHECK_TYPES) {
      expect(sorted(GATE_FORBIDDEN_TARGETS[check])).toEqual(literals(banned![1]));
    }
  });

  it("never offers a banned target, in the drawer or the bulk bar", () => {
    for (const check of CHECK_TYPES) {
      expect(allowedTargets(check, "analyzing")).not.toContain("suppressed");
      expect(allowedTargets(check, "new")).toEqual(["analyzing"]);
      expect(allowedTargets(check, "suppressed")).toEqual(["analyzing"]);
    }
    expect(bulkTargets()).not.toContain("suppressed");
    expect(bulkTargets()).not.toContain("new");
  });

  it("asks a secret's fixed for the revocation and a note, and nobody else's", () => {
    expect(transitionNeeds("fixed", true)).toEqual({ justification: true, revocation: true });
    expect(transitionNeeds("fixed", false)).toEqual({ justification: false, revocation: false });
    expect(transitionNeeds("false_positive", false)).toEqual({
      justification: true,
      revocation: false,
    });
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("%s names every value the view prints", (_locale, bundle) => {
    const f = bundle.findings;
    expect(sorted(Object.keys(f.hold_reason))).toEqual(sorted(HOLD_REASONS));
    expect(sorted(Object.keys(f.resolution))).toEqual(sorted(RESOLUTION_CONTEXTS));
    expect(sorted(Object.keys(f.unit_state))).toEqual(sorted(TARGET_STATES));
    expect(sorted(Object.keys(f.sort))).toEqual(sorted(FINDING_SORTS));
    expect(sorted(Object.keys(f.source))).toEqual(sorted(OBSERVED_BY_VALUES));
    expect(sorted(Object.keys(f.baseline_source))).toEqual(literal("BaselineSourceValue"));
    expect(sorted(Object.keys(f.errors))).toEqual(
      sorted([
        ...FINDING_ERROR_TOKENS,
        // The retry-after copy carries the seconds as `count`, so each has a
        // plural form beside it ("1 second" / "30 seconds").
        ...RETRY_AFTER_TOKENS.flatMap((t) => [`${t}_after`, `${t}_after_other`]),
      ]),
    );
    for (const token of RETRY_AFTER_TOKENS) {
      expect(f.errors[`${token}_after`]).toContain("{{count}}");
      expect(f.errors[`${token}_after_other`]).toContain("{{count}}");
    }
  });

  it("keeps the EN and KO findings keys identical", () => {
    const keys = (value: unknown, prefix = ""): string[] =>
      typeof value === "object" && value !== null
        ? Object.entries(value).flatMap(([k, v]) => keys(v, `${prefix}${k}.`))
        : [prefix];
    expect(sorted(keys(ko.findings))).toEqual(sorted(keys(en.findings)));
  });

  it("mirrors the hold vocabulary and limits (unit 2a-14b)", () => {
    const status = /^HoldStatus = Literal\[([^\]]*)\]/m.exec(HOLD_SCHEMA);
    expect(status).not.toBeNull();
    expect(sorted(HOLD_STATUSES)).toEqual(literals(status![1]));
    // The per-hold `error` values, as the schema documents them...
    const field = /error: str \| None = Field\(([\s\S]*?)\n {4}\)/.exec(HOLD_SCHEMA);
    expect(field).not.toBeNull();
    const documented = [...field![1].matchAll(/`([a-z_]+)`/g)].map((m) => m[1]);
    expect(sorted(HOLD_OUTCOME_ERRORS)).toEqual(sorted(documented));
    // ...and as the service answers them.
    const answered = [
      ...HOLD_SERVICE.matchAll(/_refused\(\s*hold_id,\s*\d+,\s*"([a-z_]+)"/g),
    ].map((m) => m[1]);
    // not_found, hold_closed, secondary_source, approval_required and
    // findings_have_open_requests; the 403s come from a variable.
    expect(sorted(new Set(answered))).toHaveLength(5);
    for (const token of answered) expect(HOLD_OUTCOME_ERRORS).toContain(token);
    for (const [name, value] of [
      ["HOLD_BATCH_MAX", HOLD_BATCH_MAX],
      ["REASON_MIN", HOLD_REASON_MIN],
      ["REASON_MAX", HOLD_REASON_MAX],
      ["RETIRE_REASON_MAX", RETIRE_REASON_MAX],
    ] as const) {
      expect(HOLD_SCHEMA).toMatch(new RegExp(`^${name} = ${value}$`, "m"));
    }
  });

  it("reads only approval tokens the approval endpoint sends", () => {
    for (const reason of ["not_team_admin", "approval_not_required", "already_open", "subject_state"]) {
      expect(APPROVAL_FAILURE_REASONS).toContain(reason);
    }
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("%s names every hold status, outcome and refusal", (_locale, bundle) => {
    const h = bundle.findings.holds;
    expect(sorted(Object.keys(h.status))).toEqual(sorted(HOLD_STATUSES));
    expect(sorted(Object.keys(h.errors))).toEqual(sorted(HOLD_ERROR_TOKENS));
    expect(sorted(Object.keys(h.outcome))).toEqual(
      sorted([
        ...HOLD_OUTCOME_ERRORS,
        "other",
        "released",
        "still_reported",
        "skipped",
        "dismissed",
      ]),
    );
  });

  it("mirrors the exception vocabulary and limits (unit 2a-14c)", () => {
    const lit = (name: string) => {
      const match = new RegExp(`^${name} = Literal\\[([^\\]]*)\\]`, "m").exec(EXC_SCHEMA);
      expect(match, `${name} not found`).not.toBeNull();
      return literals(match![1]);
    };
    expect(sorted(EXCEPTION_SCOPES)).toEqual(lit("ExceptionScope"));
    expect(sorted(PROJECT_EXCEPTION_SCOPES)).toEqual(lit("ProjectExceptionScope"));
    expect(sorted(EXCEPTION_STATUSES)).toEqual(lit("ExceptionStatus"));
    expect(sorted(EXCEPTION_DECISION_KINDS)).toEqual(lit("ExceptionDecisionKind"));
    expect(sorted(EXCEPTION_SCOPES)).toEqual(tuple(VOCAB, "EXCEPTION_SCOPE_VALUES"));
    expect(sorted(EXCEPTION_WIDE_SCOPES)).toEqual(tuple(VOCAB, "EXCEPTION_WIDE_SCOPES"));
    for (const [name, value] of [
      ["JUSTIFICATION_MIN", JUSTIFICATION_MIN],
      ["JUSTIFICATION_MAX", JUSTIFICATION_MAX],
      ["REVOKE_REASON_MAX", REVOKE_REASON_MAX],
    ] as const) {
      expect(EXC_SCHEMA).toMatch(new RegExp(`^${name} = ${value}$`, "m"));
    }
    expect(EXC_SCHEMA).toMatch(new RegExp(`rule_id: str[^\\n]*\\n?[^)]*max_length=${RULE_ID_MAX}`));
    expect(EXC_RULES).toMatch(new RegExp(`^PATH_PATTERN_MAX = ${PATH_PATTERN_MAX}$`, "m"));
    expect(EXC_RULES).toMatch(new RegExp(`^WILDCARD_MAX = ${WILDCARD_MAX}$`, "m"));
  });

  it("names every reason the exception routes answer (unit 2a-14c)", () => {
    const pattern = [...EXC_RULES.matchAll(/reason="(path_pattern_[a-z_]+)"/g)].map((m) => m[1]);
    expect(sorted(PATH_PATTERN_REASONS)).toEqual(sorted(new Set(pattern)));
    const answered = new Set([
      ...[...EXC_SERVICE.matchAll(/reason="([a-z_]+)"/g)].map((m) => m[1]),
      ...[...EXC_RULES.matchAll(/reason="([a-z_]+)"/g)].map((m) => m[1]),
      ...[...EXC_ERRORS.matchAll(/"reason": "([a-z_]+)"/g)].map((m) => m[1]),
    ]);
    // A dozen or more: a regex that stopped matching would leave this empty
    // and the loop below would pass on nothing.
    expect(answered.size).toBeGreaterThanOrEqual(14);
    // `forbidden` is the revocation rule's token on the screen.
    const screen = new Set<string>([...EXCEPTION_ERROR_TOKENS, "forbidden"]);
    for (const reason of answered) expect(screen, reason).toContain(reason);
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("%s names every exception scope, status, decision and refusal", (_locale, bundle) => {
    const x = bundle.findings.exceptions;
    expect(sorted(Object.keys(x.scope))).toEqual(sorted(EXCEPTION_SCOPES));
    expect(sorted(Object.keys(x.status))).toEqual(sorted(EXCEPTION_STATUSES));
    expect(sorted(Object.keys(x.decision))).toEqual(sorted(EXCEPTION_DECISION_KINDS));
    expect(sorted(Object.keys(x.errors))).toEqual(sorted(EXCEPTION_ERROR_TOKENS));
    expect(sorted(Object.keys(x.path_errors))).toEqual(sorted(PATH_PATTERN_REASONS));
  });
});
