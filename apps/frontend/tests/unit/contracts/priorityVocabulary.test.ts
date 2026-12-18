/**
 * The priority vocabulary of the screens against the backend's
 * (`apps/backend/models/security_finding_vocab.py`) and against both locales
 * (hardening rule 2).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  ENVIRONMENTS,
  EXPOSURES,
  PRIORITY_REASON_CODES,
  PRIORITY_TIERS,
} from "@/features/priority/priorityVocabulary";
import en from "@/locales/en/priority.json";
import ko from "@/locales/ko/priority.json";

const VOCAB = readFileSync(
  resolve(__dirname, "../../../../backend/models/security_finding_vocab.py"),
  "utf-8",
);

const literals = (body: string) =>
  [...body.replace(/#.*$/gm, "").matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);

function tuple(name: string): string[] {
  const match = new RegExp(`^${name}\\b[^=]*=\\s*\\(([^)]*)\\)`, "m").exec(VOCAB);
  expect(match, `${name} not found`).not.toBeNull();
  return literals(match![1]);
}

/** The codes of the rule table, in its order. */
function ruleCodes(): string[] {
  const match = /^PRIORITY_RULES[^=]*=\s*\(\n([\s\S]*?)\n\)/m.exec(VOCAB);
  expect(match, "PRIORITY_RULES not found").not.toBeNull();
  return [...match![1].matchAll(/^\s*\("([a-z_]+)",/gm)].map((m) => m[1]);
}

describe("priority vocabulary", () => {
  it("lists the backend's tiers and reason codes, in its order", () => {
    expect([...PRIORITY_TIERS]).toEqual(tuple("PRIORITY_TIER_VALUES"));
    const codes = ruleCodes();
    expect(codes.length).toBeGreaterThanOrEqual(15);
    expect([...PRIORITY_REASON_CODES]).toEqual(codes);
  });

  it("lists the backend's service exposure and environment values", () => {
    expect([...EXPOSURES]).toEqual(tuple("SERVICE_EXPOSURE_VALUES"));
    expect([...ENVIRONMENTS]).toEqual(tuple("SERVICE_ENVIRONMENT_VALUES"));
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("%s names and explains every code and tier", (_locale, bundle) => {
    const sorted = (values: Iterable<string>) => [...values].sort();
    expect(sorted(Object.keys(bundle.tier))).toEqual(sorted(PRIORITY_TIERS));
    expect(sorted(Object.keys(bundle.reason))).toEqual(sorted(PRIORITY_REASON_CODES));
    expect(sorted(Object.keys(bundle.exposure))).toEqual(sorted(EXPOSURES));
    expect(sorted(Object.keys(bundle.environment))).toEqual(sorted(ENVIRONMENTS));
    for (const [code, text] of Object.entries(bundle.reason)) {
      expect(text.label, code).toBeTruthy();
      expect(text.text, code).toBeTruthy();
    }
  });
});
