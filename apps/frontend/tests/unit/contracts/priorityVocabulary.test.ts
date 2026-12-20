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
import { PRIORITY_SORT_STATUSES } from "@/features/projects/devsecops/findingsVocabulary";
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

/** The codes of model p2's rule table (every code), in its order. */
function ruleCodes(): string[] {
  const match = /^PRIORITY_RULES_P2[^=]*=\s*\(\n([\s\S]*?)\n\)/m.exec(VOCAB);
  expect(match, "PRIORITY_RULES_P2 not found").not.toBeNull();
  return [...match![1].matchAll(/^\s*\("([a-z_]+)",/gm)].map((m) => m[1]);
}

const INDEX_MODEL = readFileSync(
  resolve(__dirname, "../../../../backend/models/security_check.py"),
  "utf-8",
);

/** `code` to raise group, or null for a rule that raises nothing. */
function raiseGroups(): Map<string, string | null> {
  const match = /^PRIORITY_RULES_P2[^=]*=\s*\(\n([\s\S]*?)\n\)/m.exec(VOCAB);
  expect(match, "PRIORITY_RULES_P2 not found").not.toBeNull();
  return new Map(
    [...match![1].matchAll(/^\s*\("([a-z_]+)",\s*"([a-z]+)",\s*(?:"([a-z_]+)"|None)\)/gm)].map(
      (m) => [m[1], m[2] === "raise" ? m[3] : null],
    ),
  );
}

/** The sentence every text of a raise group ends with. */
const GROUP_SENTENCE = {
  en: {
    exploitability: "Exploitability evidence: these reasons together raise the tier one step at most.",
    context: "Service context: these reasons together raise the tier one step at most.",
    deployment: "Deployment: raises the tier one step.",
  },
  ko: {
    exploitability: "악용 가능성 근거입니다. 이 근거가 여러 개여도 모두 합쳐 한 단계만 올립니다.",
    context: "서비스 환경 근거입니다. 이 근거가 여러 개여도 모두 합쳐 한 단계만 올립니다.",
    deployment: "배포 근거입니다. 등급을 한 단계 올립니다.",
  },
} as const;

describe("priority vocabulary", () => {
  it("applies the backend's open statuses when sorting, which the index covers", () => {
    expect([...PRIORITY_SORT_STATUSES]).toEqual(tuple("AUTO_RESOLVABLE_STATUSES"));
    const at = INDEX_MODEL.indexOf('"ix_security_findings_open_priority"');
    expect(at).toBeGreaterThan(-1);
    expect(INDEX_MODEL.slice(at, at + 500)).toContain("_in('status', AUTO_RESOLVABLE_STATUSES)");
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ] as const)("%s says a raise group raises one step together, and only there", (locale, bundle) => {
    const groups = raiseGroups();
    expect(groups.size).toBe(PRIORITY_REASON_CODES.length);
    for (const code of PRIORITY_REASON_CODES) {
      const group = groups.get(code) as keyof (typeof GROUP_SENTENCE)["en"] | null;
      const text = bundle.reason[code].text;
      for (const [name, sentence] of Object.entries(GROUP_SENTENCE[locale])) {
        expect(text.includes(sentence), `${code} ${name}`).toBe(group === name);
      }
    }
  });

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
