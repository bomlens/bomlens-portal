/**
 * The service screens' value lists and reason labels against the backend
 * sources they copy.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { SEVERITY_ORDER } from "@/features/services/priority";
import {
  DATA_CLASSIFICATIONS,
  ENVIRONMENTS,
  EXPOSURES,
  PRIORITY_TIERS,
} from "@/features/services/vocabulary";
import en from "@/locales/en/services.json";
import ko from "@/locales/ko/services.json";

const SOURCE = readFileSync(
  resolve(__dirname, "../../../../backend/models/security_finding_vocab.py"),
  "utf8",
).replace(/#.*$/gm, "");

/** The body of `NAME ... = (...)`, up to the closing paren in column one. */
function block(name: string): string {
  const match = new RegExp(`^${name}\\b[^=]*=\\s*\\(([\\s\\S]*?)\\)(?=\\n)`, "m").exec(SOURCE);
  if (!match) throw new Error(`${name} not found`);
  return match[1];
}

const values = (name: string) =>
  [...block(name).matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);

/**
 * The first string of each row of `PRIORITY_RULES_P2`, the table that holds
 * every reason code (`PRIORITY_REASON_CODES` derives from it). Read from
 * model p1's table this missed `deployed_production` (unit 3-14 review).
 */
const reasonCodes = () =>
  [...block("PRIORITY_RULES_P2").matchAll(/^\s*\("([a-z_]+)",/gm)].map((m) => m[1]);

describe("service vocabularies", () => {
  it.each([
    ["SERVICE_EXPOSURE_VALUES", EXPOSURES],
    ["SERVICE_ENVIRONMENT_VALUES", ENVIRONMENTS],
    ["SERVICE_DATA_CLASSIFICATION_VALUES", DATA_CLASSIFICATIONS],
    ["PRIORITY_TIER_VALUES", PRIORITY_TIERS],
    ["PRIORITY_SEVERITY_ORDER", SEVERITY_ORDER],
  ])("matches %s", (name, ours) => {
    expect([...ours]).toEqual(values(name));
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("labels every priority reason in %s", (_locale, resource) => {
    expect(reasonCodes().length).toBeGreaterThan(0);
    expect(Object.keys(resource.reason).sort()).toEqual(reasonCodes().sort());
  });
});
