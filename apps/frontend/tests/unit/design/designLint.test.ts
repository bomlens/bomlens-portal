// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The design rules (scripts/design-lint-rules.mjs) and their ratchet in
 * scripts/token-lint.mjs. Each rule is driven with a line it must report and
 * a near miss it must not, so a rule that stops matching fails here instead
 * of letting the baseline report "OK" over growing debt.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { lintLine, RULES } from "../../../scripts/design-lint-rules.mjs";
import { designScan, diff, flattenDesignCounts } from "../../../scripts/token-lint.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.join(__dirname, "..", "..", "..");

const rule = (prefix: string) => {
  const found = RULES.find((r) => r.name.startsWith(prefix));
  if (!found) throw new Error(`no rule starting with "${prefix}"`);
  return found.name;
};

const SIZE = rule("arbitrary font size");
const WEIGHT = rule("font weight");
const BRAND = rule("brand accent");
const RISK_TEXT = rule("risk token as text");
const LEFT_BAR = rule("thick left accent border");
const FILLED = rule("surface filled");
const SHADOW = rule("arbitrary shadow");
const RADIUS = rule("arbitrary corner radius");

const FEATURE = "src/features/example/Example.tsx";
const lint = (line: string, file = FEATURE) => lintLine(line, file, line);

describe("design rules", () => {
  it("marks each rule's origin", () => {
    for (const r of RULES) expect(["bomlens", "portal"]).toContain(r.origin);
    expect(RULES.find((r) => r.name === WEIGHT)?.origin).toBe("portal");
  });

  it("reports an arbitrary font size, not a scale size", () => {
    expect(lint('<span className="text-[13px]">')).toEqual([SIZE]);
    expect(lint('<span className="md:text-[0.8rem]">')).toEqual([SIZE]);
    expect(lint('<span className="text-xs">')).toEqual([]);
  });

  it("reports weights other than 400 and 600, except in the logo lockup", () => {
    expect(lint('<span className="font-medium">')).toEqual([WEIGHT]);
    expect(lint('<span className="hover:font-bold">')).toEqual([WEIGHT]);
    expect(lint('<span className="font-[500]">')).toEqual([WEIGHT]);
    expect(lint("const style = { fontWeight: 700 };")).toEqual([WEIGHT]);
    expect(lint('<span className="font-semibold font-mono font-normal font-[600]">')).toEqual([]);
    expect(lint("const style = { fontWeight: 600 };")).toEqual([]);
    expect(lint('<span className="font-bold">', "src/components/BrandLockup.tsx")).toEqual([]);
  });

  it("reports the brand accent outside its allowed uses", () => {
    expect(lint('<span className="h-2 bg-brand/40" />')).toEqual([BRAND]);
    expect(lint('<Badge className="bg-brand-subtle text-brand">')).toEqual([BRAND]);
    expect(lint('<circle stroke="var(--brand)" />')).toEqual([BRAND]);
    // Allowed: the primary button, a link, the logo.
    expect(lint('"bg-brand text-white"', "src/components/primer/Button.tsx")).toEqual([]);
    expect(lint('<a className="text-brand hover:underline" href={url}>')).toEqual([]);
    expect(lint('<span className="text-brand-on-ink" />', "src/components/BrandMark.tsx")).toEqual([]);
    // A link that also fills with the accent is not just a link.
    expect(lint('<a className="bg-brand-subtle text-brand underline">')).toEqual([BRAND]);
  });

  it("reports a bare risk token as text unless the element is decorative", () => {
    expect(lint('<span className="text-risk-high">High</span>')).toEqual([RISK_TEXT]);
    expect(lint('<span className="text-risk-high-foreground">High</span>')).toEqual([]);
    expect(lint('<AlertIcon aria-hidden className="text-risk-high" />')).toEqual([]);
  });

  it("reports a thick left border, not a divider", () => {
    expect(lint('<div className="border-l-4 border-risk-critical">')).toEqual([LEFT_BAR]);
    expect(lint("const s = { borderLeft: '3px solid red' };")).toEqual([LEFT_BAR]);
    expect(lint('<div className="border-l">')).toEqual([]);
  });

  it("reports a bar drawn with a narrow painted ::before or ::after, not a rule or a spacer", () => {
    // The sidebar's old active row: the bar was a pseudo element, which the
    // border check above never saw.
    expect(lint('<a className="before:absolute before:left-0 before:h-5 before:w-[3px] before:bg-foreground">')).toEqual([LEFT_BAR]);
    expect(lint('<a className="after:w-1 after:bg-primary">')).toEqual([LEFT_BAR]);
    expect(lint('<a className="hover:before:w-0.5 before:bg-border">')).toEqual([LEFT_BAR]);
    // A 1 px rule, an unpainted spacer and a wide painted overlay pass.
    expect(lint('<a className="before:w-px before:bg-border">')).toEqual([]);
    expect(lint('<a className="before:w-[1px] before:bg-border">')).toEqual([]);
    expect(lint('<a className="before:w-[3px]">')).toEqual([]);
    expect(lint('<a className="before:w-[3px] before:bg-transparent">')).toEqual([]);
    expect(lint('<a className="before:w-full before:bg-muted">')).toEqual([]);
  });

  it("reports a padded box filled with a risk or danger tint, not a pill or a status tint", () => {
    expect(lint('<div className="rounded-md border bg-risk-high/10 px-3 py-2">')).toEqual([FILLED]);
    expect(lint('<div className="bg-destructive/5 p-6">')).toEqual([FILLED]);
    expect(lint('<div className="dark:bg-status-danger-subtle md:p-2.5">')).toEqual([FILLED]);
    // A label keeps its tint: its outline and word carry the meaning.
    expect(lint('<span className="bg-risk-critical/10 px-2 py-0.5">')).toEqual([]);
    // Warning, info and success tints are the shared Banner's own.
    expect(lint('<div className="bg-status-warning-subtle px-3 py-2">')).toEqual([]);
    // A solid severity colour is a mark (dot, bar segment), not a surface.
    expect(lint('<span className="h-2 bg-risk-critical p-2" />')).toEqual([]);
  });

  it("reports arbitrary shadows and radii, not the scale or a variable", () => {
    expect(lint('<div className="shadow-[0_1px_2px_rgba(0,0,0,0.1)]">')).toEqual([SHADOW]);
    expect(lint('<div className="rounded-[10px]">')).toEqual([RADIUS]);
    expect(lint('<div className="rounded-md shadow-md rounded-[var(--r)]">')).toEqual([]);
  });

  it("skips a line carrying the ignore marker", () => {
    const raw = '<span className="font-medium" /> {/* design-lint-ignore */}';
    expect(lintLine('<span className="font-medium" />', FEATURE, raw)).toEqual([]);
  });
});

describe("design ratchet", () => {
  let root: string;

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "design-lint-"));
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  const write = (rel: string, content: string) => {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  };

  it("counts per file and rule, ignoring comments and test files", () => {
    write("src/a.tsx", '// font-medium in a comment\n<span className="font-medium bg-brand" />\n');
    write("src/a.test.tsx", '<span className="font-bold" />\n');
    const { counts, findings } = designScan(path.join(root, "src"), root);
    expect(counts).toEqual({ "src/a.tsx": { [WEIGHT]: 1, [BRAND]: 1 } });
    expect(findings.map((f) => f.line)).toEqual([2, 2]);
  });

  it("fails on a new violation and on a lowered count that is not recorded", () => {
    const baseline = flattenDesignCounts({ "src/a.tsx": { [WEIGHT]: 1 } });
    expect(diff(flattenDesignCounts({ "src/a.tsx": { [WEIGHT]: 1 } }), baseline).ok).toBe(true);
    const added = diff(flattenDesignCounts({ "src/a.tsx": { [WEIGHT]: 1, [SIZE]: 1 } }), baseline);
    expect(added.added.map((a) => a.file)).toEqual([`src/a.tsx :: ${SIZE}`]);
    expect(diff(flattenDesignCounts({}), baseline).shrank).toHaveLength(1);
  });

  it("holds src to the recorded baseline", () => {
    const baseline = JSON.parse(
      fs.readFileSync(path.join(FRONTEND_ROOT, "scripts", "design-lint-baseline.json"), "utf8"),
    );
    const result = diff(flattenDesignCounts(designScan().counts), flattenDesignCounts(baseline));
    expect({ added: result.added, grew: result.grew, shrank: result.shrank }).toEqual({
      added: [],
      grew: [],
      shrank: [],
    });
  });
});
