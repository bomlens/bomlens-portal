// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Design rules for type, accent and shape (design-system "Composition
 * principles" 6, 7 and 10), checked line by line.
 *
 * The scope starts at BomLens's token-lint (scripts/token-lint-rules.mjs in
 * the BomLens frontend), so the two products are held to the same rules.
 * Each rule carries its origin: `bomlens` is the same rule as BomLens,
 * `portal` is added here. BomLens rules the portal does not take yet:
 *
 *   - legacy Tailwind font size names (text-xs, text-sm ...): the portal has
 *     no role size tokens to rename them to yet;
 *   - hex, rgb() and palette classes: token-lint.mjs already checks those
 *     with its own baseline;
 *   - role shades as text: the portal has no role tokens.
 *
 * token-lint.mjs applies these rules to src/** as a second ratchet with its
 * own baseline (design-lint-baseline.json): a new violation fails, existing
 * ones are budgeted per file and rule and can only go down.
 *
 * Lines are matched after comments are blanked. A real false positive is
 * marked with a `design-lint-ignore` comment on the same line.
 */

/** Files that may use a brand utility, and why. BomLens allows the primary
 *  button only; the portal adds the other uses of principle 6. */
export const BRAND_ALLOWED_FILES = [
  /(?:^|\/)components\/primer\/Button\.tsx$/, // primary button (bomlens)
  /(?:^|\/)components\/primer\/tabs\.tsx$/, // active tab underline (portal)
  /(?:^|\/)components\/primer\/Checkbox\.tsx$/, // checked control (portal)
  /(?:^|\/)components\/primer\/switch\.tsx$/, // checked control (portal)
  /(?:^|\/)components\/Brand(?:Mark|Wordmark|Lockup)\.tsx$/, // logo (bomlens)
];

/** Files exempt from the weight rule: the logo lockup sets its own type. */
export const WEIGHT_EXEMPT_FILES = [/(?:^|\/)components\/Brand(?:Mark|Wordmark|Lockup)\.tsx$/];

/** A brand utility class (bg-brand/10, text-brand, hover:border-brand-subtle) or the CSS variable. */
export const BRAND_TOKEN =
  /--brand\b|(?:^|[^\w-])(?:[\w-]+:)*(?:bg|text|border|ring|ring-offset|outline|decoration|divide|placeholder|caret|accent|fill|stroke|shadow|from|via|to)-brand(?:-(?:subtle|on-ink))?(?:\/\d+)?(?![\w-])/;

/** A link is the one place text-brand is allowed outside the files above (portal). */
const LINK_TEXT = /(?:^|[^\w-])text-brand(?![\w-])/;
const LINK_MARK = /\bunderline\b|<a\b|<Link\b/;

/** font-medium, font-bold, font-[500]: any weight class other than 400 (normal) and 600 (semibold). */
const WEIGHT_CLASS =
  /(?:^|[^\w-])(?:[\w-]+:)*font-(?:thin|extralight|light|medium|bold|extrabold|black|\[(?!\s*(?:400|600)\s*\])[^\]]*\])(?![\w-])/;
/** fontWeight: 500, fontWeight: "bold", font-weight: 700. 400, 600, normal, a var() or an identifier pass. */
const WEIGHT_STYLE =
  /\b(?:fontWeight|font-weight)\s*:\s*["'`]?\s*(?!(?:400|600|normal|inherit|var\()\b)(?:\d|bold|bolder|lighter)/;

export const RULES = [
  {
    name: "arbitrary font size",
    origin: "bomlens",
    re: /(?:^|[^\w-])(?:[\w-]+:)*text-\[\s*[\d.]+(?:px|rem|em|pt)\s*\]/,
  },
  {
    name: "font weight other than 400 and 600",
    origin: "portal",
    test: (line, file) => !WEIGHT_EXEMPT_FILES.some((re) => re.test(file)) && (WEIGHT_CLASS.test(line) || WEIGHT_STYLE.test(line)),
  },
  {
    name: "brand accent outside primary button, link, focus, logo, tab and checked control",
    origin: "bomlens",
    test: (line, file) => {
      if (!BRAND_TOKEN.test(line)) return false;
      if (BRAND_ALLOWED_FILES.some((re) => re.test(file))) return false;
      // A link written with text-brand and nothing else from the family.
      const rest = line.replace(/(?:^|[^\w-])(?:[\w-]+:)*text-brand(?![\w-])/g, " ");
      return !(LINK_TEXT.test(line) && LINK_MARK.test(line) && !BRAND_TOKEN.test(rest));
    },
  },
  {
    name: "risk token as text colour (use the -foreground shade)",
    origin: "bomlens",
    test: (line) => /\btext-risk-(?:critical|high|medium|low|info)(?![\w-])/.test(line) && !/aria-hidden/.test(line),
  },
  {
    name: "thick left accent border",
    origin: "bomlens",
    test: (line) => hasLeftBarClass(line) || hasLeftBarStyle(line) || hasPseudoBarClass(line),
  },
  {
    name: "surface filled with a risk or danger colour",
    origin: "bomlens",
    test: (line) => MEANING_TINT.test(line) && SURFACE_PADDING.test(line),
  },
  {
    name: "arbitrary shadow",
    origin: "bomlens",
    test: (line) => ARBITRARY_SHADOW_CLASS.test(line) || LITERAL_SHADOW_STYLE.test(line),
  },
  {
    name: "arbitrary corner radius",
    origin: "bomlens",
    test: (line) => ARBITRARY_RADIUS_CLASS.test(line) || LITERAL_RADIUS_STYLE.test(line),
  },
];

/**
 * Rule names a line breaks. `code` is the line with comments blanked; `raw`
 * is the original line, read only for the ignore marker.
 */
export function lintLine(code, file = "", raw = code) {
  if (/design-lint-ignore/.test(raw)) return [];
  return RULES.filter((r) => (r.re ? r.re.test(code) : r.test(code, file))).map((r) => r.name);
}

/** A CSS length in px (rem and em at 16px), or null when it is not a plain length. */
export function lengthPx(text) {
  const m = /^\s*(\d*\.?\d+)\s*(px|rem|em)?\s*$/.exec(text);
  if (!m) return null;
  const n = Number(m[1]);
  return m[2] === "rem" || m[2] === "em" ? n * 16 : n;
}

/** border-l-2, border-s-4, border-l-[3px]: a left or inline-start border of 2px or more. */
export function hasLeftBarClass(line) {
  for (const m of line.matchAll(/(?:^|[^\w-])(?:[\w-]+:)*border-[ls]-(\d+|\[[^\]]*\])/g)) {
    const v = m[1];
    const px = v.startsWith("[") ? lengthPx(v.slice(1, -1)) : Number(v);
    if (px !== null && px >= 2) return true;
  }
  return false;
}

/** Tailwind width steps a bar can be drawn with, in px (w-0.5 is 2px). */
const WIDTH_STEP_PX = { "0.5": 2, "1": 4, "1.5": 6, "2": 8 };

/**
 * before:w-[3px] before:bg-brand, after:w-1 after:bg-primary: a narrow
 * painted ::before or ::after, the other way to draw a left accent bar.
 * Both the width (2 to 8px) and a background on the same pseudo element
 * are needed; a 1px rule or an unpainted spacer passes.
 */
export function hasPseudoBarClass(line) {
  for (const pseudo of ["before", "after"]) {
    const variant = `(?:^|[^\\w-])(?:[\\w-]+:)*${pseudo}:(?:[\\w-]+:)*`;
    const painted = new RegExp(`${variant}bg-(?!transparent(?![\\w-])|none(?![\\w-]))[\\w-]`).test(line);
    if (!painted) continue;
    for (const m of line.matchAll(new RegExp(`${variant}w-(\\d+(?:\\.5)?|\\[[^\\]]*\\])(?![\\w.-])`, "g"))) {
      const v = m[1];
      const px = v.startsWith("[") ? lengthPx(v.slice(1, -1)) : (WIDTH_STEP_PX[v] ?? null);
      if (px !== null && px >= 2 && px <= 8) return true;
    }
  }
  return false;
}

/** borderLeft: "3px solid", borderLeftWidth: 2, border-left: 4px. */
export function hasLeftBarStyle(line) {
  const re = /\bborder(?:Left|InlineStart|-left|-inline-start)(?:Width|-width)?\s*:\s*["'`]?\s*([\d.]+(?:px|rem|em)?)(?![\w.])/g;
  for (const m of line.matchAll(re)) {
    const px = lengthPx(m[1]);
    if (px !== null && px >= 2) return true;
  }
  return false;
}

/**
 * A tint of a severity or of the danger colour as a background:
 * bg-risk-high/10, bg-destructive/5, bg-status-danger-subtle. Principle 7
 * keeps red and the severity colours off surfaces; the warning, info and
 * success tints stay allowed, as the shared Banner uses them.
 */
export const MEANING_TINT =
  /(?:^|[^\w-])(?:[\w-]+:)*bg-(?:(?:risk-(?:critical|high|medium|low|info)|destructive)\/\d+|status-danger-subtle)(?![\w-])/;
/**
 * Padding of a box rather than of a pill: p-2 or py-2 and up. A label or
 * badge (px-2 py-0.5) keeps its tint, since its outline and word carry the
 * meaning; a padded panel or notice does not.
 */
export const SURFACE_PADDING = /(?:^|[^\w-])(?:[\w-]+:)*py?-(?:[2-9](?:\.5)?|[1-9]\d)(?![\w.-])/;

/** shadow-[0_1px_2px_...]. shadow-[var(--...)] passes. */
export const ARBITRARY_SHADOW_CLASS = /(?:^|[^\w-])(?:[\w-]+:)*shadow-\[(?!\s*var\()/;
/** boxShadow: "0 1px 2px ...". none, var(), a template or an identifier pass. */
export const LITERAL_SHADOW_STYLE =
  /\b(?:boxShadow|box-shadow)\s*:\s*(?:["'`]\s*(?!none\b|var\(|inherit\b|initial\b|unset\b|["'`]|\$\{)\S|(?:\d|\.\d|inset\b))/;
/** rounded-[10px]. rounded-[var(--...)] passes. */
export const ARBITRARY_RADIUS_CLASS =
  /(?:^|[^\w-])(?:[\w-]+:)*rounded(?:-(?:[trblse]|tl|tr|bl|br|ss|se|es|ee))?-\[(?!\s*var\()/;
/** borderRadius: 8, border-radius: 6px. A single zero, a var() or an identifier passes. */
export const LITERAL_RADIUS_STYLE =
  /\b(?:border(?:[A-Z][a-z]+)*Radius|border(?:-[a-z]+)*-radius)\s*:\s*["'`]?\s*(?!0(?:px|rem|em|%)?\s*(?:["'`;,})]|$))(?:\d|\.\d)/;
