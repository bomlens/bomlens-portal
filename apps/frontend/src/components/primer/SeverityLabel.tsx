// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { cva } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { useTranslation } from "react-i18next";

import { Marker, SEVERITY_SHAPE, type SeverityKey } from "@/components/primer/Marker";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A severity grade as an outlined label: shape, word and, when given, the
 * count ("▲ High 12"). The BomLens SeverityLabel, drawn with portal tokens.
 *
 * The outline and the word take the grade's colour; the fill stays the
 * surface, so a column of labels does not paint the table (design-system
 * principle 7). The word uses the `-foreground` shade, which clears 4.5:1 in
 * both themes; the shape uses the severity hue itself, as an icon does.
 *
 * `quiet` is for dense lists: a neutral outline with the grade's word colour,
 * except Critical, which keeps its outline so it still stands out.
 *
 * `plain` is for a table column of grades: no outline, the word in muted
 * text and the colour on the shape only, so the column does not paint the
 * table. Critical keeps its word in body text so it still reads first.
 */
export const severityLabelVariants = cva(
  "inline-flex items-center gap-1 whitespace-nowrap rounded-full border bg-transparent px-2 text-xs leading-5",
  {
    variants: {
      severity: {
        critical: "border-risk-critical text-risk-critical-foreground",
        high: "border-risk-high text-risk-high-foreground",
        medium: "border-risk-medium text-risk-medium-foreground",
        low: "border-risk-low text-risk-low-foreground",
        info: "border-border text-risk-info-foreground",
        none: "border-border text-risk-info-foreground",
        unknown: "border-border text-risk-info-foreground",
      },
      quiet: { true: "", false: "" },
      plain: { true: "border-transparent px-0", false: "" },
    },
    compoundVariants: [
      { quiet: true, severity: ["high", "medium", "low"], className: "border-border" },
      {
        plain: true,
        severity: ["high", "medium", "low", "info", "none", "unknown"],
        className: "text-muted-foreground",
      },
      { plain: true, severity: "critical", className: "text-foreground" },
    ],
    defaultVariants: { quiet: false, plain: false },
  },
);

/** The colour each grade's shape is drawn in. */
export const SEVERITY_MARKER_COLOR: Readonly<Record<SeverityKey, string>> = {
  critical: "var(--risk-critical)",
  high: "var(--risk-high)",
  medium: "var(--risk-medium)",
  low: "var(--risk-low)",
  info: "var(--risk-info)",
  none: "var(--risk-info)",
  unknown: "var(--risk-info)",
};

/** The translated word for a grade, from the `common` namespace. */
export function useSeverityWord(): (severity: SeverityKey) => string {
  const { t } = useTranslation("common");
  return (severity) => {
    switch (severity) {
      case "critical":
        return t("risk.critical");
      case "high":
        return t("risk.high");
      case "medium":
        return t("risk.medium");
      case "low":
        return t("risk.low");
      case "info":
        return t("risk.info");
      case "none":
        return t("risk.none");
      default:
        return t("risk.unknown");
    }
  };
}

export interface SeverityLabelProps extends HTMLAttributes<HTMLSpanElement> {
  severity: SeverityKey;
  /** Appended as its own tabular number node ("High 12"). */
  count?: number;
  quiet?: boolean;
  /** No outline, muted word, colour on the shape only (table columns). */
  plain?: boolean;
  "data-testid"?: string;
}

export function SeverityLabel({
  severity,
  count,
  quiet = false,
  plain = false,
  className,
  ...rest
}: SeverityLabelProps) {
  const { i18n } = useTranslation("common");
  const word = useSeverityWord();
  return (
    <span
      data-severity={severity}
      className={cn(severityLabelVariants({ severity, quiet, plain }), className)}
      {...rest}
    >
      <Marker shape={SEVERITY_SHAPE[severity]} color={SEVERITY_MARKER_COLOR[severity]} />
      <span>{word(severity)}</span>
      {count !== undefined ? (
        <span className="tabular-nums" data-severity-count="">
          {formatNumber(count, resolveLocale(i18n))}
        </span>
      ) : null}
    </span>
  );
}
