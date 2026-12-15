// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { cva } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { useTranslation } from "react-i18next";

import { LICENSE_CLASS_SHAPE, Marker, type LicenseClassKey } from "@/components/primer/Marker";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A licence class (forbidden, conditional, allowed, unknown) as an outlined
 * label with its own shape and its name. The counterpart of the BomLens
 * LicenseTierLabel.
 *
 * The colours are the status tokens, not the risk tokens: a forbidden licence
 * fails the build gate, so it is the danger status, but it is not a
 * Critical finding and must not read as one. Allowed and unknown need no
 * attention and are neutral; the shape and the word tell them apart.
 *
 * `plain` is for a table column: no outline, the word in muted text and the
 * colour on the shape only. Forbidden keeps its word in body text, as it
 * fails the build gate.
 */
export const licenseClassLabelVariants = cva(
  "inline-flex items-center gap-1 whitespace-nowrap rounded-full border bg-transparent px-2 text-xs leading-5",
  {
    variants: {
      licenseClass: {
        forbidden: "border-status-danger-border text-status-danger-foreground",
        conditional: "border-status-warning-border text-status-warning-foreground",
        allowed: "border-border text-foreground",
        unknown: "border-border text-muted-foreground",
      },
      plain: { true: "border-transparent px-0", false: "" },
    },
    compoundVariants: [
      {
        plain: true,
        licenseClass: ["conditional", "allowed", "unknown"],
        className: "text-muted-foreground",
      },
      { plain: true, licenseClass: "forbidden", className: "text-foreground" },
    ],
    defaultVariants: { plain: false },
  },
);

export const LICENSE_CLASS_MARKER_COLOR: Readonly<Record<LicenseClassKey, string>> = {
  forbidden: "var(--status-danger)",
  conditional: "var(--status-warning-foreground)",
  allowed: "hsl(var(--muted-foreground))",
  unknown: "hsl(var(--muted-foreground))",
};

/** The translated name of a class, from the `common` namespace. */
export function useLicenseClassWord(): (licenseClass: LicenseClassKey) => string {
  const { t } = useTranslation("common");
  return (licenseClass) => {
    switch (licenseClass) {
      case "forbidden":
        return t("license_class.forbidden");
      case "conditional":
        return t("license_class.conditional");
      case "allowed":
        return t("license_class.allowed");
      default:
        return t("license_class.unknown");
    }
  };
}

export interface LicenseClassLabelProps extends HTMLAttributes<HTMLSpanElement> {
  licenseClass: LicenseClassKey;
  count?: number;
  /** No outline, muted word, colour on the shape only (table columns). */
  plain?: boolean;
  "data-testid"?: string;
}

export function LicenseClassLabel({
  licenseClass,
  count,
  plain = false,
  className,
  ...rest
}: LicenseClassLabelProps) {
  const { i18n } = useTranslation("common");
  const word = useLicenseClassWord();
  return (
    <span
      data-license-class={licenseClass}
      className={cn(licenseClassLabelVariants({ licenseClass, plain }), className)}
      {...rest}
    >
      <Marker
        shape={LICENSE_CLASS_SHAPE[licenseClass]}
        color={LICENSE_CLASS_MARKER_COLOR[licenseClass]}
      />
      <span>{word(licenseClass)}</span>
      {count !== undefined ? (
        <span className="tabular-nums">{formatNumber(count, resolveLocale(i18n))}</span>
      ) : null}
    </span>
  );
}
