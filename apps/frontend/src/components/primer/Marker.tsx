// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { cn } from "@/lib/utils";

/**
 * A small shape that says what a colour says, so no meaning rides on hue
 * alone (design-system "Severity shapes"). The shape carries the order in
 * greyscale and in print; the word next to it carries the meaning.
 *
 * Drawn at 10 px in `currentColor`; `color` takes a token reference
 * (`var(--risk-critical)`), never a literal, and defaults to the text colour.
 * The same shapes as the BomLens scanner, except Info: BomLens has no Info
 * grade, so the portal gives it the open ring.
 */
export type MarkerShape =
  | "diamond"
  | "triangle"
  | "circle"
  | "square"
  | "ring"
  | "dash"
  | "hexagon"
  | "plus";

export type SeverityKey =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "none"
  | "unknown";

/** Most to least urgent: diamond, triangle, circle, square, ring, dash. */
export const SEVERITY_SHAPE: Readonly<Record<SeverityKey, MarkerShape>> = {
  critical: "diamond",
  high: "triangle",
  medium: "circle",
  low: "square",
  info: "ring",
  none: "dash",
  unknown: "dash",
};

export type LicenseClassKey = "forbidden" | "conditional" | "allowed" | "unknown";

/**
 * Licence class shapes, a set apart from the severity shapes so a licence
 * never reads as a finding. They follow the BomLens tiers the classes stand
 * for: forbidden is the strong-copyleft plus, conditional the weak-copyleft
 * hexagon, allowed the permissive ring, unknown the uncategorised dash.
 */
export const LICENSE_CLASS_SHAPE: Readonly<Record<LicenseClassKey, MarkerShape>> = {
  forbidden: "plus",
  conditional: "hexagon",
  allowed: "ring",
  unknown: "dash",
};

interface Props {
  shape: MarkerShape;
  /** A CSS colour from a token, e.g. `var(--risk-high)`. */
  color?: string;
  className?: string;
}

export function Marker({ shape, color, className }: Props) {
  return (
    <svg
      viewBox="0 0 10 10"
      width="10"
      height="10"
      aria-hidden="true"
      focusable="false"
      data-marker={shape}
      fill="currentColor"
      stroke="currentColor"
      className={cn("inline-block shrink-0", className)}
      style={color ? { color } : undefined}
    >
      {shape === "diamond" && <polygon points="5,0.5 9.5,5 5,9.5 0.5,5" stroke="none" />}
      {shape === "triangle" && <polygon points="5,0.8 9.7,9.2 0.3,9.2" stroke="none" />}
      {shape === "circle" && <circle cx="5" cy="5" r="4.2" stroke="none" />}
      {shape === "square" && <rect x="1" y="1" width="8" height="8" stroke="none" />}
      {shape === "dash" && <rect x="0.5" y="4" width="9" height="2" rx="0.5" stroke="none" />}
      {shape === "ring" && <circle cx="5" cy="5" r="3.6" fill="none" strokeWidth="1.6" />}
      {shape === "hexagon" && (
        <polygon points="5,0.4 9.2,2.7 9.2,7.3 5,9.6 0.8,7.3 0.8,2.7" stroke="none" />
      )}
      {shape === "plus" && <path d="M4 0.5h2v3.5h3.5v2H6v3.5H4V6H0.5V4H4z" stroke="none" />}
    </svg>
  );
}
