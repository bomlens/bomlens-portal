// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { SeverityLabel } from "@/components/primer/SeverityLabel";
import type { ComponentSeverity } from "@/features/projects/api/projectDetailApi";

/**
 * SeverityBadge, the severity label every screen has used since Phase 3.
 *
 * Since DA-1 it draws the shared `SeverityLabel` (shape, word, outline) and
 * keeps only its own test id, so the harness selectors
 * (`severity-badge-<grade>`) and the call sites stay as they were.
 *
 * The `unknown` bucket is exclusive to the Vulnerabilities surface: a CVE can
 * arrive without a grade. Components collapse this to `info`, but the triage
 * UI cares about the difference, so the input is wider than
 * `ComponentSeverity`.
 */
export type SeverityVariant = ComponentSeverity | "unknown";

export interface SeverityBadgeProps {
  severity: SeverityVariant;
  /** Table column form: no outline, colour on the shape only. */
  plain?: boolean;
  className?: string;
}

export function SeverityBadge({ severity, plain, className }: SeverityBadgeProps) {
  return (
    <SeverityLabel
      severity={severity}
      plain={plain}
      className={className}
      data-testid={`severity-badge-${severity}`}
    />
  );
}
