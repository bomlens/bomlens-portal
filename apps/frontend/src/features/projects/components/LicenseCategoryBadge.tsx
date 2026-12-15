// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { LicenseClassLabel } from "@/components/primer/LicenseClassLabel";
import type { LicenseCategoryName } from "@/features/projects/api/projectDetailApi";

/**
 * LicenseCategoryBadge, the licence class label of the project screens.
 *
 * Since DA-1 it draws the shared `LicenseClassLabel` (class shape, name,
 * outline) and keeps its own test id and `data-license-category`, which the
 * harness and the tests select on.
 */
export interface LicenseCategoryBadgeProps {
  category: LicenseCategoryName;
  /** Table column form: no outline, colour on the shape only. */
  plain?: boolean;
  className?: string;
}

export function LicenseCategoryBadge({
  category,
  plain,
  className,
}: LicenseCategoryBadgeProps) {
  return (
    <LicenseClassLabel
      licenseClass={category}
      plain={plain}
      className={className}
      data-testid={`license-category-badge-${category}`}
      data-license-category={category}
    />
  );
}
