// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

export interface GateReleasedCountProps {
  /** Absent while the portal does not apply exceptions to the gate. */
  count: number | undefined;
  testId: string;
}

/**
 * How many critical findings an approved exception took out of the gate
 * verdict beside it. Nothing for none, so a pass that needed an exception is
 * told apart from one that did not.
 */
export function GateReleasedCount({ count, testId }: GateReleasedCountProps) {
  const { t } = useTranslation("project_detail");
  if (!count) return null;
  return (
    <span className="text-xs text-muted-foreground" data-testid={testId} data-count={count}>
      {t("gate_released", { count })}
    </span>
  );
}
