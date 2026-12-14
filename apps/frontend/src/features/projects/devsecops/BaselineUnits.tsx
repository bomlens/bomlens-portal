// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useState } from "react";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";

import type { BaselineUnit } from "./api";
import { scanTargetLabel } from "./holdsApi";
import { RetireTargetForm } from "./RetireTargetForm";
import type { CheckType } from "./vocabulary";

/**
 * The scan targets of a check and their current baseline run, in the
 * expanded row of the status view. A Group Admin retires a target here even
 * when it has no findings and no holds to start from (unit 2a-14c); that
 * needs the verdict unit, which exists once the findings workflow judged a
 * run of the target.
 */
export function BaselineUnits({
  projectId,
  checkType,
  units,
  total,
  canRetire,
}: {
  projectId: string;
  checkType: CheckType;
  units: BaselineUnit[];
  /** Every target with a baseline run; the list is capped. */
  total: number;
  /** Group Admin, findings on, outside the read-only demo. */
  canRetire: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const [retiring, setRetiring] = useState<string | null>(null);
  if (units.length === 0) return null;
  const root = t("findings.drawer.root_target");
  // A target is retired through its verdict unit, and only once.
  const retirable = (unit: BaselineUnit) =>
    canRetire && unit.unit_id !== null && unit.unit_retired_at === null;
  return (
    <div data-testid={`devsecops-baseline-units-${checkType}`}>
      <h4 className="text-xs font-semibold">
        {t("detail.targets", { shown: units.length, total })}
      </h4>
      <ul className="mt-1 space-y-1">
        {units.map((unit) => {
          const label = scanTargetLabel(unit.tool_family, unit.scan_target, root);
          const key = unit.unit_id ?? `${unit.tool_family}/${unit.scan_target}`;
          return (
            <li
              key={key}
              className="space-y-2 text-xs"
              data-testid="devsecops-baseline-unit"
              data-unit-id={unit.unit_id ?? ""}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono">{label}</span>
                {unit.ref ? <span className="font-mono">{unit.ref}</span> : null}
                <RelativeTime value={unit.received_at} className="text-muted-foreground" />
                {unit.unit_retired_at ? (
                  <span className="text-muted-foreground">
                    {t("findings.drawer.retired")}
                  </span>
                ) : null}
                {retirable(unit) &&
                (retiring === null || retiring !== unit.unit_id) ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => setRetiring(unit.unit_id)}
                    aria-label={t("findings.retire.open_for", { target: label })}
                    data-testid="devsecops-unit-retire"
                  >
                    {t("findings.retire.open")}
                  </Button>
                ) : null}
              </div>
              {retiring !== null && retiring === unit.unit_id ? (
                <RetireTargetForm
                  projectId={projectId}
                  checkType={checkType}
                  unitId={retiring}
                  targetLabel={label}
                  onCancel={() => setRetiring(null)}
                />
              ) : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
