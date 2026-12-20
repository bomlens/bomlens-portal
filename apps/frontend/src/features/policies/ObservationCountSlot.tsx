// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Beside the enforcement value of a gate that observes or warns: how many
 * commits it would have stopped had it blocked (unit 4-15). Rendered only
 * while the deployment serves the counts (`features.gate_checks`). The rows of
 * one scope share one request.
 */
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import { Skeleton } from "@/components/primer/Skeleton";
import { useAbout } from "@/features/about/api/useAbout";
import { getGateObservations } from "@/lib/gateObservationsApi";

interface Props {
  checkType: string;
  /** What applies here; a gate that already blocks has nothing to preview. */
  enforcementMode: string;
  /** Null for the organization scope. */
  groupId: string | null;
  organizationId: string;
}

export function ObservationCountSlot(props: Props) {
  const about = useAbout();
  if (about.data?.features?.gate_checks !== true) return null;
  if (props.enforcementMode === "block") return null;
  return <Counts {...props} />;
}

function Counts({ checkType, groupId, organizationId }: Props) {
  const { t } = useTranslation("policies");
  const counts = useQuery({
    queryKey: ["gate-observations", groupId ?? organizationId],
    retry: false,
    queryFn: () =>
      getGateObservations(
        groupId !== null ? { group_id: groupId } : { organization_id: organizationId },
      ),
  });

  if (counts.isPending) {
    return <Skeleton className="mt-1 h-4 w-32" data-testid="check-policy-observation-loading" />;
  }
  const found = counts.data?.totals.find((item) => item.check_type === checkType);
  return (
    <span
      className="block text-xs text-muted-foreground"
      data-testid="check-policy-observation"
      data-observed={found?.observed_commits}
      data-blocked={found?.would_block_commits}
    >
      {!counts.data || !found
        ? t("checks.observation.unavailable")
        : found.observed_commits === 0
          ? t("checks.observation.none", { days: counts.data.window_days })
          : t("checks.observation.would_block", {
              blocked: found.would_block_commits,
              observed: found.observed_commits,
              days: counts.data.window_days,
            })}
    </span>
  );
}
