// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useEffect, useState } from "react";

import { useAbout } from "@/features/about/api/useAbout";
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";

/**
 * PRIORITY_STORAGE_ENABLED, as `/v1/about` reports it
 * (`features.finding_priority`). False while that is
 * loading or unreadable, so nothing priority related shows on a guess.
 */
export function usePriorityEnabled(): boolean {
  return useDeploymentFeatures().finding_priority === true;
}

/** How long a screen waits for `/v1/about` before it draws with the switch off. */
export const PRIORITY_ANSWER_WAIT_MS = 2500;

/**
 * Whether the switch is settled for this screen: `/v1/about` answered, failed,
 * or `PRIORITY_ANSWER_WAIT_MS` went by. A screen that lays out columns or
 * controls by the switch waits for this before it draws them, so nothing is
 * drawn for "off" and then redrawn for "on".
 *
 * Once settled it stays settled for the life of the component, even if the
 * query becomes pending again (another `useAbout()` user mounting after a
 * failure refetches). After the wait, a late success still changes the
 * columns, because `usePriorityEnabled` reads the data as it arrives.
 */
export function usePriorityAnswered(): boolean {
  const { isPending } = useAbout();
  const [settled, setSettled] = useState(false);
  useEffect(() => {
    if (settled) return;
    if (!isPending) {
      setSettled(true);
      return;
    }
    const timer = window.setTimeout(
      () => setSettled(true),
      PRIORITY_ANSWER_WAIT_MS,
    );
    return () => window.clearTimeout(timer);
  }, [isPending, settled]);
  return settled || !isPending;
}

/**
 * `/v1/about` answered and the switch is off. Not true while the answer is
 * missing (loading, failed, or past the wait): "unknown" is not "off", so a
 * choice made then must not drop what the answer may still turn on.
 */
export function usePriorityAnsweredOff(): boolean {
  const { isSuccess } = useAbout();
  const enabled = usePriorityEnabled();
  return isSuccess && !enabled;
}
