// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What the slot for the observation counts of unit 4-15 holds: how many
 * verdicts of a gate would have been blocked while it only observed or warned.
 * No endpoint serves them yet, so it renders nothing; wire the counts here
 * (beside the enforcement value of one gate and one scope).
 */
export function ObservationCountSlot(_props: {
  checkType: string;
  /** Null for the organization scope. */
  groupId: string | null;
}): null {
  return null;
}
