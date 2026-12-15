// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  CheckCircleIcon,
  IssueOpenedIcon,
  OrganizationIcon,
  XCircleIcon,
  type Icon,
} from "@primer/octicons-react";

import type { EvidenceState } from "./vocabulary";

/**
 * Evidence states are records, not verdicts, so no label says "met" or
 * "compliant". `none` and `out_of_scope` share a tone and differ by shape.
 * The state label and the overview's per-state count rows use the same icon.
 */
export const EVIDENCE_ICON: Record<EvidenceState, Icon> = {
  recorded: CheckCircleIcon,
  partial: IssueOpenedIcon,
  none: XCircleIcon,
  out_of_scope: OrganizationIcon,
};
