// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Refusals of the service writes in the reader's language. The tokens come
 * from the problem type (apps/backend/services/service_catalog.py), never from
 * the English `detail`.
 */
import type { TFunction } from "i18next";

import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";

const CONFLICTS: Record<string, string> = {
  "service-name-taken": "name_taken",
  "service-project-already-linked": "already_linked",
  "service-project-archived": "project_archived",
  "service-owner-move-leaves-link": "move_leaves_link",
};

export type ServiceCall = "create" | "update" | "link" | "unlink";

/** ``reason`` tokens of a write the organization asks approval for (D3-9). */
const APPROVAL_REASONS: Record<string, string> = {
  attribute_change_alone: "attribute_change_alone",
  already_open: "request_already_open",
  change_requests_disabled: "change_requests_disabled",
  service_tier_lowered: "service_tier_lowered",
};

export function serviceErrorToken(error: unknown, call: ServiceCall): string | null {
  if (!(error instanceof ProblemError)) return null;
  const slug = String(error.problem?.type ?? "").split("/").pop() ?? "";
  if (CONFLICTS[slug]) return CONFLICTS[slug];
  const reason = String(error.problem?.reason ?? "");
  if (call !== "create" && APPROVAL_REASONS[reason]) return APPROVAL_REASONS[reason];
  if (error.status === 403 && !error.problem?.demo_read_only) return "forbidden";
  if (error.status === 404) {
    if (call === "create") return "group_not_found";
    if (call === "link") return "project_not_found";
    return "not_found";
  }
  return null;
}

export function serviceErrorMessage(
  error: unknown,
  t: TFunction,
  call: ServiceCall,
): string {
  const token = serviceErrorToken(error, call);
  if (token !== null) return t(`services:errors.${token}`);
  return problemMessage(error, t, { action: `services:errors.failed.${call}` });
}
