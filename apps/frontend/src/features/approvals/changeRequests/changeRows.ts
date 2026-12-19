// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What a change request would change, as field rows with a value before and
 * after. Pure: the payload of each kind is read here and nowhere else (the
 * payloads are built by the stage 4 appliers in `apps/backend/services`).
 */
import type { TFunction } from "i18next";

import type { ChangeRequest } from "@/lib/changeRequestsApi";

export interface DiffRow {
  field: string;
  label: string;
  before: string;
  after: string;
}

type Json = Record<string, unknown>;

function record(value: unknown): Json {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Json)
    : {};
}

/** The words of one stored value of `field`. */
function words(field: string, value: unknown, t: TFunction): string {
  if (value === null || value === undefined) return t("approvals:changes.value.inherit");
  if (typeof value === "boolean") {
    return value ? t("approvals:changes.value.yes") : t("approvals:changes.value.no");
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return t("approvals:changes.value.none");
    return value.map((item) => words(field, item, t)).join(", ");
  }
  const text = String(value);
  switch (field) {
    case "enforcement_mode":
      return t(`policies:checks.enforcement.${text}`, { defaultValue: text });
    case "block_severity":
      return t(`common:risk.${text}`, { defaultValue: text });
    case "missing_run_mode":
      return t(`policies:checks.missing.${text}`, { defaultValue: text });
    case "policy_change_approval":
      return t(`approvals:changes.value.approval.${text}`, { defaultValue: text });
    case "approval_required_statuses":
      return t(`approvals:transitions.status.${text}`, { defaultValue: text });
    case "exposure":
      return t(`services:exposure.${text}`, { defaultValue: text });
    case "environment":
      return t(`services:environment.${text}`, { defaultValue: text });
    case "service_context": {
      const [exposure, environment] = text.split("/");
      return `${t(`services:exposure.${exposure}`, { defaultValue: exposure })} / ${t(
        `services:environment.${environment}`,
        { defaultValue: environment },
      )}`;
    }
    default:
      return text;
  }
}

function row(
  field: string,
  before: unknown,
  after: unknown,
  t: TFunction,
): DiffRow {
  return {
    field,
    label: t(`approvals:changes.field.${field}`, { defaultValue: field }),
    before: words(field, before, t),
    after: words(field, after, t),
  };
}

/** Fields of `previous` and `values`; a missing side means "inherit". */
function fieldRows(payload: Json, fields: readonly string[], t: TFunction): DiffRow[] {
  const previous = record(payload.previous);
  const next = record(payload.values);
  return fields
    .filter((field) => (previous[field] ?? null) !== null || (next[field] ?? null) !== null)
    .map((field) => row(field, previous[field] ?? null, next[field] ?? null, t));
}

export function changeRows(request: ChangeRequest, t: TFunction): DiffRow[] {
  const payload = request.payload;
  switch (request.target_kind) {
    case "check_policy":
      return fieldRows(
        payload,
        ["enforcement_mode", "block_severity", "missing_run_mode"],
        t,
      );
    case "gate_policy":
      return fieldRows(
        payload,
        [
          "epss_threshold",
          "reachable_critical_only",
          "malicious_blocks",
          "approval_required_statuses",
        ],
        t,
      );
    case "org_setting": {
      const changes = record(payload.changes);
      const previous = record(payload.previous);
      return Object.keys(changes).map((field) =>
        row(field, previous[field] ?? null, changes[field], t),
      );
    }
    case "not_applicable": {
      const previous = record(payload.previous);
      return [
        row("not_applicable", previous.not_applicable ?? false, payload.not_applicable, t),
        row("reason", previous.reason ?? "", payload.reason ?? "", t),
      ];
    }
    case "baseline_key": {
      const revoke = payload.operation === "revoke";
      return [
        row(
          "api_key_id",
          payload.previous_api_key_id ?? "",
          revoke ? "" : (payload.api_key_id ?? ""),
          t,
        ),
      ].map((entry) => ({
        ...entry,
        before: entry.before || t("approvals:changes.value.none"),
        after: entry.after || t("approvals:changes.value.none"),
      }));
    }
    case "service_attribute": {
      const changes = record(payload.changes);
      const previous = record(payload.previous);
      return Object.keys(changes).map((field) =>
        row(field, previous[field] ?? null, changes[field], t),
      );
    }
    case "service_link":
      return [
        {
          field: "service_context",
          label: t("approvals:changes.field.service_context"),
          before: words("service_context", payload.previous, t),
          after: words("service_context", payload.next, t),
        },
      ];
    default:
      return [];
  }
}
