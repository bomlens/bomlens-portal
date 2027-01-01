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
  /** The server judged this field weaker after the change. */
  loosened: boolean;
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
    case "block_priority":
      return t(`priority:tier.${text}`, { defaultValue: text });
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
    loosened: false,
  };
}

/** Fields of `previous` and `values`; a missing side means "inherit". A name
 * not in `fields` (a policy field newer than this page) comes last. */
function fieldRows(payload: Json, fields: readonly string[], t: TFunction): DiffRow[] {
  const previous = record(payload.previous);
  const next = record(payload.values);
  return [...new Set([...fields, ...Object.keys(previous), ...Object.keys(next)])]
    .filter((field) => (previous[field] ?? null) !== null || (next[field] ?? null) !== null)
    .map((field) => row(field, previous[field] ?? null, next[field] ?? null, t));
}

interface Loosened {
  field: string;
  before: unknown;
  after: unknown;
}

/** Names the server gives a loosened field where the rows use another. */
const ROW_FIELD: Record<string, string> = {
  baseline_key: "api_key_id",
  service_contexts: "service_context",
};

/** `payload.loosened`: every field the server judged weaker, whatever the
 * kind of request. One entry per field and group; the first of a field is
 * enough to name it. */
function loosenedEntries(payload: Json): Loosened[] {
  const listed = Array.isArray(payload.loosened) ? payload.loosened : [];
  const byField = new Map<string, Loosened>();
  for (const item of listed.map(record)) {
    if (typeof item.field !== "string") continue;
    const field = ROW_FIELD[item.field] ?? item.field;
    if (byField.has(field)) continue;
    byField.set(field, { field, before: item.before, after: item.after });
  }
  return [...byField.values()];
}

/** A project exempt from the check a request makes block, with nobody having
 * approved the exemption. */
export interface ExemptProject {
  id: string;
  /** The change reaches it when it is restored. */
  archived: boolean;
}

/** The projects a check policy request is a loosening for because of their
 * own exemption: the entries of `payload.loosened` that name a project. */
export function exemptProjects(request: ChangeRequest): ExemptProject[] {
  if (request.target_kind !== "check_policy") return [];
  const listed = Array.isArray(request.payload.loosened) ? request.payload.loosened : [];
  return listed
    .map(record)
    .filter((item) => typeof item.project_id === "string")
    .map((item) => ({
      id: String(item.project_id),
      archived: item.project_archived === true,
    }));
}

/**
 * The rows of a request. A field the server judged loosened is marked, and
 * one the kind's own rows do not have gets a row of its own (with its raw
 * name when this build has no words for it), so an approver never approves a
 * loosening the page does not show.
 */
export function changeRows(request: ChangeRequest, t: TFunction): DiffRow[] {
  const known = knownRows(request, t);
  const loosened = loosenedEntries(request.payload);
  const names = new Set(loosened.map((entry) => entry.field));
  const shown = new Set(known.map((entry) => entry.field));
  return [
    ...known.map((entry) => ({ ...entry, loosened: names.has(entry.field) })),
    ...loosened
      .filter((entry) => !shown.has(entry.field))
      .map((entry) => ({
        ...row(entry.field, entry.before, entry.after, t),
        loosened: true,
      })),
  ];
}

/** Decisions about a source match; else such a request releases its evidence. */
export function isBundleRequest(request: ChangeRequest): boolean {
  return request.target_kind === "source_match" && request.payload.action === "apply_bundle";
}

/** The kind as a reader knows it (`approvals:changes.kind`). */
export function kindKey(request: ChangeRequest): string {
  return isBundleRequest(request) ? "source_match_decisions" : request.target_kind;
}

function knownRows(request: ChangeRequest, t: TFunction): DiffRow[] {
  const payload = request.payload;
  switch (request.target_kind) {
    case "check_policy":
      return fieldRows(
        payload,
        ["enforcement_mode", "block_severity", "block_priority", "missing_run_mode"],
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
          loosened: false,
        },
      ];
    case "source_match": {
      // `SourceMatchRequest` shows these, which change no single value.
      if (isBundleRequest(request)) return [];
      const named = Array.isArray(payload.components) ? payload.components.map(record) : [];
      const why = (item: Json) => blockingReasons(item, t);
      const list = (items: Json[], total: unknown, word: (item: Json) => string) => {
        const lines = items.map(word);
        const more = Number(total ?? items.length) - items.length;
        if (more > 0) lines.push(t("approvals:changes.drawer.exempt_more", { count: more }));
        return lines.join("; ");
      };
      // What the release would let through comes first, with the reason.
      const blocking = named.filter((item) => why(item).length > 0);
      const count = Number(payload.blocking_count ?? blocking.length);
      return [
        {
          field: "source_match_blocking",
          label: t("approvals:changes.field.source_match_blocking"),
          before:
            count === 0
              ? t("approvals:changes.value.nothing_blocks")
              : `${t("approvals:changes.value.libraries", { count })}: ${list(
                  blocking,
                  count,
                  (item) => `${title(item)} (${why(item).join(", ")})`,
                )}`,
          after: t("approvals:changes.value.nothing_blocks"),
          loosened: false,
        },
        {
          field: "source_match_components",
          label: t("approvals:changes.field.source_match_components"),
          before: list(named, payload.component_count, (item) => {
            const licenses = Array.isArray(item.licenses) ? item.licenses.join(", ") : "";
            return licenses ? `${title(item)} (${licenses})` : title(item);
          }),
          after: t("approvals:changes.value.none"),
          loosened: false,
        },
      ];
    }
    default:
      return [];
  }
}

function title(item: Json): string {
  return [item.name, item.version].filter(Boolean).join(" ");
}

/** Why the build gate blocks a library of an earlier source match. */
function blockingReasons(item: Json, t: TFunction): string[] {
  const licenses = Array.isArray(item.forbidden_licenses) ? item.forbidden_licenses : [];
  const cves = Array.isArray(item.critical_cves) ? item.critical_cves : [];
  const more = Number(item.critical_cve_count ?? cves.length) - cves.length;
  return [
    ...(item.malicious === true ? [t("approvals:changes.value.malicious")] : []),
    ...(licenses.length > 0
      ? [t("approvals:changes.value.forbidden", { names: licenses.join(", ") })]
      : []),
    ...(cves.length > 0
      ? [
          t("approvals:changes.value.critical", {
            names: [
              ...cves,
              ...(more > 0 ? [t("approvals:changes.drawer.exempt_more", { count: more })] : []),
            ].join(", "),
          }),
        ]
      : []),
  ];
}
