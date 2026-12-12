/**
 * Finding status label contract.
 *
 * A vulnerability finding has one stored status vocabulary (the Postgres enum
 * `vuln_finding_status`, mirrored by `tests/contracts/vuln-finding-statuses.json`).
 * Screens differ only in the label they put on a status. Three namespaces
 * spelled those labels out and drifted apart: Korean called `fixed` 수정됨 in
 * the findings table and 해결됨 in the policy editor, called `suppressed`
 * 억제됨 in one and 예외 처리 in the other, and called `not_affected` 해당 없음,
 * the same words the DevSecOps screens use for a check that does not apply.
 *
 * Like the severity contract, this sweeps every namespace for an object that
 * labels finding statuses rather than listing the known copies, so a new
 * screen that spells the statuses out is held to the same wording on the day
 * it lands. The backend half is
 * `apps/backend/tests/unit/test_catalog_contracts.py::test_finding_statuses_match_the_shared_fixture`.
 */
import { describe, expect, it } from "vitest";

import i18n from "@/lib/i18n";
import { APPROVABLE_STATUSES } from "@/lib/gatePoliciesApi";
import { ALL_VULNERABILITY_STATUSES } from "@/features/projects/lib/vulnerabilityTransitions";

import findingStatusesFixture from "../../../../../tests/contracts/vuln-finding-statuses.json";

const STATUSES: readonly string[] = findingStatusesFixture.statuses;

/**
 * Objects that label statuses as nouns, keyed by `<namespace>.<path>`, with the
 * statuses each must label. The policy editor only offers the statuses an
 * organization may put behind a second person.
 */
const LABEL_MAPS: Record<string, readonly string[]> = {
  "project_detail.vulnerabilities.status": STATUSES,
  "approvals.transitions.status": STATUSES,
  "policies.gate.approval.status": APPROVABLE_STATUSES,
};

/**
 * Objects keyed by status that hold something other than the status name
 * (here, the button that moves a finding to it). Their key set is still held
 * to the enum, but their wording is not compared with the labels.
 */
const VERB_MAPS: Record<string, string> = {
  "project_detail.vulnerabilities.drawer.action":
    "Button text that moves a finding to the status ('Mark fixed').",
};

/** The Korean wording decided for each status (ASPM decision D2-2). */
const KO_LABELS: Record<string, string> = {
  new: "신규",
  analyzing: "분석 중",
  exploitable: "악용 가능",
  not_affected: "영향 없음",
  false_positive: "오탐",
  suppressed: "억제됨",
  fixed: "수정됨",
};

type Bundle = Record<string, unknown>;
type StatusMap = { id: string; labels: Record<string, string> };

/**
 * `not_affected` and `false_positive` appear in no other vocabulary, so an
 * object holding either as a string is a status map. `suppressed` alone is
 * not enough: the DevSecOps namespace uses it for a tool's own count.
 */
function findStatusMaps(node: unknown, path: string): StatusMap[] {
  if (!node || typeof node !== "object" || Array.isArray(node)) return [];
  const obj = node as Bundle;
  const found: StatusMap[] = [];
  if (
    typeof obj.not_affected === "string" ||
    typeof obj.false_positive === "string"
  ) {
    found.push({ id: path, labels: obj as Record<string, string> });
  }
  for (const [key, value] of Object.entries(obj)) {
    found.push(...findStatusMaps(value, `${path}.${key}`));
  }
  return found;
}

const LOCALES = ["en", "ko"] as const;
const NAMESPACES = (i18n.options.ns as string[]) ?? [];

function statusMapsFor(locale: string): StatusMap[] {
  return NAMESPACES.flatMap((ns) =>
    findStatusMaps(i18n.getResourceBundle(locale, ns) ?? {}, ns),
  );
}

function mapById(locale: string, id: string): Record<string, string> {
  const found = statusMapsFor(locale).find((map) => map.id === id);
  if (!found) throw new Error(`${locale}:${id} is missing`);
  return found.labels;
}

describe("finding status vocabulary", () => {
  it("the frontend mirror equals the shared fixture, in enum order", () => {
    expect([...ALL_VULNERABILITY_STATUSES]).toEqual(STATUSES);
  });

  it("every approvable status is a finding status", () => {
    for (const status of APPROVABLE_STATUSES) {
      expect(STATUSES, `${status} is not a finding status`).toContain(status);
    }
  });
});

describe("finding status labels", () => {
  it.each(LOCALES)("%s sweeps exactly the known status maps", (locale) => {
    // Pinned to the exact list: a new screen that labels statuses has to be
    // added to LABEL_MAPS or VERB_MAPS, and a refactor that empties the
    // sweep cannot leave the checks below passing on nothing.
    expect(statusMapsFor(locale).map((map) => map.id).sort()).toEqual(
      [...Object.keys(LABEL_MAPS), ...Object.keys(VERB_MAPS)].sort(),
    );
  });

  it.each(LOCALES)("%s status maps label exactly the statuses they should", (locale) => {
    for (const [id, expected] of Object.entries(LABEL_MAPS)) {
      expect(Object.keys(mapById(locale, id)).sort(), id).toEqual(
        [...expected].sort(),
      );
    }
    for (const id of Object.keys(VERB_MAPS)) {
      expect(Object.keys(mapById(locale, id)).sort(), id).toEqual(
        [...STATUSES].sort(),
      );
    }
  });

  it.each(LOCALES)("%s labels each status the same way in every namespace", (locale) => {
    const disagreements: string[] = [];
    for (const status of STATUSES) {
      const seen = Object.keys(LABEL_MAPS)
        .map((id) => ({ id, label: mapById(locale, id)[status] }))
        .filter((entry) => entry.label !== undefined);
      const distinct = new Set(seen.map((entry) => entry.label));
      if (distinct.size > 1) {
        disagreements.push(
          `${status}: ${seen.map((entry) => `${entry.id} = ${entry.label}`).join(", ")}`,
        );
      }
    }
    expect(disagreements).toEqual([]);
  });

  it("Korean uses the decided wording", () => {
    // Pinned separately from the cross-namespace check above, which a rename
    // applied to every namespace at once would still pass.
    expect(mapById("ko", "project_detail.vulnerabilities.status")).toEqual(
      KO_LABELS,
    );
  });

  it("Korean 'mark as' buttons name the status with its label", () => {
    const actions = mapById("ko", "project_detail.vulnerabilities.drawer.action");
    for (const status of ["exploitable", "not_affected", "false_positive", "fixed"]) {
      expect(actions[status], status).toMatch(
        new RegExp(`^${KO_LABELS[status]}으로 표시$`),
      );
    }
  });
});
