// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The six gates of one group or of the organization: what applies, where each
 * value came from, and the edit of the scope's own row.
 *
 * Rendered only while the deployment serves the per-gate policies
 * (`features.check_policies`). Who may write is the server's answer; the edit
 * button is offered to an administrator of the group (or of an ancestor, as
 * the cascade gives it), and for the organization to a super admin.
 */
import { useState } from "react";
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { Label } from "@/components/primer/Label";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import { useAbout } from "@/features/about/api/useAbout";
import { useGroupRole } from "@/features/groups/useGroupRole";
import { usePermissions } from "@/hooks/usePermissions";
import {
  CHECK_POLICY_FIELDS,
  type CheckPolicyField,
  type CheckPolicyRow,
  type EffectiveCheckPolicy,
} from "@/lib/checkPoliciesApi";
import { problemMessage } from "@/lib/problemMessage";

import { CheckPolicyEditDialog, type CheckPolicyEditTarget } from "./CheckPolicyEditDialog";
import { valueLabel } from "./checkPolicyLabels";
import { ObservationCountSlot } from "./ObservationCountSlot";
import { inheritedFrom } from "./checkPolicyModel";
import {
  useAncestorCheckPolicies,
  useGroupCheckPolicies,
  useOrganizationCheckPolicies,
} from "./useCheckPolicies";

export interface ScopeGroup {
  id: string;
  label: string;
}

export function CheckPolicySection({ groups }: { groups: ScopeGroup[] }) {
  const about = useAbout();
  if (about.data?.features?.check_policies !== true) return null;
  return <Section groups={groups} />;
}

function Section({ groups }: { groups: ScopeGroup[] }) {
  const { t } = useTranslation("policies");
  const { isSuperAdmin } = usePermissions();
  const [picked, setPicked] = useState("");
  const [scope, setScope] = useState<"group" | "organization">("group");
  const [editing, setEditing] = useState<CheckPolicyEditTarget | null>(null);

  // The organization is read through a group: its id comes with the group's
  // policies, which every member may read.
  const groupId = picked || groups[0]?.id || null;
  const group = useGroupCheckPolicies(groupId);
  const organization = useOrganizationCheckPolicies(group.data?.organization_id ?? null);
  // Clearing a group's value hands the field to the groups above it.
  const ancestorIds = group.data?.chain.slice(1) ?? [];
  const ancestors = useAncestorCheckPolicies(ancestorIds);
  // Memberships of an ancestor reach this group too, so the role is read from
  // the group's member list rather than the reader's direct memberships.
  const groupRole = useGroupRole(isSuperAdmin ? null : groupId);
  const groupName = groups.find((item) => item.id === groupId)?.label ?? "";
  const approvalOn =
    (organization.data?.settings.policy_change_approval ?? "off") !== "off";

  if (groupId === null) return null;

  const error = group.error ?? organization.error;
  const loading =
    !organization.data || !group.data || ancestors.some((query) => query.isPending);
  const onOrg = scope === "organization";
  const effective = onOrg ? organization.data?.floors : group.data?.effective;
  const rows: CheckPolicyRow[] = (onOrg ? organization.data?.rows : group.data?.rows) ?? [];
  const mayEdit = isSuperAdmin || (!onOrg && groupRole === "group_admin");
  const scopeName = onOrg ? t("checks.scope.organization") : groupName;

  const sourceText = (policy: EffectiveCheckPolicy, field: CheckPolicyField) => {
    const source = policy.sources[field];
    if (!source) return null;
    if (source.floored_group_id) return t("checks.source.floored");
    if (source.origin === "group") {
      return source.group_id === groupId
        ? t("checks.source.this_group")
        : t("checks.source.parent_group");
    }
    return t(`checks.source.${source.origin}`);
  };

  const open = (policy: EffectiveCheckPolicy) => {
    const floor = organization.data?.floors.find((f) => f.check_type === policy.check_type);
    const own = rows.find((row) => row.check_type === policy.check_type) ?? null;
    const scopeId = onOrg ? organization.data?.organization_id : groupId;
    if (!floor || !scopeId) return;
    setEditing({
      scope: onOrg ? "organizations" : "groups",
      scopeId,
      scopeName,
      checkType: policy.check_type,
      own,
      floor,
    });
  };

  return (
    <section
      className="space-y-3 border-b px-6 py-4"
      data-testid="check-policy-section"
      aria-labelledby="check-policy-title"
    >
      <div>
        <h2 id="check-policy-title" className="text-sm font-semibold tracking-tight">
          {t("checks.title")}
        </h2>
        <p className="text-xs text-muted-foreground">{t("checks.description")}</p>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <SegmentedControl
          aria-label={t("checks.scope.label")}
          value={scope}
          onChange={(value) => setScope(value as "group" | "organization")}
          options={[
            { value: "group", label: t("checks.scope.group"), testId: "check-policy-scope-group" },
            { value: "organization", label: t("checks.scope.organization"), testId: "check-policy-scope-organization" },
          ]}
        />
        {onOrg ? null : (
          <div className="flex w-full flex-col gap-1 sm:w-64">
            <Label htmlFor="check-policy-group" className="text-xs text-muted-foreground">
              {t("checks.scope.group_label")}
            </Label>
            <Select
              id="check-policy-group"
              data-testid="check-policy-group"
              block
              value={groupId}
              onChange={(e) => setPicked(e.target.value)}
            >
              {groups.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </Select>
          </div>
        )}
      </div>

      {error ? (
        <Alert variant="destructive" data-testid="check-policy-load-error">
          <AlertDescription>
            {problemMessage(error, t, { action: "checks.load_failed" })}
          </AlertDescription>
        </Alert>
      ) : loading ? (
        <div className="space-y-2" aria-busy="true" data-testid="check-policy-loading">
          {Array.from({ length: 6 }).map((_, i) => (
            <Skeleton key={i} className="h-8 w-full" />
          ))}
        </div>
      ) : (
        <TableFrame className="isolate">
          <table className="w-full min-w-[40rem] text-sm" data-testid="check-policy-table">
            <thead>
              <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                <th className="px-3 py-2">{t("checks.column.check")}</th>
                {CHECK_POLICY_FIELDS.map((field) => (
                  <th key={field} className="px-3 py-2">
                    {t(`checks.field.${field}`)}
                  </th>
                ))}
                <th className="px-3 py-2">
                  <span className="sr-only">{t("checks.column.actions")}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {(effective ?? []).map((policy) => (
                <tr
                  key={policy.check_type}
                  className="border-b last:border-b-0"
                  data-testid="check-policy-row"
                  data-check={policy.check_type}
                >
                  <th scope="row" className="px-3 py-1 text-left font-semibold">
                    {t(`devsecops:check.${policy.check_type}`)}
                  </th>
                  {CHECK_POLICY_FIELDS.map((field) => (
                    <td
                      key={field}
                      className="px-3 py-1 align-top"
                      data-testid={`check-policy-value-${field}`}
                      data-value={policy[field]}
                    >
                      <span className="block">{valueLabel(field, policy[field], t)}</span>
                      <span className="block text-xs text-muted-foreground">
                        {sourceText(policy, field)}
                      </span>
                      {field === "enforcement_mode" ? (
                        <>
                          {policy.commit_status_observe_reason ? (
                            <span className="block text-xs text-muted-foreground">
                              {t("checks.commit_status_observe")}
                            </span>
                          ) : null}
                          <ObservationCountSlot
                            checkType={policy.check_type}
                            enforcementMode={policy.enforcement_mode}
                            groupId={onOrg ? null : groupId}
                            organizationId={group.data.organization_id}
                          />
                        </>
                      ) : null}
                    </td>
                  ))}
                  <td className="px-3 py-1 text-right">
                    {mayEdit ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        onClick={() => open(policy)}
                        data-testid="check-policy-edit"
                        aria-label={t("checks.edit_aria", {
                          check: t(`devsecops:check.${policy.check_type}`),
                        })}
                      >
                        {t("checks.edit")}
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableFrame>
      )}

      {editing ? (
        <CheckPolicyEditDialog
          key={`${editing.scope}:${editing.scopeId}:${editing.checkType}`}
          target={editing}
          inherited={inheritedFrom({
            ancestors:
              editing.scope === "groups"
                ? ancestorIds.map((id, i) => ({
                    groupId: id,
                    row: ancestors[i]?.data
                      ? (ancestors[i].data.rows.find(
                          (row) => row.check_type === editing.checkType,
                        ) ?? null)
                      : undefined,
                  }))
                : [],
            effective:
              group.data?.effective.find((p) => p.check_type === editing.checkType) ??
              editing.floor,
          })}
          approvalOn={approvalOn}
          onClose={() => setEditing(null)}
        />
      ) : null}
    </section>
  );
}
