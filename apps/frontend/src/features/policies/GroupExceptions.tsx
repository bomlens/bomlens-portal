// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The license exceptions a team has from the groups above it. They are not
 * part of what the editor saves; each is changed in the group it belongs to.
 */
import { useTranslation } from "react-i18next";

import { useTeamLicenseExceptions } from "@/features/projects/api/useLicenseWaive";
import type { AppliedLicenseException } from "@/lib/licensePoliciesApi";

/** That an exception is not in effect, and why. */
export function NotInForce({
  reason,
}: {
  reason: AppliedLicenseException["not_in_force_reason"];
}) {
  const { t } = useTranslation("policies");
  if (!reason) return null;
  return (
    <span
      className="text-xs text-muted-foreground"
      data-testid="exception-not-in-force"
    >
      {t(`policies.group_exceptions.not_in_force.${reason}`)}
    </span>
  );
}

export function GroupExceptions({ teamId }: { teamId: string }) {
  const { t, i18n } = useTranslation("policies");
  const query = useTeamLicenseExceptions(teamId);
  const items = (query.data?.license_exceptions ?? []).filter(
    (item) => item.source === "group" && item.group_id !== teamId,
  );

  if (query.isError) {
    return (
      <p
        className="mt-6 text-sm text-muted-foreground"
        role="alert"
        data-testid="group-exceptions-error"
      >
        {t("policies.group_exceptions.load_error")}
      </p>
    );
  }
  if (items.length === 0) return null;

  return (
    <section
      className="mt-6 flex flex-col gap-2"
      data-testid="group-exceptions"
    >
      <h3 className="text-sm font-semibold">
        {t("policies.group_exceptions.title")}
      </h3>
      <span className="text-xs text-muted-foreground">
        {t("policies.group_exceptions.help")}
      </span>
      <ul className="flex flex-col gap-2">
        {items.map((item) => (
          <li
            key={`${item.group_id}:${item.spdx_id}:${item.component_purl}`}
            className="flex min-w-0 flex-col gap-1 rounded-md border bg-card p-3 text-sm"
            data-testid="group-exception-row"
          >
            <span className="font-mono text-xs">{item.spdx_id}</span>
            <span className="break-all font-mono text-xs text-muted-foreground">
              {item.component_purl ??
                t("policies.group_exceptions.every_component")}
            </span>
            <span className="break-words">{item.reason}</span>
            {item.expires_at ? (
              <span className="text-xs text-muted-foreground">
                {t("policies.group_exceptions.expires", {
                  date: new Date(item.expires_at).toLocaleDateString(
                    i18n.language,
                  ),
                })}
              </span>
            ) : null}
            <NotInForce reason={item.not_in_force_reason} />
          </li>
        ))}
      </ul>
    </section>
  );
}
