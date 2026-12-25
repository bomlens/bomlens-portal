// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** One delivery: its id, what the outcome means and what to do about it. */
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { CopyButton } from "@/components/primer/copy-button";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import type { WebhookDeliveryItem } from "@/features/admin/webhooks/api/adminWebhooksApi";
import { OutcomeBadge } from "@/features/admin/webhooks/OutcomeBadge";
import { outcomeKey } from "@/features/admin/webhooks/outcomeText";
import { docsPageUrl } from "@/lib/docsUrl";

interface AdminWebhookDrawerProps {
  entry: WebhookDeliveryItem | null;
  onClose: () => void;
  onFilterProject: (projectId: string) => void;
}

export function AdminWebhookDrawer({
  entry,
  onClose,
  onFilterProject,
}: AdminWebhookDrawerProps) {
  const { t, i18n } = useTranslation("admin");
  const key = entry ? outcomeKey(entry) : null;
  const text = (part: "meaning" | "action") =>
    t(`admin.webhooks.${part}.${key ?? "unknown"}`);
  const guide = docsPageUrl(
    `${i18n.language.startsWith("ko") ? "ko/" : ""}docs/ci-integration/webhooks#redeliver-skipped-active-scan`,
  );

  return (
    <PrimerDialog
      open={entry !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={t("admin.webhooks.drawer.title")}
      description={
        entry ? `${entry.provider} · ${entry.event_type}` : undefined
      }
      position="right"
      width="large"
      testId="admin-webhooks-drawer"
    >
      {entry ? (
        <div className="flex flex-col gap-4 text-sm">
          <Field label={t("admin.webhooks.drawer.delivery_id")}>
            <span className="flex items-start gap-2">
              <span
                className="break-all font-mono text-xs"
                data-testid="admin-webhooks-drawer-delivery-id"
              >
                {entry.delivery_id}
              </span>
              <CopyButton
                value={entry.delivery_id}
                label={t("admin.webhooks.drawer.copy_delivery_id")}
                data-testid="admin-webhooks-drawer-copy"
              />
            </span>
          </Field>
          <Field label={t("admin.webhooks.column.received_at")}>
            <RelativeTime value={entry.received_at} display="absolute" />
          </Field>
          <Field label={t("admin.webhooks.column.outcome")}>
            <OutcomeBadge item={entry} />
          </Field>
          <Field label={t("admin.webhooks.drawer.meaning")}>
            <span data-testid="admin-webhooks-drawer-meaning">
              {text("meaning")}
            </span>
          </Field>
          <Field label={t("admin.webhooks.drawer.action")}>
            <span data-testid="admin-webhooks-drawer-action">
              {entry.redelivery_refused
                ? t("admin.webhooks.action.refused")
                : text("action")}
            </span>
            {key === "skipped_active_scan" ? (
              <a
                className="mt-1 block text-brand underline"
                href={guide}
                target="_blank"
                rel="noopener noreferrer"
                data-testid="admin-webhooks-drawer-guide"
              >
                {t("admin.webhooks.drawer.old_gitlab")}
              </a>
            ) : null}
          </Field>
          <Field label={t("admin.webhooks.drawer.redelivery")}>
            <span
              data-testid="admin-webhooks-drawer-redelivery"
              data-reprocesses={entry.redelivery_reprocesses}
            >
              {t(
                entry.redelivery_refused
                  ? "admin.webhooks.drawer.redelivery_refused"
                  : entry.redelivery_reprocesses
                    ? "admin.webhooks.drawer.redelivery_runs"
                    : "admin.webhooks.drawer.redelivery_no_effect",
              )}
            </span>
          </Field>
          <div className="flex flex-wrap gap-2">
            {entry.project_id ? (
              <>
                <Link
                  className="text-brand underline"
                  to={`/projects/${entry.project_id}`}
                >
                  {t("admin.webhooks.drawer.open_project")}
                </Link>
                <Button
                  size="sm"
                  variant="outline"
                  data-testid="admin-webhooks-drawer-filter-project"
                  onClick={() => onFilterProject(entry.project_id as string)}
                >
                  {t("admin.webhooks.drawer.filter_project")}
                </Button>
              </>
            ) : null}
            {entry.enqueued_scan_id ? (
              <Link
                className="text-brand underline"
                to={`/scans/${entry.enqueued_scan_id}`}
              >
                {t("admin.webhooks.drawer.open_scan")}
              </Link>
            ) : null}
          </div>
        </div>
      ) : null}
    </PrimerDialog>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <div className="text-xs font-semibold text-muted-foreground">{label}</div>
      <div>{children}</div>
    </div>
  );
}
