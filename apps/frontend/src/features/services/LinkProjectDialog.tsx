// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Link a project of the owner group's tree. The search reads the projects the
 * caller can see; the server refuses one outside the tree (404).
 */
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";

import { useLinkProject, useProjectSearch } from "./api";
import { serviceErrorMessage, serviceErrorToken } from "./errors";

export function LinkProjectDialog({
  serviceId,
  linkedIds,
  onClose,
}: {
  serviceId: string;
  linkedIds: ReadonlySet<string>;
  onClose: () => void;
}) {
  const { t } = useTranslation("services");
  const [q, setQ] = useState("");
  const search = useProjectSearch(q.trim(), true);
  const link = useLinkProject(serviceId);
  /** Set when the last link opened a change request instead of linking. */
  const [requested, setRequested] = useState(false);
  const items = (search.data?.items ?? []).filter((p) => !linkedIds.has(p.id));

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t("link.title")}
      description={t("link.description")}
      testId="service-link-dialog"
    >
      <div className="space-y-3">
        <div className="space-y-1">
          <Label htmlFor="service-link-search">{t("link.search")}</Label>
          <Input
            id="service-link-search"
            data-testid="service-link-search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
        {search.isPending ? <Skeleton className="h-24 w-full" /> : null}
        {search.isError ? <Notice tone="error">{t("link.search_failed")}</Notice> : null}
        {search.data && items.length === 0 ? (
          <p className="text-sm text-muted-foreground" data-testid="service-link-empty">
            {t("link.empty")}
          </p>
        ) : null}
        <ul className="max-h-64 divide-y overflow-y-auto rounded-md border empty:hidden">
          {items.map((project) => (
            <li
              key={project.id}
              className="flex items-center justify-between gap-2 px-3 py-2 text-sm"
              data-testid="service-link-option"
              data-project-id={project.id}
            >
              <span className="min-w-0 truncate">
                {project.team_name ? `${project.team_name} / ` : ""}
                {project.name}
              </span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={link.isPending}
                aria-label={t("link.action_named", { name: project.name })}
                data-testid="service-link-action"
                onClick={() => {
                  setRequested(false);
                  link.mutate(project.id, {
                    // A change request links nothing: the dialog stays open
                    // to say so.
                    onSuccess: (result) =>
                      result.outcome === "requested" ? setRequested(true) : onClose(),
                  });
                }}
              >
                {t("link.action")}
              </Button>
            </li>
          ))}
        </ul>
        {requested && !link.isError ? (
          <Notice tone="info" data-testid="service-link-requested">
            {t("link.requested")}
          </Notice>
        ) : null}
        {link.isError ? (
          <Notice
            tone="error"
            data-testid="service-link-error"
            data-error={serviceErrorToken(link.error, "link") ?? "other"}
          >
            {serviceErrorMessage(link.error, t, "link")}
          </Notice>
        ) : null}
      </div>
    </PrimerDialog>
  );
}
